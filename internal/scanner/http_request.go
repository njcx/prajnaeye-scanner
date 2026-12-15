package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/njcx/prajnaeye/internal/tools"
)

// HTTPRequestTool is the scanner-grade HTTP client. Every request is
// validated against the scope at URL and dial time, rate limited, and
// recorded as evidence. Non-2xx statuses are normal results: a scanner
// must see 404s and 500s.
type HTTPRequestTool struct {
	Scope        *Scope
	Recorder     *TrafficRecorder
	Limiter      *rateLimiter
	Methods      map[string]bool
	Timeout      time.Duration
	MaxBody      int
	MaxRedirects int
	MaxRetries   int
	Client       *http.Client

	// DefaultHeaders are merged under per-request headers on every
	// request (operator-supplied auth headers, etc.).
	DefaultHeaders map[string]string

	// RequireApproval gates requests matching risky payload patterns
	// behind operator approval (active tier).
	RequireApproval bool
}

// NewHTTPRequestTool builds the tool for a tier. methods restricts the
// allowed HTTP verbs (recon: GET/HEAD/OPTIONS; active: all).
func NewHTTPRequestTool(scope *Scope, rec *TrafficRecorder, limiter *rateLimiter, methods ...string) *HTTPRequestTool {
	t := &HTTPRequestTool{
		Scope:        scope,
		Recorder:     rec,
		Limiter:      limiter,
		Methods:      map[string]bool{},
		Timeout:      20 * time.Second,
		MaxBody:      16384,
		MaxRedirects: 5,
		MaxRetries:   2,
	}
	for _, m := range methods {
		t.Methods[strings.ToUpper(m)] = true
	}
	t.Client = &http.Client{
		Timeout: t.Timeout,
		Transport: &http.Transport{
			DialContext:          scope.dialContext,
			DisableKeepAlives:    true,
			ResponseHeaderTimeout: t.Timeout,
		},
		// Cookie jar: session cookies set by the target persist across
		// requests, so authenticated pages stay authenticated.
		Jar: func() http.CookieJar { j, _ := cookiejar.New(nil); return j }(),
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= t.MaxRedirects {
				return fmt.Errorf("too many redirects")
			}
			return scope.ValidateURL(r.URL)
		},
	}
	return t
}

func (t *HTTPRequestTool) Name() string { return "http_request" }

func (t *HTTPRequestTool) Description() string {
	return "Send an HTTP request to a target INSIDE the authorized scope. " +
		"Every request is rate limited and recorded; the returned traffic_id is the only valid evidence for report_finding. " +
		"Non-2xx responses are returned as normal results (a scanner must see 404/500/403)."
}

func (t *HTTPRequestTool) Schema() map[string]any {
	return tools.NewSchema().
		PropEnum("method", "HTTP method.", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS").
		Prop("url", "string", "Absolute http(s) URL inside the authorized scope.").
		PropObject("headers", "Request headers as string keys/values.").
		Prop("body", "string", "Request body, sent as-is (only for methods that take one).").
		Prop("follow_redirects", "boolean", "Follow redirects (each hop is re-validated against scope). Default true.").
		Require("method", "url").
		Build()
}

type httpRequestArgs struct {
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
	FollowRedirects *bool            `json:"follow_redirects"`
}

type httpPayload struct {
	TrafficID     string              `json:"traffic_id"`
	Status        int                 `json:"status"`
	FinalURL      string              `json:"final_url"`
	ContentType   string              `json:"content_type"`
	Headers       map[string][]string `json:"headers"`
	Body          string              `json:"body"`
	BodyTruncated bool                `json:"body_truncated"`
	DurationMS    int64               `json:"duration_ms"`
	Redirects     []string            `json:"redirect_chain"`
}

func (t *HTTPRequestTool) Run(ctx context.Context, raw json.RawMessage) (tools.Result, error) {
	var args httpRequestArgs
	if err := tools.DecodeArgs(raw, &args); err != nil {
		return tools.Result{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(args.Method))
	if !t.Methods[method] {
		return tools.ErrorResult("method %s is not allowed in this scan tier (allowed: %s)", method, t.allowedMethods()), nil
	}
	if err := tools.RequireString("url", args.URL); err != nil {
		return tools.Result{}, err
	}
	if err := t.Limiter.Wait(ctx, hostOf(args.URL)); err != nil {
		return tools.ErrorResult("request cancelled while waiting for rate limit: %v", err), nil
	}

	if t.RequireApproval {
		if reason := riskyReason(args.URL, args.Body, args.Headers); reason != "" {
			if err := approvalGate(ctx, reason, method, args.URL, args.Body); err != nil {
				return tools.ErrorResult("%v", err), nil
			}
		}
	}

	var redirects []string
	client := t.Client
	if args.FollowRedirects != nil && !*args.FollowRedirects {
		client = noRedirectClient(t)
	}

	var last *httpPayload
	for attempt := 1; attempt <= t.MaxRetries+1; attempt++ {
		payload, retry, err := t.attempt(ctx, client, method, args, &redirects)
		last = payload
		if err != nil {
			return tools.ErrorResult("request failed: %v", err), nil
		}
		if !retry || attempt == t.MaxRetries+1 {
			out, err := json.MarshalIndent(payload, "", "  ")
			if err != nil {
				return tools.ErrorResult("encode response: %v", err), nil
			}
			return tools.Result{
				Output:  string(out),
				Display: fmt.Sprintf("http %s %s -> %d (%s)", method, shortenURL(args.URL), payload.Status, time.Duration(payload.DurationMS)*time.Millisecond),
			}, nil
		}
		// Exponential backoff for 429/503, still honoring the rate limiter.
		backoff := time.Second << (attempt - 1)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return tools.ErrorResult("request cancelled during backoff: %v", ctx.Err()), nil
		}
		_ = t.Limiter.Wait(ctx, hostOf(args.URL))
	}
	if last != nil {
		out, _ := json.MarshalIndent(last, "", "  ")
		return tools.Result{Output: string(out)}, nil
	}
	return tools.ErrorResult("request failed"), nil
}

// attempt performs one request, records it, and reports whether a retry
// for 429/503 is warranted.
func (t *HTTPRequestTool) attempt(ctx context.Context, client *http.Client, method string, args httpRequestArgs, redirects *[]string) (*httpPayload, bool, error) {
	start := time.Now()

	reqHeaders := map[string]string{}
	for k, v := range t.DefaultHeaders {
		reqHeaders[k] = v
	}
	for k, v := range args.Headers {
		reqHeaders[k] = v
	}
	entry := &TrafficEntry{
		Method:         method,
		URL:            args.URL,
		RequestHeaders: redact(reqHeaders),
	}
	if args.Body != "" {
		entry.RequestBodySHA256 = sha256Hex([]byte(args.Body))
		entry.RequestBodyExcerpt = excerpt([]byte(args.Body), 1024)
	}
	record := func() {
		entry.DurationMS = time.Since(start).Milliseconds()
		_ = t.Recorder.Record(entry)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSpace(args.URL), nil)
	if err != nil {
		return nil, false, fmt.Errorf("invalid URL: %w", err)
	}
	if err := t.Scope.ValidateURL(req.URL); err != nil {
		return nil, false, err
	}
	// Default headers first, then per-request headers (per-request wins).
	for k, v := range t.DefaultHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range args.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "PrajnaEye-Scanner/1.0 (+authorized-scan)")
	}
	if args.Body != "" && method != "GET" && method != "HEAD" {
		req.Body = io.NopCloser(bytes.NewReader([]byte(args.Body)))
		req.ContentLength = int64(len(args.Body))
	}

	*redirects = (*redirects)[:0]
	resp, err := client.Do(req)
	if err != nil {
		entry.Error = err.Error()
		record()
		return nil, false, err
	}
	defer resp.Body.Close()

	entry.Status = resp.StatusCode
	entry.ResponseHeaders = redact(flattenHeaders(resp.Header))
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(t.MaxBody)+1))
	if err != nil {
		entry.Error = fmt.Sprintf("read body: %v", err)
		record()
		return nil, false, err
	}
	entry.ResponseExcerpt = excerpt(body, 4096)
	record()

	for _, r := range *redirects {
		_ = r
	}
	payload := &httpPayload{
		TrafficID:   entry.ID,
		Status:      resp.StatusCode,
		FinalURL:    resp.Request.URL.String(),
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     resp.Header,
		Body:        excerpt(body, t.MaxBody),
		DurationMS:  entry.DurationMS,
		Redirects:   append([]string(nil), *redirects...),
	}
	payload.BodyTruncated = len(body) > t.MaxBody
	if payload.Status == 429 || payload.Status == 503 {
		return payload, true, nil
	}
	return payload, false, nil
}

// noRedirectClient returns a client that reports redirects instead of
// following them.
func noRedirectClient(t *HTTPRequestTool) *http.Client {
	c := *t.Client
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &c
}

func (t *HTTPRequestTool) allowedMethods() string {
	var ms []string
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"} {
		if t.Methods[m] {
			ms = append(ms, m)
		}
	}
	return strings.Join(ms, ", ")
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = strings.Join(v, "; ")
	}
	return out
}

func hostOf(rawURL string) string {
	if i := strings.Index(rawURL, "://"); i > 0 {
		rest := rawURL[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	return rawURL
}

func shortenURL(u string) string {
	if len(u) > 60 {
		return u[:57] + "..."
	}
	return u
}
