package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/njcx/prajnaeye/internal/tools"
)

func newTestTool(t *testing.T, scope *Scope, methods ...string) (*HTTPRequestTool, *TrafficRecorder) {
	t.Helper()
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "HEAD", "OPTIONS"}
	}
	rec := NewTrafficRecorder(filepath.Join(t.TempDir(), "traffic.jsonl"))
	lim := newRateLimiter(0)
	lim.jitter = 0
	tool := NewHTTPRequestTool(scope, rec, lim, methods...)
	return tool, rec
}

func scopeForServer(t *testing.T, srv *httptest.Server) *Scope {
	t.Helper()
	addr := strings.TrimPrefix(srv.URL, "http://")
	s, err := ParseScope(addr)
	if err != nil {
		t.Fatalf("ParseScope(%q): %v", addr, err)
	}
	return s
}

func callTool(t *testing.T, tool *HTTPRequestTool, argsJSON string) tools.Result {
	t.Helper()
	res, err := tool.Run(context.Background(), json.RawMessage(argsJSON))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func decodePayload(t *testing.T, res tools.Result) httpPayload {
	t.Helper()
	var p httpPayload
	if err := json.Unmarshal([]byte(res.Output), &p); err != nil {
		t.Fatalf("decode payload %q: %v", res.Output, err)
	}
	return p
}

func TestHTTPRequestInScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("hello target"))
	}))
	defer srv.Close()

	scope := scopeForServer(t, srv)
	tool, rec := newTestTool(t, scope)
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/index"}`)
	if res.IsError {
		t.Fatalf("in-scope request failed: %s", res.Output)
	}
	p := decodePayload(t, res)
	if p.Status != 200 || p.Body != "hello target" || p.TrafficID == "" {
		t.Errorf("unexpected payload: %+v", p)
	}
	if !rec.Has(p.TrafficID) {
		t.Errorf("traffic id %q not recorded", p.TrafficID)
	}
	// JSONL file must contain the entry.
	data, err := os.ReadFile(rec.path)
	if err != nil || !strings.Contains(string(data), p.TrafficID) {
		t.Errorf("traffic.jsonl missing entry %q (err=%v)", p.TrafficID, err)
	}
}

func TestHTTPRequestNon2xxNotError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv))
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/missing"}`)
	if res.IsError {
		t.Fatalf("404 should be a normal result, got: %s", res.Output)
	}
	if p := decodePayload(t, res); p.Status != 404 {
		t.Errorf("status = %d, want 404", p.Status)
	}
}

func TestHTTPRequestScopeReject(t *testing.T) {
	// Only port 1 authorized; the real server runs on another port.
	scope := mustParseScope(t, "127.0.0.1:1")
	tool, _ := newTestTool(t, scope)
	res := callTool(t, tool, `{"method":"GET","url":"http://127.0.0.1:9999/x"}`)
	if !res.IsError || !strings.Contains(res.Output, "outside the authorized scope") {
		t.Errorf("out-of-scope request should be rejected, got: %s", res.Output)
	}
}

func TestHTTPRequestMethodGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv), "GET", "HEAD")
	res := callTool(t, tool, `{"method":"POST","url":"`+srv.URL+`/"}`)
	if !res.IsError || !strings.Contains(res.Output, "not allowed in this scan tier") {
		t.Errorf("POST should be gated in recon tier, got: %s", res.Output)
	}
}

func TestHTTPRequestRedirectEscape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			// Redirect to a different (out-of-scope) port on loopback.
			http.Redirect(w, r, "http://127.0.0.1:1/landing", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	scope := scopeForServer(t, srv)
	tool, _ := newTestTool(t, scope)
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/hop"}`)
	if !res.IsError {
		t.Errorf("redirect out of scope should be rejected, got: %s", res.Output)
	}
}

func TestHTTPRequestRedirectInScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("landed"))
	}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv))
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/hop"}`)
	if res.IsError {
		t.Fatalf("in-scope redirect failed: %s", res.Output)
	}
	if p := decodePayload(t, res); !strings.HasSuffix(p.FinalURL, "/landing") || p.Body != "landed" {
		t.Errorf("unexpected payload: %+v", p)
	}
}

func TestHTTPRequestTruncation(t *testing.T) {
	big := strings.Repeat("A", 100*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv))
	tool.MaxBody = 4096
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/"}`)
	if res.IsError {
		t.Fatalf("request failed: %s", res.Output)
	}
	p := decodePayload(t, res)
	if !p.BodyTruncated || len(p.Body) > 4096 {
		t.Errorf("body should be truncated: len=%d truncated=%v", len(p.Body), p.BodyTruncated)
	}
}

func TestTrafficRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=secret")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	tool, rec := newTestTool(t, scopeForServer(t, srv))
	callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/","headers":{"Authorization":"Bearer secret-token","X-Custom":"ok"}}`)
	data, err := os.ReadFile(rec.path)
	if err != nil {
		t.Fatalf("read traffic: %v", err)
	}
	line := string(data)
	if strings.Contains(line, "secret-token") || strings.Contains(line, "session=secret") {
		t.Errorf("sensitive values leaked into traffic log: %s", line)
	}
	if !strings.Contains(line, "redacted") || !strings.Contains(line, "X-Custom") {
		t.Errorf("redaction should keep benign headers: %s", line)
	}
}

func TestHTTPRequestRetriesOn429(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n == 1 {
			w.WriteHeader(429)
			_, _ = w.Write([]byte("slow down"))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tool, rec := newTestTool(t, scopeForServer(t, srv))
	tool.MaxRetries = 1
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/"}`)
	if res.IsError {
		t.Fatalf("retry should succeed: %s", res.Output)
	}
	if p := decodePayload(t, res); p.Status != 200 {
		t.Errorf("status = %d, want 200 after retry", p.Status)
	}
	if rec.Count() != 2 {
		t.Errorf("both attempts should be recorded, got %d", rec.Count())
	}
}

func TestCookieJarPersistsSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123", Path: "/"})
			w.WriteHeader(200)
			return
		}
		// Authenticated view: requires the session cookie.
		if c, err := r.Cookie("session"); err != nil || c.Value != "abc123" {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("welcome back"))
	}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv), "GET")
	// Step 1: "log in" — the response sets a session cookie.
	if res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/login"}`); res.IsError {
		t.Fatalf("login request failed: %s", res.Output)
	}
	// Step 2: the cookie must persist.
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/profile"}`)
	if res.IsError {
		t.Fatalf("second request failed: %s", res.Output)
	}
	if p := decodePayload(t, res); p.Status != 200 || p.Body != "welcome back" {
		t.Errorf("cookie jar did not persist session: status=%d body=%q", p.Status, p.Body)
	}
}

func TestDefaultHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "auth=%s override=%s", r.Header.Get("Authorization"), r.Header.Get("X-Override"))
	}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv), "GET")
	tool.DefaultHeaders = map[string]string{"Authorization": "Bearer op-*", "X-Override": "default"}
	// Per-request header wins over default.
	res := callTool(t, tool, `{"method":"GET","url":"`+srv.URL+`/","headers":{"X-Override":"per-request"}}`)
	if res.IsError {
		t.Fatalf("request failed: %s", res.Output)
	}
	if p := decodePayload(t, res); p.Body != "auth=Bearer op-* override=per-request" {
		t.Errorf("default header merge broken: %q", p.Body)
	}
	// The default auth header must be redacted in the recorded request
	// headers (the response body may echo it back — that is the target's
	// behavior, recorded as evidence).
	lines := strings.Split(strings.TrimSpace(string(mustRead(t, tool.Recorder.path))), "\n")
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("decode traffic entry: %v", err)
	}
	reqHeaders, _ := entry["request_headers"].(map[string]any)
	if v, _ := reqHeaders["Authorization"].(string); v != "<redacted>" {
		t.Errorf("default auth header not redacted: %v", reqHeaders)
	}
	if v, _ := reqHeaders["X-Override"].(string); v != "per-request" {
		t.Errorf("per-request header should win and be recorded: %v", reqHeaders)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestRateLimiterWait(t *testing.T) {
	l := newRateLimiter(200 * time.Millisecond)
	l.jitter = 0
	ctx := context.Background()
	start := time.Now()
	if err := l.Wait(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := l.Wait(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Errorf("second wait should have blocked >=150ms, got %v", elapsed)
	}
	// A different host is not blocked.
	if err := l.Wait(ctx, "b"); err != nil {
		t.Fatal(err)
	}
}
