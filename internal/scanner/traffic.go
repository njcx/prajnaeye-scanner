package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

// TrafficEntry is one recorded request/response exchange.
type TrafficEntry struct {
	ID                 string            `json:"traffic_id"`
	Timestamp          string            `json:"timestamp"`
	Method             string            `json:"method"`
	URL                string            `json:"url"`
	RequestHeaders     map[string]string `json:"request_headers"`
	RequestBodySHA256  string            `json:"request_body_sha256,omitempty"`
	RequestBodyExcerpt string            `json:"request_body_excerpt,omitempty"`
	Status             int               `json:"status"`
	ResponseHeaders    map[string]string `json:"response_headers"`
	ResponseExcerpt    string            `json:"response_excerpt,omitempty"`
	DurationMS         int64             `json:"duration_ms"`
	Attempt            int               `json:"attempt"`
	Error              string            `json:"error,omitempty"`
}

// redactedHeaders are never recorded in clear text.
var redactedHeaders = map[string]bool{
	"authorization":       true,
	"cookie":              true,
	"x-api-key":           true,
	"proxy-authorization": true,
	"set-cookie":          true,
}

func redact(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if redactedHeaders[strings.ToLower(k)] {
			out[k] = "<redacted>"
		} else {
			out[k] = v
		}
	}
	return out
}

func excerpt(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	return strings.ToValidUTF8(string(b), "�")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TrafficRecorder appends traffic entries to a JSONL file and keeps an
// in-memory index for evidence validation.
type TrafficRecorder struct {
	mu      sync.Mutex
	path    string
	entries map[string]*TrafficEntry
	order   []string
	next    int
}

// NewTrafficRecorder creates a recorder writing to path.
func NewTrafficRecorder(path string) *TrafficRecorder {
	return &TrafficRecorder{path: path, entries: map[string]*TrafficEntry{}, next: 1}
}

// Record assigns an ID, appends the entry to the JSONL file and indexes it.
func (r *TrafficRecorder) Record(e *TrafficEntry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.ID = formatTrafficID(r.next)
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	r.next++
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	r.entries[e.ID] = e
	r.order = append(r.order, e.ID)
	return nil
}

// Has reports whether a traffic id was actually recorded.
func (r *TrafficRecorder) Has(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.entries[id]
	return ok
}

// Get returns a recorded entry.
func (r *TrafficRecorder) Get(id string) (*TrafficEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.entries[id]
	return e, ok
}

// Count returns the number of recorded entries.
func (r *TrafficRecorder) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.order)
}

// List returns entries in recording order, optionally filtered by a URL
// substring.
func (r *TrafficRecorder) List(urlSubstr string) []*TrafficEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*TrafficEntry, 0, len(r.order))
	for _, id := range r.order {
		e := r.entries[id]
		if urlSubstr == "" || strings.Contains(e.URL, urlSubstr) {
			out = append(out, e)
		}
	}
	return out
}

func formatTrafficID(n int) string {
	return "t-" + strings.Repeat("0", max(0, 4-len(intToStr(n)))) + intToStr(n)
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
