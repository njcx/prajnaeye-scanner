package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNotifyWebhook(t *testing.T) {
	var got notifyPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type = %s", r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	rp := &Report{
		Target: "http://t", Tier: "active", Dir: "/tmp/scan-1",
		RequestCount: 5,
		FinishedAt:  "2026-12-15T00:00:00Z",
		Findings: []Finding{
			{ID: "F001", Severity: "critical", Title: "RCE"},
			{ID: "F002", Severity: "high", Title: "SQLi"},
			{ID: "F003", Severity: "low", Title: "leak"},
		},
	}
	if err := notifyWebhook(context.Background(), srv.URL, rp); err != nil {
		t.Fatalf("notifyWebhook: %v", err)
	}
	if got.Event != "scan.finished" || got.Target != "http://t" || got.Findings != 3 {
		t.Errorf("payload mismatch: %+v", got)
	}
	if got.Critical != 1 || got.High != 1 {
		t.Errorf("severity counts wrong: critical=%d high=%d", got.Critical, got.High)
	}
	if got.Requests != 5 || got.ReportDir != "/tmp/scan-1" {
		t.Errorf("stats wrong: %+v", got)
	}

	// Diff findings are included.
	rp.Diff = DiffFindings(nil, rp.Findings)
	if err := notifyWebhook(context.Background(), srv.URL, rp); err != nil {
		t.Fatalf("notifyWebhook with diff: %v", err)
	}
	if len(got.NewFindings) != 3 {
		t.Errorf("new findings not included: %+v", got.NewFindings)
	}
}

func TestNotifyWebhookNoop(t *testing.T) {
	// Empty URL and nil report are no-ops, not errors.
	if err := notifyWebhook(context.Background(), "", &Report{}); err != nil {
		t.Errorf("empty url should be noop: %v", err)
	}
	if err := notifyWebhook(context.Background(), "http://x", nil); err != nil {
		t.Errorf("nil report should be noop: %v", err)
	}
}

func TestNotifyWebhookServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srv.Close()
	if err := notifyWebhook(context.Background(), srv.URL, &Report{}); err == nil {
		t.Error("5xx webhook should return an error")
	}
}
