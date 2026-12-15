package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/njcx/prajnaeye/internal/llm"
)

// scriptProvider replays a fixed sequence of responses (fakeProvider
// pattern from agent/loop_test.go).
type scriptProvider struct {
	responses []*llm.Response
	calls     int
	lastReq   *llm.Request
}

func (f *scriptProvider) Name() string  { return "script" }
func (f *scriptProvider) Model() string { return "script-1" }

func (f *scriptProvider) Stream(ctx context.Context, req *llm.Request, onDelta llm.StreamHandler) (*llm.Response, error) {
	f.lastReq = req
	if f.calls >= len(f.responses) {
		return nil, errors.New("script provider exhausted")
	}
	resp := f.responses[f.calls]
	f.calls++
	if onDelta != nil {
		if t := resp.Text(); t != "" {
			if err := onDelta(llm.Delta{Text: t}); err != nil {
				return nil, err
			}
		}
	}
	return resp, nil
}

func toolUse(id, name string, args string) llm.ContentBlock {
	return llm.ToolUseBlock(id, name, json.RawMessage(args))
}

// TestRunEndToEnd drives a full scripted scan against a local httptest
// target: one http_request, one report_finding with the real traffic id,
// one final summary. Verifies all artifacts and the evidence chain.
func TestRunEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
		case "/search":
			_, _ = w.Write([]byte("echo: " + r.URL.Query().Get("q")))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	provider := &scriptProvider{responses: []*llm.Response{
		// Turn 1: fetch the target root and the reflected param.
		{Message: llm.AssistantMessage(
			toolUse("u1", "http_request", `{"method":"GET","url":"`+srv.URL+`/search?q=pzqx9k"}`),
		), StopReason: llm.StopToolUse},
		// Turn 2: record a fact and report a finding with the recorded id.
		{Message: llm.AssistantMessage(
			toolUse("u2", "record_fact", `{"key":"discovery.reflection","value":"/search reflects q","source":"t-0001"}`),
			toolUse("u3", "report_finding", `{"title":"Reflected input in search","severity":"low","asset":"`+srv.URL+`/search","description":"q is reflected unencoded","repro_steps":"GET /search?q=pzqx9k","evidence":["marker round-trips"],"evidence_traffic_ids":["t-0001"]}`),
		), StopReason: llm.StopToolUse},
		// Turn 3: final summary.
		{Message: llm.AssistantMessage(llm.TextBlock("扫描完成：发现一处反射点。")), StopReason: llm.StopEndTurn},
	}}

	outDir := t.TempDir()
	report, err := Run(context.Background(), Options{
		Target:   srv.URL,
		Provider: provider,
		OutDir:   outDir,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Artifacts.
	for _, name := range []string{"report.md", "report.json", "findings.json", "traffic.jsonl", "session.json"} {
		if _, err := os.Stat(filepath.Join(report.Dir, name)); err != nil {
			t.Errorf("artifact %s missing: %v", name, err)
		}
	}

	// Evidence chain: finding cites a traffic id that exists in the log.
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(report.Findings))
	}
	f := report.Findings[0]
	if f.EvidenceTrafficIDs[0] != "t-0001" {
		t.Errorf("evidence id = %q, want t-0001", f.EvidenceTrafficIDs[0])
	}
	data, _ := os.ReadFile(filepath.Join(report.Dir, "traffic.jsonl"))
	if !strings.Contains(string(data), "t-0001") {
		t.Error("traffic.jsonl does not contain the cited evidence")
	}
	if report.RequestCount < 1 {
		t.Errorf("request count = %d", report.RequestCount)
	}
	if !strings.Contains(report.Summary, "扫描完成") {
		t.Errorf("summary missing final text: %q", report.Summary)
	}
	if len(report.Facts) != 1 || report.Facts[0].Key != "discovery.reflection" {
		t.Errorf("facts = %+v", report.Facts)
	}

	// Markdown report contains the finding.
	md, _ := os.ReadFile(filepath.Join(report.Dir, "report.md"))
	if !strings.Contains(string(md), "Reflected input in search") {
		t.Error("report.md missing the finding")
	}
	// System prompt must be the scanner persona with scope injected.
	if !strings.Contains(provider.lastReq.System, "authorized") {
		t.Errorf("system prompt is not the scanner persona: %.200s", provider.lastReq.System)
	}
}

// TestRunScopeRejectsOutOfScope proves the framework keeps the agent inside
// the scope even when the model asks for an outside host.
func TestRunScopeRejectsOutOfScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	provider := &scriptProvider{responses: []*llm.Response{
		{Message: llm.AssistantMessage(
			toolUse("u1", "http_request", `{"method":"GET","url":"http://193.168.199.254:8080/evil"}`),
		), StopReason: llm.StopToolUse},
		{Message: llm.AssistantMessage(llm.TextBlock("done")), StopReason: llm.StopEndTurn},
	}}

	report, err := Run(context.Background(), Options{
		Target:   srv.URL,
		Provider: provider,
		OutDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// No traffic was recorded for the rejected request; scan completed.
	if report.RequestCount != 0 {
		t.Errorf("out-of-scope request should not be recorded, count = %d", report.RequestCount)
	}
	if len(report.Findings) != 0 {
		t.Errorf("unexpected findings: %+v", report.Findings)
	}
	// The agent transcript (session.json) should contain the tool error.
	data, _ := os.ReadFile(filepath.Join(report.Dir, "session.json"))
	if !strings.Contains(string(data), "outside the authorized scope") {
		t.Error("session transcript missing scope rejection")
	}
}

func TestRunValidation(t *testing.T) {
	if _, err := Run(context.Background(), Options{Target: ""}); err == nil {
		t.Error("empty target should fail")
	}
	if _, err := Run(context.Background(), Options{Target: "http://t", Tier: "extreme"}); err == nil {
		t.Error("invalid tier should fail")
	}
}
