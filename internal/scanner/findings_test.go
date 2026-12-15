package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/njcx/prajnaeye/internal/tools"
)

func newEvidenceFixture(t *testing.T) (*findingStore, *TrafficRecorder, *reportFindingTool) {
	t.Helper()
	dir := t.TempDir()
	store := loadFindingStore(filepath.Join(dir, "findings.json"))
	rec := NewTrafficRecorder(filepath.Join(dir, "traffic.jsonl"))
	return store, rec, &reportFindingTool{store: store, recorder: rec}
}

func runFindingTool(t *testing.T, tool tools.Tool, args string) tools.Result {
	t.Helper()
	res, err := tool.Run(context.Background(), json.RawMessage(args))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func TestReportFindingRequiresRealTraffic(t *testing.T) {
	_, rec, rf := newEvidenceFixture(t)
	// Fabricated id must be rejected.
	res := runFindingTool(t, rf, `{"title":"XSS in search","severity":"high","asset":"http://t/search","description":"reflected","evidence_traffic_ids":["t-9999"]}`)
	if !res.IsError || !strings.Contains(res.Output, "not found in recorded traffic") {
		t.Fatalf("fabricated traffic id should be rejected, got: %s", res.Output)
	}
	// Record one real entry, then report with its id.
	_ = rec.Record(&TrafficEntry{Method: "GET", URL: "http://t/search", Status: 200})
	res = runFindingTool(t, rf, `{"title":"XSS in search","severity":"high","asset":"http://t/search","description":"reflected","evidence_traffic_ids":["t-0001"]}`)
	if res.IsError {
		t.Fatalf("valid report rejected: %s", res.Output)
	}
	if !strings.Contains(res.Output, "F001") {
		t.Errorf("finding should get id F001: %s", res.Output)
	}
}

func TestReportFindingNoEvidence(t *testing.T) {
	_, _, rf := newEvidenceFixture(t)
	res := runFindingTool(t, rf, `{"title":"x","severity":"low","asset":"http://t/","description":"d","evidence_traffic_ids":[]}`)
	if !res.IsError || !strings.Contains(res.Output, "evidence_traffic_ids is required") {
		t.Errorf("empty evidence should be rejected, got: %s", res.Output)
	}
}

func TestReportFindingSeverityEnum(t *testing.T) {
	_, _, rf := newEvidenceFixture(t)
	res := runFindingTool(t, rf, `{"title":"x","severity":"catastrophic","asset":"a","description":"d","evidence_traffic_ids":["t-0001"]}`)
	if !res.IsError || !strings.Contains(res.Output, "invalid severity") {
		t.Errorf("invalid severity should be rejected, got: %s", res.Output)
	}
}

func TestReportFindingDedup(t *testing.T) {
	_, rec, rf := newEvidenceFixture(t)
	_ = rec.Record(&TrafficEntry{Method: "GET", URL: "http://t/", Status: 200})
	body := `{"title":"dup","severity":"low","asset":"http://t/","description":"d","evidence_traffic_ids":["t-0001"]}`
	if res := runFindingTool(t, rf, body); res.IsError {
		t.Fatalf("first report failed: %s", res.Output)
	}
	res := runFindingTool(t, rf, body)
	if !res.IsError || !strings.Contains(res.Output, "already exists") {
		t.Errorf("duplicate should be rejected, got: %s", res.Output)
	}
}

func TestReportFindingCriticalAllowed(t *testing.T) {
	_, rec, rf := newEvidenceFixture(t)
	_ = rec.Record(&TrafficEntry{Method: "GET", URL: "http://t/", Status: 200})
	res := runFindingTool(t, rf, `{"title":"RCE","severity":"critical","asset":"http://t/","description":"d","evidence_traffic_ids":["t-0001"]}`)
	if res.IsError {
		t.Fatalf("critical severity rejected: %s", res.Output)
	}
}

func TestRecordFactUpsert(t *testing.T) {
	store, _, _ := newEvidenceFixture(t)
	rf := &recordFactTool{store: store}
	runFindingTool(t, rf, `{"key":"tech.frontend","value":"react","source":"t-0001"}`)
	runFindingTool(t, rf, `{"key":"tech.frontend","value":"vue","source":"t-0002"}`)
	if len(store.Facts) != 1 {
		t.Fatalf("same key should upsert, got %d facts", len(store.Facts))
	}
	if store.Facts[0].Value != "vue" {
		t.Errorf("value should be updated, got %q", store.Facts[0].Value)
	}
	if err := store.save(); err != nil {
		t.Fatalf("save: %v", err)
	}
}

func TestGetFindingsFilterAndSort(t *testing.T) {
	store, rec, _ := newEvidenceFixture(t)
	_ = rec.Record(&TrafficEntry{Method: "GET", URL: "http://t/", Status: 200})
	for _, sev := range []string{"low", "critical", "medium"} {
		res := runFindingTool(t, &reportFindingTool{store: store, recorder: rec},
			`{"title":"f-`+sev+`","severity":"`+sev+`","asset":"http://t/","description":"d","evidence_traffic_ids":["t-0001"]}`)
		if res.IsError {
			t.Fatalf("report %s failed: %s", sev, res.Output)
		}
	}
	gf := &getFindingsTool{store: store}
	res := runFindingTool(t, gf, `{}`)
	var fs []Finding
	if err := json.Unmarshal([]byte(res.Output), &fs); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(fs) != 3 || fs[0].Severity != "critical" || fs[2].Severity != "low" {
		t.Errorf("findings should be severity-sorted, got %+v", fs)
	}
	res = runFindingTool(t, gf, `{"severity":"low"}`)
	if !strings.Contains(res.Output, "f-low") || strings.Contains(res.Output, "f-critical") {
		t.Errorf("severity filter broken: %s", res.Output)
	}
}

func TestFindingsAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "findings.json")
	store := loadFindingStore(path)
	if _, err := store.addFinding(Finding{Title: "t", Severity: "info", Asset: "a", Description: "d", EvidenceTrafficIDs: []string{"t-0001"}}); err != nil {
		t.Fatalf("addFinding: %v", err)
	}
	// File must exist and round-trip.
	reloaded := loadFindingStore(path)
	if len(reloaded.Findings) != 1 || reloaded.Findings[0].ID != "F001" {
		t.Fatalf("findings.json did not round-trip: %+v", reloaded.Findings)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("tmp file should not remain after atomic write")
	}
}

func TestListTraffic(t *testing.T) {
	_, rec, _ := newEvidenceFixture(t)
	_ = rec.Record(&TrafficEntry{Method: "GET", URL: "http://t/search?q=1", Status: 200})
	_ = rec.Record(&TrafficEntry{Method: "GET", URL: "http://t/admin", Status: 401})
	lt := &listTrafficTool{recorder: rec}
	res := runFindingTool(t, lt, `{"url_contains":"search"}`)
	if res.IsError || !strings.Contains(res.Output, "t-0001") || strings.Contains(res.Output, "t-0002") {
		t.Errorf("list_traffic filter broken: %s", res.Output)
	}
	res = runFindingTool(t, lt, `{}`)
	if !strings.Contains(res.Output, "t-0002") {
		t.Errorf("list_traffic should list all: %s", res.Output)
	}
}

// TestReportFindingEndToEnd drives http_request then report_finding against
// a live httptest server to prove the evidence chain closes.
func TestReportFindingEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("reflected: " + r.URL.Query().Get("q")))
	}))
	defer srv.Close()

	scope := scopeForServer(t, srv)
	rec := NewTrafficRecorder(filepath.Join(t.TempDir(), "traffic.jsonl"))
	lim := newRateLimiter(0)
	lim.jitter = 0
	ht := NewHTTPRequestTool(scope, rec, lim, "GET")
	store := loadFindingStore(filepath.Join(t.TempDir(), "findings.json"))
	rf := &reportFindingTool{store: store, recorder: rec}

	// Extract the real traffic_id from the http_request payload.
	res := runFindingTool(t, ht, `{"method":"GET","url":"`+srv.URL+`/search?q=<u>x</u>"}`)
	if res.IsError {
		t.Fatalf("http_request failed: %s", res.Output)
	}
	var p httpPayload
	if err := json.Unmarshal([]byte(res.Output), &p); err != nil {
		t.Fatalf("decode: %v", err)
	}
	body := `{"title":"Reflected input","severity":"medium","asset":"` + srv.URL + `/search","description":"q is reflected","repro_steps":"GET /search?q=<u>x</u>","evidence_traffic_ids":["` + p.TrafficID + `"]}`
	if res := runFindingTool(t, rf, body); res.IsError {
		t.Fatalf("report_finding with real id rejected: %s", res.Output)
	}
	fs := store.list("")
	if len(fs) != 1 || fs[0].EvidenceTrafficIDs[0] != p.TrafficID {
		t.Fatalf("evidence chain broken: %+v", fs)
	}
}
