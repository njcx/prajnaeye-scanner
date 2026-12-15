package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/njcx/prajnaeye/internal/tools"
)

// Severity ranks a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// SeverityRank orders severities for reporting (lower = more severe).
var SeverityRank = map[Severity]int{
	SeverityCritical: 0,
	SeverityHigh:     1,
	SeverityMedium:   2,
	SeverityLow:      3,
	SeverityInfo:     4,
}

// Finding is a reported security issue with mandatory evidence.
type Finding struct {
	ID                 string   `json:"id"`
	Title              string   `json:"title"`
	Severity           Severity `json:"severity"`
	Asset              string   `json:"asset"`
	Description        string   `json:"description"`
	Repro              string   `json:"repro_steps"`
	Evidence           []string `json:"evidence,omitempty"`
	EvidenceTrafficIDs []string `json:"evidence_traffic_ids"`
	ReportedAt         string   `json:"reported_at"`
}

// Fact is a discovered piece of knowledge about the target.
type Fact struct {
	Key        string `json:"key"`
	Value      string `json:"value"`
	Source     string `json:"source,omitempty"`
	RecordedAt string `json:"recorded_at"`
}

// findingStore persists findings and facts to <scanDir>/findings.json.
type findingStore struct {
	mu       sync.Mutex
	path     string
	Findings []Finding `json:"findings"`
	Facts    []Fact    `json:"facts"`
}

func loadFindingStore(path string) *findingStore {
	s := &findingStore{path: path}
	data, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(data, s)
		s.path = path
	}
	return s
}

// save writes the store atomically (tmp file + rename).
func (s *findingStore) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *findingStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *findingStore) addFinding(f Finding) (Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.Findings {
		if existing.Title == f.Title && existing.Asset == f.Asset {
			return f, fmt.Errorf("a finding with the same title and asset already exists (%s)", existing.ID)
		}
	}
	f.ID = fmt.Sprintf("F%03d", len(s.Findings)+1)
	if f.ReportedAt == "" {
		f.ReportedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.Findings = append(s.Findings, f)
	return f, s.saveLocked()
}

func (s *findingStore) addFact(key, value, source string) Fact {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := Fact{Key: key, Value: value, Source: source, RecordedAt: time.Now().UTC().Format(time.RFC3339)}
	for i, existing := range s.Facts {
		if existing.Key == key {
			f.RecordedAt = existing.RecordedAt
			s.Facts[i] = f
			return f
		}
	}
	s.Facts = append(s.Facts, f)
	return f
}

func (s *findingStore) list(severity string) []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, 0, len(s.Findings))
	for _, f := range s.Findings {
		if severity == "" || string(f.Severity) == severity {
			out = append(out, f)
		}
	}
	return out
}

// sortedFindings returns findings ordered by severity rank then ID.
func sortedFindings(fs []Finding) []Finding {
	out := append([]Finding(nil), fs...)
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := SeverityRank[out[i].Severity], SeverityRank[out[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// --- record_fact ---------------------------------------------------------

type recordFactTool struct{ store *findingStore }

func (t *recordFactTool) Name() string { return "record_fact" }

func (t *recordFactTool) Description() string {
	return "Record a discovered fact about the target (technology, endpoint, behavior). Same key updates the previous value. Use this to build up knowledge during the scan."
}

func (t *recordFactTool) Schema() map[string]any {
	return tools.NewSchema().
		Prop("key", "string", "Short stable identifier, e.g. \"tech.frontend\" or \"endpoint.api\".").
		Prop("value", "string", "The discovered value.").
		Prop("source", "string", "Where this came from, e.g. a traffic_id or URL.").
		Require("key", "value").
		Build()
}

func (t *recordFactTool) Run(ctx context.Context, raw json.RawMessage) (tools.Result, error) {
	var args struct {
		Key    string `json:"key"`
		Value  string `json:"value"`
		Source string `json:"source"`
	}
	if err := tools.DecodeArgs(raw, &args); err != nil {
		return tools.Result{}, err
	}
	if err := tools.RequireString("key", args.Key); err != nil {
		return tools.Result{}, err
	}
	if err := tools.RequireString("value", args.Value); err != nil {
		return tools.Result{}, err
	}
	f := t.store.addFact(args.Key, args.Value, args.Source)
	return tools.Result{
		Output:  fmt.Sprintf("fact recorded: %s = %s", f.Key, f.Value),
		Display: fmt.Sprintf("fact %s", f.Key),
	}, nil
}

// --- report_finding ------------------------------------------------------

type reportFindingTool struct {
	store    *findingStore
	recorder *TrafficRecorder
}

func (t *reportFindingTool) Name() string { return "report_finding" }

func (t *reportFindingTool) Description() string {
	return "Report a confirmed security finding. evidence_traffic_ids MUST reference traffic_ids actually returned by http_request (fabricated ids are rejected). Every finding requires at least one real request/response pair as evidence."
}

func (t *reportFindingTool) Schema() map[string]any {
	return tools.NewSchema().
		Prop("title", "string", "Short finding title.").
		PropEnum("severity", "Severity level.", "critical", "high", "medium", "low", "info").
		Prop("asset", "string", "The affected URL or endpoint.").
		Prop("description", "string", "What the issue is and its impact.").
		Prop("repro_steps", "string", "How to reproduce the issue.").
		PropArray("evidence", "string", "Human-readable evidence notes.").
		PropArray("evidence_traffic_ids", "string", "traffic_ids from http_request that prove this finding.").
		Require("title", "severity", "asset", "description", "evidence_traffic_ids").
		Build()
}

func (t *reportFindingTool) Run(ctx context.Context, raw json.RawMessage) (tools.Result, error) {
	var args struct {
		Title              string   `json:"title"`
		Severity           string   `json:"severity"`
		Asset              string   `json:"asset"`
		Description        string   `json:"description"`
		ReproSteps         string   `json:"repro_steps"`
		Evidence           []string `json:"evidence"`
		EvidenceTrafficIDs []string `json:"evidence_traffic_ids"`
	}
	if err := tools.DecodeArgs(raw, &args); err != nil {
		return tools.Result{}, err
	}
	if err := tools.RequireString("title", args.Title); err != nil {
		return tools.Result{}, err
	}
	if err := tools.RequireString("asset", args.Asset); err != nil {
		return tools.Result{}, err
	}
	if err := tools.RequireString("description", args.Description); err != nil {
		return tools.Result{}, err
	}
	if SeverityRank[Severity(args.Severity)] == 0 && args.Severity != "critical" {
		return tools.ErrorResult("invalid severity %q (expected critical, high, medium, low or info)", args.Severity), nil
	}
	if len(args.EvidenceTrafficIDs) == 0 {
		return tools.ErrorResult("evidence_traffic_ids is required: every finding must cite at least one recorded request"), nil
	}
	for _, id := range args.EvidenceTrafficIDs {
		if !t.recorder.Has(id) {
			return tools.ErrorResult("traffic_id %q not found in recorded traffic; use ids returned by http_request (call list_traffic to recall them)", id), nil
		}
	}
	f, err := t.store.addFinding(Finding{
		Title:              args.Title,
		Severity:           Severity(args.Severity),
		Asset:              args.Asset,
		Description:        args.Description,
		Repro:              args.ReproSteps,
		Evidence:           args.Evidence,
		EvidenceTrafficIDs: args.EvidenceTrafficIDs,
	})
	if err != nil {
		return tools.ErrorResult("%v", err), nil
	}
	return tools.Result{
		Output:  fmt.Sprintf("finding %s recorded: [%s] %s", f.ID, f.Severity, f.Title),
		Display: fmt.Sprintf("finding %s [%s]", f.ID, f.Severity),
	}, nil
}

// --- get_findings --------------------------------------------------------

type getFindingsTool struct{ store *findingStore }

func (t *getFindingsTool) Name() string { return "get_findings" }

func (t *getFindingsTool) Description() string {
	return "List reported findings, optionally filtered by severity. Use this before reporting to avoid duplicates."
}

func (t *getFindingsTool) Schema() map[string]any {
	return tools.NewSchema().
		PropEnum("severity", "Optional severity filter.", "critical", "high", "medium", "low", "info").
		Build()
}

func (t *getFindingsTool) Run(ctx context.Context, raw json.RawMessage) (tools.Result, error) {
	var args struct {
		Severity string `json:"severity"`
	}
	if err := tools.DecodeArgs(raw, &args); err != nil {
		return tools.Result{}, err
	}
	fs := t.store.list(args.Severity)
	if len(fs) == 0 {
		return tools.TextResult("no findings recorded" + severitySuffix(args.Severity)), nil
	}
	out, err := json.MarshalIndent(sortedFindings(fs), "", "  ")
	if err != nil {
		return tools.ErrorResult("encode findings: %v", err), nil
	}
	return tools.Result{Output: string(out), Display: fmt.Sprintf("%d findings", len(fs))}, nil
}

func severitySuffix(sev string) string {
	if sev == "" {
		return ""
	}
	return " at severity " + sev
}

// --- list_traffic --------------------------------------------------------

type listTrafficTool struct{ recorder *TrafficRecorder }

func (t *listTrafficTool) Name() string { return "list_traffic" }

func (t *listTrafficTool) Description() string {
	return "List recorded traffic entries (traffic_id, method, url, status), optionally filtered by a URL substring. Use this to recall evidence ids before calling report_finding."
}

func (t *listTrafficTool) Schema() map[string]any {
	return tools.NewSchema().
		Prop("url_contains", "string", "Optional substring to filter URLs.").
		Build()
}

func (t *listTrafficTool) Run(ctx context.Context, raw json.RawMessage) (tools.Result, error) {
	var args struct {
		URLContains string `json:"url_contains"`
	}
	if err := tools.DecodeArgs(raw, &args); err != nil {
		return tools.Result{}, err
	}
	entries := t.recorder.List(args.URLContains)
	if len(entries) == 0 {
		return tools.TextResult("no recorded traffic" + trafficSuffix(args.URLContains)), nil
	}
	type summary struct {
		ID     string `json:"traffic_id"`
		Method string `json:"method"`
		URL    string `json:"url"`
		Status int    `json:"status"`
	}
	out := make([]summary, 0, len(entries))
	for _, e := range entries {
		out = append(out, summary{ID: e.ID, Method: e.Method, URL: e.URL, Status: e.Status})
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return tools.ErrorResult("encode traffic: %v", err), nil
	}
	return tools.Result{Output: string(data), Display: fmt.Sprintf("%d entries", len(out))}, nil
}

func trafficSuffix(sub string) string {
	if sub == "" {
		return ""
	}
	return " matching url containing " + sub
}
