package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderMarkdown(t *testing.T) {
	rp := &Report{
		Target:  "http://127.0.0.1:8080",
		Tier:    "active",
		Findings: []Finding{
			{ID: "F002", Title: "Reflected XSS", Severity: "medium", Asset: "http://t/search", EvidenceTrafficIDs: []string{"t-0003"}},
			{ID: "F001", Title: "SQLi", Severity: "high", Asset: "http://t/api", EvidenceTrafficIDs: []string{"t-0001", "t-0002"}},
		},
		Facts: []Fact{{Key: "tech.server", Value: "nginx", Source: "t-0001"}},
	}
	md := renderMarkdown(rp)
	// Severity sort: high before medium.
	if strings.Index(md, "SQLi") > strings.Index(md, "Reflected XSS") {
		t.Error("findings should be sorted by severity")
	}
	for _, want := range []string{"安全扫描报告", "t-0001", "tech.server", "nginx", "F001"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	empty := renderMarkdown(&Report{Target: "x"})
	if !strings.Contains(empty, "无已证实发现") {
		t.Error("empty report should state zero findings")
	}
}

func TestWriteReport(t *testing.T) {
	dir := t.TempDir()
	rp := &Report{
		Target:  "http://t",
		Tier:    "recon",
		Findings: []Finding{{ID: "F001", Title: "x", Severity: "low", Asset: "a", Description: "d", EvidenceTrafficIDs: []string{"t-0001"}}},
	}
	if err := writeReport(dir, rp); err != nil {
		t.Fatalf("writeReport: %v", err)
	}
	for _, name := range []string{"report.md", "report.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s not written: %v", name, err)
		}
	}
	var back Report
	data, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("report.json does not round-trip: %v", err)
	}
	if len(back.Findings) != 1 || back.Findings[0].ID != "F001" {
		t.Errorf("round-trip mismatch: %+v", back.Findings)
	}
}

func TestWriteSkills(t *testing.T) {
	dir := t.TempDir()
	if err := writeSkills(dir); err != nil {
		t.Fatalf("writeSkills: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) < 6 {
		t.Fatalf("expected >=6 embedded skills, got %d", len(entries))
	}
	for _, want := range []string{"web-recon.md", "finding-evidence.md", "active-scan-safety.md"} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			t.Errorf("skill %s not written: %v", want, err)
		}
	}
	// Existing files must not be overwritten.
	override := filepath.Join(dir, "web-recon.md")
	if err := os.WriteFile(override, []byte("custom"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = writeSkills(dir)
	data, _ := os.ReadFile(override)
	if string(data) != "custom" {
		t.Error("writeSkills must not overwrite existing files")
	}
}

func TestScopeFromTarget(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"https://example.com", "example.com"},
		{"http://127.0.0.1:8080", "127.0.0.1:8080"},
		{"http://example.com:443/x", "example.com:443"},
	}
	for _, c := range cases {
		got, err := scopeFromTarget(c.in)
		if err != nil || got != c.want {
			t.Errorf("scopeFromTarget(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	if _, err := scopeFromTarget("http://"); err == nil {
		t.Error("empty host should fail")
	}
}

func TestBuildKickoffPrompt(t *testing.T) {
	s := mustParseScope(t, "127.0.0.1:8080")
	p := buildKickoffPrompt("http://127.0.0.1:8080", "active", s, nil)
	for _, want := range []string{"127.0.0.1:8080", "active", "web-recon", "report_finding", "Chinese"} {
		if !strings.Contains(p, want) {
			t.Errorf("kickoff prompt missing %q", want)
		}
	}
	// Auth notes must describe headers without leaking values.
	p = buildKickoffPrompt("http://127.0.0.1:8080", "recon", s, []string{`header "Authorization" is sent automatically on every request`})
	if !strings.Contains(p, "Authentication context") || !strings.Contains(p, "Authorization") {
		t.Errorf("kickoff prompt missing auth note: %s", p)
	}
	if strings.Contains(p, "Bearer") {
		t.Error("auth note must not leak header values")
	}
}
