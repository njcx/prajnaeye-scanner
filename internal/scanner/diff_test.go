package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func f(title, asset, sev string) Finding {
	return Finding{ID: "F001", Title: title, Asset: asset, Severity: Severity(sev)}
}

func TestDiffFindings(t *testing.T) {
	prev := []Finding{
		f("SQLi in users", "http://t/api", "high"),
		f("XSS in search", "http://t/search", "medium"),
		f("Info leak", "http://t/", "info"),
	}
	curr := []Finding{
		f("SQLi in users", "http://t/api", "high"),   // unchanged
		f("XSS in search", "http://t/search", "low"), // same key, severity changed: still unchanged-key
		f("New SSRF", "http://t/fetch", "critical"),  // new
	}
	d := DiffFindings(prev, curr)
	if len(d.Fixed) != 1 || d.Fixed[0].Title != "Info leak" {
		t.Errorf("fixed = %+v, want Info leak", d.Fixed)
	}
	if len(d.New) != 1 || d.New[0].Title != "New SSRF" {
		t.Errorf("new = %+v, want New SSRF", d.New)
	}
	if len(d.Unchanged) != 2 {
		t.Errorf("unchanged = %d, want 2", len(d.Unchanged))
	}
	if !d.HasDiff() {
		t.Error("HasDiff should be true")
	}
}

func TestDiffKeyCaseInsensitive(t *testing.T) {
	prev := []Finding{f("XSS In Search", "HTTP://T/Search", "medium")}
	curr := []Finding{f("xss in search", "http://t/search", "medium")}
	d := DiffFindings(prev, curr)
	if d.HasDiff() {
		t.Error("same finding with different case should be unchanged")
	}
}

func TestDiffMarkdown(t *testing.T) {
	d := DiffFindings(
		[]Finding{f("Old", "http://t/old", "low")},
		[]Finding{f("New", "http://t/new", "high")},
	)
	md := d.RenderMarkdown()
	for _, want := range []string{"新增 1 项", "已消除 1 项", "New", "Old", "未变化"} {
		if !strings.Contains(md, want) {
			t.Errorf("diff markdown missing %q:\n%s", want, md)
		}
	}
	if s := d.ConsoleSummary(); !strings.Contains(s, "+1 new, -1 fixed") {
		t.Errorf("console summary: %s", s)
	}
	if (DiffFindings(nil, nil)).RenderMarkdown() != "" {
		t.Error("empty diff should render nothing")
	}
}

func TestLoadPreviousFindings(t *testing.T) {
	dir := t.TempDir()
	// Build a previous scan dir with findings.json.
	store := loadFindingStore(filepath.Join(dir, "findings.json"))
	if _, err := store.addFinding(Finding{Title: "prev issue", Severity: "low", Asset: "http://t/", Description: "d", EvidenceTrafficIDs: []string{"t-0001"}}); err != nil {
		t.Fatal(err)
	}
	prev, err := LoadPreviousFindings(dir)
	if err != nil || len(prev) != 1 || prev[0].Title != "prev issue" {
		t.Fatalf("LoadPreviousFindings: %v %+v", err, prev)
	}
	// Missing dir is not an error (empty previous).
	if prev, err := LoadPreviousFindings(filepath.Join(dir, "nope")); err != nil || len(prev) != 0 {
		t.Errorf("missing dir should yield empty, got %v %v", prev, err)
	}
	_ = os.Getenv // silence potential unused import in stubs
}
