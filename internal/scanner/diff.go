package scanner

import (
	"fmt"
	"strings"
)

// Diff compares findings between two scan runs, matched by
// title+asset (the same key used for dedup in report_finding).
type Diff struct {
	New      []Finding `json:"new"`       // present now, absent before
	Fixed    []Finding `json:"fixed"`     // present before, absent now
	Unchanged []Finding `json:"unchanged"` // present in both
}

// findingKey is the stable identity of a finding across runs.
func findingKey(f Finding) string {
	return strings.ToLower(f.Title) + "|" + strings.ToLower(f.Asset)
}

// DiffFindings builds a diff between a previous run's findings and the
// current ones. Either side may be nil.
func DiffFindings(prev, curr []Finding) *Diff {
	prevMap := map[string]Finding{}
	for _, f := range prev {
		prevMap[findingKey(f)] = f
	}
	currMap := map[string]Finding{}
	for _, f := range curr {
		currMap[findingKey(f)] = f
	}

	d := &Diff{}
	for k, f := range currMap {
		if _, ok := prevMap[k]; ok {
			d.Unchanged = append(d.Unchanged, f)
		} else {
			d.New = append(d.New, f)
		}
	}
	for k, f := range prevMap {
		if _, ok := currMap[k]; !ok {
			d.Fixed = append(d.Fixed, f)
		}
	}
	d.New, d.Fixed, d.Unchanged = sortedFindings(d.New), sortedFindings(d.Fixed), sortedFindings(d.Unchanged)
	return d
}

// LoadPreviousFindings reads findings.json from a previous scan directory.
func LoadPreviousFindings(dir string) ([]Finding, error) {
	s := loadFindingStore(joinPath(dir, "findings.json"))
	return s.list(""), nil
}

func joinPath(dir, name string) string {
	if dir == "" {
		return name
	}
	return strings.TrimSuffix(dir, "/") + "/" + name
}

// HasDiff reports whether the diff contains any change.
func (d *Diff) HasDiff() bool {
	return len(d.New) > 0 || len(d.Fixed) > 0
}

// RenderMarkdown renders a diff section for the report.
func (d *Diff) RenderMarkdown() string {
	if d == nil || !d.HasDiff() {
		return ""
	}
	var b strings.Builder
	b.WriteString("## 与上次扫描对比\n\n")
	if len(d.New) > 0 {
		fmt.Fprintf(&b, "**新增 %d 项**：\n\n", len(d.New))
		for _, f := range d.New {
			fmt.Fprintf(&b, "- 🆕 [%s][%s] %s — %s\n", f.ID, f.Severity, f.Title, f.Asset)
		}
		b.WriteString("\n")
	}
	if len(d.Fixed) > 0 {
		fmt.Fprintf(&b, "**已消除 %d 项**：\n\n", len(d.Fixed))
		for _, f := range d.Fixed {
			fmt.Fprintf(&b, "- ✅ [%s][%s] %s — %s\n", f.ID, f.Severity, f.Title, f.Asset)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "共 %d 项未变化。\n\n", len(d.Unchanged))
	return b.String()
}

// ConsoleSummary renders the CLI diff summary.
func (d *Diff) ConsoleSummary() string {
	if d == nil {
		return ""
	}
	return fmt.Sprintf("diff: +%d new, -%d fixed, =%d unchanged", len(d.New), len(d.Fixed), len(d.Unchanged))
}
