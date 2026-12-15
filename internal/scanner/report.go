package scanner

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/njcx/prajnaeye/internal/llm"
)

// embeddedSkills carries the built-in security skills; they are written
// into each scan directory and picked up by skills.LoadAll.
//
//go:embed skills/*.md
var embeddedSkills embed.FS

// writeSkills copies embedded skills into dir, leaving existing files
// untouched (user-provided files win).
func writeSkills(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := embeddedSkills.ReadDir("skills")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		dst := filepath.Join(dir, e.Name())
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		data, err := embeddedSkills.ReadFile("skills/" + e.Name())
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// Report is the final scan artifact, rendered as report.md + report.json.
type Report struct {
	Dir          string   `json:"dir"`
	Target       string   `json:"target"`
	Tier         string   `json:"tier"`
	ScopeSummary string   `json:"scope"`
	StartedAt    string   `json:"started_at"`
	FinishedAt   string   `json:"finished_at"`
	Findings     []Finding `json:"findings"`
	Facts        []Fact    `json:"facts"`
	RequestCount int      `json:"request_count"`
	Usage        llm.Usage `json:"usage"`
	Summary      string   `json:"summary"`
	Error        string   `json:"error,omitempty"`
	Diff         *Diff    `json:"diff,omitempty"`
}

// renderMarkdown renders the human-readable report.
func renderMarkdown(rp *Report) string {
	var b strings.Builder
	b.WriteString("# 安全扫描报告\n\n")
	b.WriteString("| 字段 | 值 |\n|---|---|\n")
	fmt.Fprintf(&b, "| 目标 | %s |\n", rp.Target)
	fmt.Fprintf(&b, "| 级别 | %s |\n", rp.Tier)
	fmt.Fprintf(&b, "| 授权范围 | %s |\n", rp.ScopeSummary)
	fmt.Fprintf(&b, "| 开始时间 | %s |\n", rp.StartedAt)
	fmt.Fprintf(&b, "| 结束时间 | %s |\n", rp.FinishedAt)
	fmt.Fprintf(&b, "| 请求数 | %d |\n", rp.RequestCount)
	fmt.Fprintf(&b, "| 发现数 | %d |\n\n", len(rp.Findings))

	if rp.Error != "" {
		fmt.Fprintf(&b, "> ⚠ 扫描未正常结束：%s\n\n", rp.Error)
	}

	if strings.TrimSpace(rp.Summary) != "" {
		b.WriteString("## 摘要\n\n")
		b.WriteString(rp.Summary)
		b.WriteString("\n\n")
	}

	b.WriteString("## 发现\n\n")
	if len(rp.Findings) == 0 {
		b.WriteString("无已证实发现。\n\n")
	} else {
		for _, f := range sortedFindings(rp.Findings) {
			fmt.Fprintf(&b, "### [%s][%s] %s\n\n", f.ID, f.Severity, f.Title)
			fmt.Fprintf(&b, "- **资产**：%s\n", f.Asset)
			fmt.Fprintf(&b, "- **描述**：%s\n", f.Description)
			if f.Repro != "" {
				fmt.Fprintf(&b, "- **复现**：%s\n", f.Repro)
			}
			if len(f.EvidenceTrafficIDs) > 0 {
				fmt.Fprintf(&b, "- **证据**：%s\n", strings.Join(f.EvidenceTrafficIDs, ", "))
			}
			b.WriteString("\n")
		}
	}

	if rp.Diff != nil {
		if md := rp.Diff.RenderMarkdown(); md != "" {
			b.WriteString(md)
		}
	}

	if len(rp.Facts) > 0 {
		b.WriteString("## 事实清单\n\n")
		b.WriteString("| 键 | 值 | 来源 |\n|---|---|---|\n")
		for _, f := range rp.Facts {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", f.Key, f.Value, f.Source)
		}
		b.WriteString("\n")
	}

	b.WriteString("## 统计\n\n")
	fmt.Fprintf(&b, "- HTTP 请求数：%d\n", rp.RequestCount)
	fmt.Fprintf(&b, "- 输入 token：%d，输出 token：%d\n", rp.Usage.InputTokens, rp.Usage.OutputTokens)
	if len(rp.Findings) > 0 {
		counts := map[string]int{}
		for _, f := range rp.Findings {
			counts[string(f.Severity)]++
		}
		var parts []string
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if counts[sev] > 0 {
				parts = append(parts, fmt.Sprintf("%s×%d", sev, counts[sev]))
			}
		}
		fmt.Fprintf(&b, "- 严重级别分布：%s\n", strings.Join(parts, "，"))
	}
	return b.String()
}

// writeReport persists report.md and report.json (atomic write) into dir.
func writeReport(dir string, rp *Report) error {
	data, err := json.MarshalIndent(rp, "", "  ")
	if err != nil {
		return err
	}
	jsonPath := filepath.Join(dir, "report.json")
	tmp := jsonPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, jsonPath); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(renderMarkdown(rp)), 0o644)
}

func nowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }
