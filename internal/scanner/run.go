package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/njcx/prajnaeye/internal/agent"
	"github.com/njcx/prajnaeye/internal/app"
	"github.com/njcx/prajnaeye/internal/config"
	"github.com/njcx/prajnaeye/internal/llm"
	"github.com/njcx/prajnaeye/internal/skills"
	"github.com/njcx/prajnaeye/internal/tools"
)

// Tier names the scan intensity.
const (
	TierRecon  = "recon"
	TierActive = "active"
)

// scanDeniedExtra extends the bash deny list in scan mode. Substring
// matching, best effort — recon tier disables bash entirely.
var scanDeniedExtra = []string{
	"shutdown", "reboot", "halt", "poweroff",
	"mkfs", "wipefs", "dd if=", "chmod -R 777 /", "chown -R", ":(){",
	"curl", "wget", "nc ", "ncat", "ssh ", "scp ", "tcpdump",
}

// Options configures a scan run.
type Options struct {
	Target     string // required: domain or http(s):// URL
	ScopeSpec  string // empty: derived from Target
	Tier       string // "recon" (default) | "active"
	OutDir     string
	ConfigPath string
	Model      string
	MaxTurns   int
	Headers    map[string]string // default headers on every request (auth, etc.)
	DiffFrom   string            // previous scan dir: report a findings diff
	WebhookURL string            // POST a scan-finished summary here
	Provider   llm.Provider       // non-nil skips BuildProvider (tests)
	Observer   agent.Observer
}

// Run executes a full scan and returns the compiled report. Even when the
// agent errors mid-scan, a partial report is written and returned.
func Run(ctx context.Context, opts Options) (*Report, error) {
	tier := strings.ToLower(strings.TrimSpace(opts.Tier))
	if tier == "" {
		tier = TierRecon
	}
	if tier != TierRecon && tier != TierActive {
		return nil, fmt.Errorf("invalid tier %q (expected recon or active)", opts.Tier)
	}
	if strings.TrimSpace(opts.Target) == "" {
		return nil, fmt.Errorf("target is required")
	}

	spec := opts.ScopeSpec
	if spec == "" {
		var err error
		if spec, err = scopeFromTarget(opts.Target); err != nil {
			return nil, err
		}
	}
	scope, err := ParseScope(spec)
	if err != nil {
		return nil, err
	}

	session, err := newSession(opts.OutDir)
	if err != nil {
		return nil, err
	}
	startedAt := nowRFC3339()

	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	if opts.Model != "" {
		cfg.Provider.Model = opts.Model
	}

	recorder := NewTrafficRecorder(session.Path("traffic.jsonl"))
	store := loadFindingStore(session.Path("findings.json"))
	limiter := newRateLimiter(time.Duration(cfg.Scanner.RateLimitMS) * time.Millisecond)

	registry, err := buildRegistry(session, scope, recorder, store, limiter, tier, cfg, opts.Headers)
	if err != nil {
		return nil, err
	}

	var lib *skills.Library
	if err := writeSkills(session.Path("skills")); err != nil {
		return nil, err
	}
	skillDirs := []string{
		filepath.Join(session.Cwd, ".prajnaeye", "skills"),
		filepath.Join(session.Cwd, "skills"),
	}
	skillDirs = append(skillDirs, cfg.SkillDirs(session.Dir)...)
	if found, err := skills.LoadAll(skillDirs); err == nil && len(found) > 0 {
		lib = skills.NewLibrary(found)
		registry.Register(skills.NewTool(lib))
	}

	provider := opts.Provider
	if provider == nil {
		if provider, err = app.BuildProvider(cfg); err != nil {
			return nil, err
		}
	}

	maxTurns := opts.MaxTurns
	if maxTurns <= 0 {
		maxTurns = cfg.Agent.MaxTurns
	}

	a := agent.New(agent.Options{
		Provider:         provider,
		Registry:         registry,
		Skills:           lib,
		SystemPrompt:     ScannerSystemPrompt,
		Name:             "prajnaeye-scanner",
		Workspace:        session.Dir,
		MaxTurns:         maxTurns,
		MaxContextTokens: cfg.Agent.MaxContextTokens,
		CompactThreshold: cfg.Agent.CompactThreshold,
		ParallelTools:    true,
		Temperature:      cfg.Provider.Temperature,
		ThinkingBudget:   cfg.Provider.ThinkingBudget,
		MaxTokens:        cfg.Provider.MaxTokens,
		Observer:         opts.Observer,
		Store:            agent.NewStore(session.Path("session.json")),
	})

	summary, askErr := a.Ask(ctx, buildKickoffPrompt(opts.Target, tier, scope, headerNotes(opts.Headers)))

	report := &Report{
		Dir:          session.Dir,
		Target:       opts.Target,
		Tier:         tier,
		ScopeSummary: scope.Summary(),
		StartedAt:    startedAt,
		FinishedAt:   nowRFC3339(),
		Findings:     store.list(""),
		Facts:        append([]Fact(nil), store.Facts...),
		RequestCount: recorder.Count(),
		Usage:        a.Usage(),
		Summary:      summary,
	}
	if opts.DiffFrom != "" {
		if prev, err := LoadPreviousFindings(opts.DiffFrom); err == nil {
			report.Diff = DiffFindings(prev, report.Findings)
		}
	}
	if askErr != nil {
		report.Error = askErr.Error()
	}
	if err := writeReport(session.Dir, report); err != nil {
		return report, fmt.Errorf("scan finished but report write failed: %w", err)
	}
	// Notification never blocks the scan result; failures are surfaced
	// through the report error path only when the scan itself failed.
	webhookURL := opts.WebhookURL
	if webhookURL == "" {
		webhookURL = cfg.Scanner.WebhookURL
	}
	if err := notifyWebhook(ctx, webhookURL, report); err != nil {
		fmt.Fprintf(os.Stderr, "warning: webhook notify failed: %v\n", err)
	}
	if askErr != nil {
		return report, fmt.Errorf("scan aborted: %w", askErr)
	}
	return report, nil
}

// headerNotes describes operator-supplied headers for the kickoff prompt
// without leaking their values.
func headerNotes(headers map[string]string) []string {
	var notes []string
	for k := range headers {
		notes = append(notes, fmt.Sprintf("header %q is sent automatically on every request", k))
	}
	return notes
}

// buildRegistry assembles the scan-mode tool set.
func buildRegistry(session *Session, scope *Scope, rec *TrafficRecorder, store *findingStore, limiter *rateLimiter, tier string, cfg *config.Config, defaultHeaders map[string]string) (*tools.Registry, error) {
	reg := tools.NewRegistry()

	// File tools, jailed to the scan directory.
	tools.NewFileTools(session.Dir).Register(reg)

	// HTTP with tier-gated methods.
	methods := []string{"GET", "HEAD", "OPTIONS"}
	if tier == TierActive {
		methods = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
	}
	ht := NewHTTPRequestTool(scope, rec, limiter, methods...)
	ht.Timeout = time.Duration(cfg.Scanner.RequestTimeoutSecs) * time.Second
	ht.MaxRetries = cfg.Scanner.MaxRetries
	ht.DefaultHeaders = defaultHeaders
	ht.RequireApproval = tier == TierActive && config.Bool(cfg.Scanner.ApprovalGate, true)
	reg.Register(ht)

	// Evidence chain tools.
	reg.RegisterAll(
		&recordFactTool{store: store},
		&reportFindingTool{store: store, recorder: rec},
		&getFindingsTool{store: store},
		&listTrafficTool{recorder: rec},
	)

	// Task tracking.
	if config.Bool(cfg.Tools.EnableTodo, true) {
		todo := tools.NewTodoTool()
		reg.RegisterAll(todo, tools.NewTaskListTool(todo))
	}

	// Bash: recon tier never; active tier opt-in, jailed to scan dir with
	// an extended deny list (no outbound network commands in scan mode:
	// egress must go through http_request for evidence).
	if tier == TierActive && config.Bool(cfg.Scanner.ActiveTierBash, true) {
		bash := tools.NewBashTool(session.Dir)
		enabled := true
		bash.Enabled = &enabled
		bash.TimeoutSeconds = cfg.Tools.BashTimeoutSecs
		bash.Denied = append(append([]string{}, cfg.Tools.BashDenied...), scanDeniedExtra...)
		reg.Register(bash)
	}
	return reg, nil
}

// PrintSummary renders the post-scan console summary.
func PrintSummary(report *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "scan finished: %d request(s), %d finding(s), %d fact(s)\n",
		report.RequestCount, len(report.Findings), len(report.Facts))
	for _, f := range sortedFindings(report.Findings) {
		fmt.Fprintf(&b, "  [%s][%s] %s — %s\n", f.ID, f.Severity, f.Title, f.Asset)
	}
	if report.Error != "" {
		fmt.Fprintf(&b, "note: scan aborted: %s\n", report.Error)
	}
	if report.Diff != nil {
		if s := report.Diff.ConsoleSummary(); s != "" {
			fmt.Fprintf(&b, "%s\n", s)
		}
	}
	return b.String()
}

var _ = os.Getenv // keep os import if unused paths change
