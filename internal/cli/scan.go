package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/njcx/prajnaeye/internal/scanner"
	"github.com/njcx/prajnaeye/internal/tools"
)

// headerFlag collects repeatable -header 'Name: value' flags.
type headerFlag struct{ m map[string]string }

func (h *headerFlag) String() string {
	var parts []string
	for k, v := range h.m {
		parts = append(parts, k+": "+v)
	}
	return strings.Join(parts, ", ")
}

func (h *headerFlag) Set(s string) error {
	i := strings.Index(s, ":")
	if i <= 0 || i == len(s)-1 {
		return fmt.Errorf("expected 'Name: value'")
	}
	h.m[strings.TrimSpace(s[:i])] = strings.TrimSpace(s[i+1:])
	return nil
}

// runScan runs an authorized web security scan against a target.
func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		target    = fs.String("target", "", "target to scan: a domain or http(s):// URL (required)")
		tier      = fs.String("tier", "recon", "scan tier: recon (read-only GET/HEAD/OPTIONS) or active (non-destructive payloads)")
		scope     = fs.String("scope", "", "authorized scope, comma-separated: example.com, *.example.com, 10.0.0.0/8, 127.0.0.1:8080 (default: derived from target)")
		outDir    = fs.String("out", "", "directory for scan artifacts (default: .prajnaeye/scans)")
		configPath = fs.String("config", "", "path to a config file")
		model     = fs.String("model", "", "override the configured model")
		maxTurns  = fs.Int("max-turns", 0, "maximum agent turns (0 = config default)")
		diffFrom  = fs.String("diff", "", "previous scan directory to diff findings against (new/fixed/unchanged)")
		yes       = fs.Bool("yes", false, "skip the interactive approval gate for risky payloads (fail-closed without a prompt)")
		webhook   = fs.String("webhook", "", "POST a scan-finished JSON summary to this URL (overrides config scanner.webhook_url)")
		headers   = headerFlag{m: map[string]string{}}
		showTools = fs.Bool("show-tools", true, "show tool calls")
		thinking  = fs.Bool("thinking", false, "show model reasoning")
	)
	fs.Var(&headers, "header", "default request header, repeatable: -header 'Authorization: Bearer xxx' (per-request headers override)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: prajnaeye scan --target TARGET [--tier recon|active] [--scope SPEC]")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "  Runs an AUTHORIZED security scan. Only use against systems you")
		fmt.Fprintln(os.Stderr, "  are explicitly permitted to test. All requests stay inside --scope")
		fmt.Fprintln(os.Stderr, "  and are recorded as evidence; findings require real traffic ids.")
		fmt.Fprintln(os.Stderr, "")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *target == "" {
		fs.Usage()
		return 2
	}
	fail := func(err error) int { fmt.Fprintf(os.Stderr, "scan: %v\n", err); return 1 }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Interactive approval gate for risky payloads (active tier). --yes or
	// a non-terminal stdin disables the prompt; the gate then fails closed.
	if !*yes && stdinIsTerminal() {
		editor := NewLineEditor()
		ctx = scanner.WithApprovalPrompt(ctx, func(ctx context.Context, q tools.Question) ([]int, bool, error) {
			return questionPrompt(editor)(ctx, q)
		})
	}

	renderer := NewRenderer(os.Stdout, *thinking, *showTools)
	report, err := scanner.Run(ctx, scanner.Options{
		Target:     *target,
		ScopeSpec:  *scope,
		Tier:       *tier,
		OutDir:     *outDir,
		ConfigPath: *configPath,
		Model:      *model,
		MaxTurns:   *maxTurns,
		Headers:    headers.m,
		DiffFrom:   *diffFrom,
		WebhookURL: *webhook,
		Observer:   renderer.Event,
	})
	fmt.Println(scanner.PrintSummary(report))
	if report != nil {
		fmt.Printf("report: %s\n", report.Dir)
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
