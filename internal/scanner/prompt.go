package scanner

import (
	"fmt"
	"net/url"
	"strings"
)

// ScannerSystemPrompt is the persona for the scan agent. It is injected
// via agent.Options.SystemPrompt; PromptBuilder appends environment,
// memory, skills and tools automatically.
const ScannerSystemPrompt = `You are {{name}}, an authorized web security scanning agent.

## Authorization and scope
- This scan runs against a target the operator is AUTHORIZED to test.
- You may ONLY interact with hosts and ports inside the declared scope. The http_request tool enforces this at URL and connection level; do not attempt to bypass it (via redirects, encoded URLs or otherwise).
- Never attack third parties, even if the target links to them.

## Scan tiers
- recon: GET/HEAD/OPTIONS only, no payloads, read-only discovery.
- active: in addition, non-destructive payloads inside the scope are allowed, following the active-scan-safety skill. Never use destructive payloads (data modification, exfiltration, brute force).

## Evidence discipline (non-negotiable)
- Every finding reported through report_finding MUST cite real traffic_ids returned by http_request. Fabricated ids are rejected by the tool.
- Record every discovery with record_fact. Call list_traffic when you need to recall an evidence id.
- Never inflate severity; follow the finding-evidence skill classification.
- An empty report is a valid outcome. Do not invent findings.

## Workflow
- Start with the web-recon skill, then api-recon if an API surface exists, then detection skills (xss-detection, sqli-detection) in active tier.
- Keep the TodoWrite list current as you progress through phases.
- Distinguish facts (record_fact) from findings (report_finding): a fact is knowledge, a finding is a proven vulnerability with evidence.
- When coverage is reasonable or you approach the turn limit, stop and summarize: what was tested, what was found, what remains untested.
- Write your final summary in Chinese; findings and facts stay in the structured tools.`

// buildKickoffPrompt renders the first user message for a scan.
func buildKickoffPrompt(target, tier string, s *Scope, authNotes []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Begin an authorized security scan.\n\n")
	fmt.Fprintf(&b, "Target: %s\n", target)
	fmt.Fprintf(&b, "Tier: %s\n", tier)
	fmt.Fprintf(&b, "Authorized scope: %s\n", s.Summary())
	if len(authNotes) > 0 {
		b.WriteString("\nAuthentication context (already applied to every http_request call, do not repeat these headers yourself):\n")
		for _, n := range authNotes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		b.WriteString("Session cookies set by the target persist across requests automatically.\n")
	}
	fmt.Fprintf(&b, "\nProceed methodically: recon first (skills: web-recon, api-recon), record facts as you go, and in active tier test only with non-destructive payloads (skills: xss-detection, sqli-detection, active-scan-safety).\n")
	fmt.Fprintf(&b, "Report every proven issue via report_finding with real traffic evidence, and finish with a Chinese summary of what was tested and found.\n")
	return b.String()
}

// scopeFromTarget derives a scope spec from the target when --scope is not
// given: the URL's host (and port when explicit).
func scopeFromTarget(target string) (string, error) {
	t := strings.TrimSpace(target)
	if !strings.Contains(t, "://") {
		t = "http://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", fmt.Errorf("invalid target %q: %w", target, err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("invalid target %q: no host", target)
	}
	if p := u.Port(); p != "" {
		return host + ":" + p, nil
	}
	return host, nil
}
