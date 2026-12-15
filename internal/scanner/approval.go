package scanner

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/njcx/prajnaeye/internal/tools"
)

// Risky patterns for scan payloads. A request matching any of these in
// active tier pauses for operator approval before it is sent.
var riskyPatterns = []*riskyPattern{
	{
		name: "database write keywords",
		re:   regexp.MustCompile(`(?i)\b(drop|truncate|alter)\s+(table|database|schema|index)\b`),
	},
	{
		name: "destructive statements",
		re:   regexp.MustCompile(`(?i)\b(delete\s+from|insert\s+into|update\s+\w+\s+set|grant\s+\w+\s+to)\b`),
	},
	{
		name: "command execution chains",
		re:   regexp.MustCompile(`(?i)(;|\|\||\$\(|` + "`" + `)\s*(cat|rm|wget|curl|bash|sh|nc|python|perl)\b`),
	},
	{
		name: "file path traversal write",
		re:   regexp.MustCompile(`(?i)(\.\./)+(etc|root|home|var|windows)`),
	},
	{
		name: "template/code injection",
		re:   regexp.MustCompile(`(?i)\{\{.*\}\}|\$\{.*(jndi|env|proc|sys)\b|<%.*%>`),
	},
	{
		name: "SSRF probe to infrastructure",
		re:   regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google|localhost:\d+|file://|gopher://)`),
	},
}

type riskyPattern struct {
	name string
	re   *regexp.Regexp
}

// riskyReason returns the first matched risky pattern in a request's
// combined URL, body and header values, or "".
func riskyReason(url, body string, headers map[string]string) string {
	var sb strings.Builder
	sb.WriteString(url)
	sb.WriteString("\n")
	sb.WriteString(body)
	for _, v := range headers {
		sb.WriteString("\n")
		sb.WriteString(v)
	}
	s := sb.String()
	for _, p := range riskyPatterns {
		if p.re.MatchString(s) {
			return p.name
		}
	}
	return ""
}

// approvalGate asks the operator (via the CLI question prompt when
// available) to approve a flagged request. Returns nil when approved or
// when no interactive prompt is configured (fail-closed: without an
// operator to ask, risky requests are denied).
func approvalGate(ctx context.Context, reason, method, url, body string) error {
	prompt := questionPromptFromCtx(ctx)
	if prompt == nil {
		return fmt.Errorf("request blocked without operator approval: %s (no interactive prompt available)", reason)
	}
	q := tools.Question{
		Text: fmt.Sprintf("approve %s request flagged as %q?\nURL: %s", method, reason, url),
		Mode: "confirm",
	}
	indices, cancelled, err := prompt(ctx, q)
	if err != nil {
		return fmt.Errorf("approval failed: %w", err)
	}
	if cancelled {
		return fmt.Errorf("request blocked: operator cancelled approval (%s)", reason)
	}
	if len(indices) == 0 || indices[0] != 0 {
		return fmt.Errorf("request blocked: operator denied approval (%s)", reason)
	}
	return nil
}

type questionPromptKey struct{}

type questionPromptFn func(context.Context, tools.Question) ([]int, bool, error)

// WithApprovalPrompt attaches an operator prompt usable as the approval
// gate (scan CLI wires the same terminal prompt here).
func WithApprovalPrompt(ctx context.Context, prompt questionPromptFn) context.Context {
	return context.WithValue(ctx, questionPromptKey{}, prompt)
}

func questionPromptFromCtx(ctx context.Context) questionPromptFn {
	fn, _ := ctx.Value(questionPromptKey{}).(questionPromptFn)
	return fn
}
