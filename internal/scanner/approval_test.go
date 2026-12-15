package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/njcx/prajnaeye/internal/tools"
)

func TestRiskyReason(t *testing.T) {
	cases := []struct {
		name, url, body string
		want            string
	}{
		{"benign", "http://t/search?q=widget", "", ""},
		{"benign marker", "http://t/search?q=pzqx9k", "", ""},
		{"benign differential", "http://t/api?id=1 AND 1=1", "", ""},
		{"drop table", "http://t/api", "id=1; DROP TABLE users", "database write keywords"},
		{"delete from", "http://t/api", "id=1; DELETE FROM users WHERE 1=1", "destructive statements"},
		{"command chain", "http://t/cmd", "cmd=cat /etc/passwd", ""},
		{"command chain semi", "http://t/cmd", "x=$(bash -i)", "command execution chains"},
		{"metadata ssrf", "http://t/fetch?url=http://169.254.169.254/latest/meta-data", "", "SSRF probe to infrastructure"},
		{"traversal", "http://t/download?file=../../../../etc/passwd", "", "file path traversal write"},
		{"ssti", "http://t/render", "tpl={{7*7}}", "template/code injection"},
		{"jndi", "http://t/lookup", "name=${jndi:ldap://x}", "template/code injection"},
	}
	for _, c := range cases {
		got := riskyReason(c.url, c.body, nil)
		if got != c.want {
			t.Errorf("%s: riskyReason = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestApprovalGateFailClosed(t *testing.T) {
	// No prompt in ctx: risky requests are denied.
	err := approvalGate(context.Background(), "database write keywords", "POST", "http://t/api", "x")
	if err == nil || !strings.Contains(err.Error(), "blocked without operator approval") {
		t.Errorf("expected fail-closed denial, got: %v", err)
	}
}

func TestApprovalGateDeny(t *testing.T) {
	ctx := WithApprovalPrompt(context.Background(), func(ctx context.Context, q tools.Question) ([]int, bool, error) {
		// Operator selects "No" (index 1).
		return []int{1}, false, nil
	})
	err := approvalGate(ctx, "test", "POST", "http://t/", "")
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("expected denial, got: %v", err)
	}
}

func TestApprovalGateApprove(t *testing.T) {
	ctx := WithApprovalPrompt(context.Background(), func(ctx context.Context, q tools.Question) ([]int, bool, error) {
		if q.Mode != "confirm" || !strings.Contains(q.Text, "POST") {
			t.Errorf("unexpected question: %+v", q)
		}
		return []int{0}, false, nil
	})
	if err := approvalGate(ctx, "test", "POST", "http://t/", ""); err != nil {
		t.Errorf("expected approval, got: %v", err)
	}
}

func TestHTTPRequestApprovalFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tool, _ := newTestTool(t, scopeForServer(t, srv), "GET", "POST")
	tool.RequireApproval = true

	// Denied approval -> request blocked, nothing recorded.
	denied := WithApprovalPrompt(context.Background(), func(ctx context.Context, q tools.Question) ([]int, bool, error) {
		return []int{1}, false, nil
	})
	res, err := tool.Run(denied, jsonPOST(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Output, "denied") {
		t.Fatalf("denied request should be blocked: %s", res.Output)
	}
	if tool.Recorder.Count() != 0 {
		t.Errorf("blocked request must not be recorded, count=%d", tool.Recorder.Count())
	}

	// Approved request goes through.
	approved := WithApprovalPrompt(context.Background(), func(ctx context.Context, q tools.Question) ([]int, bool, error) {
		return []int{0}, false, nil
	})
	res, err = tool.Run(approved, jsonPOST(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("approved request failed: %s", res.Output)
	}
	if tool.Recorder.Count() != 1 {
		t.Errorf("approved request should be recorded, count=%d", tool.Recorder.Count())
	}

	// Benign requests never trigger the gate even in active tier.
	benign := WithApprovalPrompt(context.Background(), func(ctx context.Context, q tools.Question) ([]int, bool, error) {
		t.Error("benign request should not trigger approval")
		return nil, true, nil
	})
	res, err = tool.Run(benign, []byte(`{"method":"GET","url":"`+srv.URL+`/search?q=widget"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("benign request failed: %s", res.Output)
	}
}

func jsonPOST(t *testing.T, srvURL string) []byte {
	t.Helper()
	return []byte(`{"method":"POST","url":"` + srvURL + `/api","body":"id=1; DROP TABLE users"}`)
}
