package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// notifyPayload is the JSON body POSTed to the configured webhook.
type notifyPayload struct {
	Event       string    `json:"event"` // "scan.finished"
	Target      string    `json:"target"`
	Tier        string    `json:"tier"`
	ReportDir   string    `json:"report_dir"`
	Findings    int       `json:"findings"`
	Requests    int       `json:"requests"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	NewFindings []Finding `json:"new_findings,omitempty"`
	Error       string    `json:"error,omitempty"`
	FinishedAt  string    `json:"finished_at"`
}

// notifyWebhook POSTs a scan-finished summary to url. Failures are
// returned but never block the scan (callers log and continue).
func notifyWebhook(ctx context.Context, url string, rp *Report) error {
	if strings.TrimSpace(url) == "" || rp == nil {
		return nil
	}
	p := notifyPayload{
		Event:      "scan.finished",
		Target:     rp.Target,
		Tier:       rp.Tier,
		ReportDir:  rp.Dir,
		Findings:   len(rp.Findings),
		Requests:   rp.RequestCount,
		FinishedAt: rp.FinishedAt,
		Error:      rp.Error,
	}
	for _, f := range rp.Findings {
		switch f.Severity {
		case SeverityCritical:
			p.Critical++
		case SeverityHigh:
			p.High++
		}
	}
	if rp.Diff != nil {
		p.NewFindings = rp.Diff.New
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "PrajnaEye-Scanner/1.0")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
