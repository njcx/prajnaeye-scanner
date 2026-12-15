---
name: finding-evidence
description: Mandatory evidence and severity rules for reporting findings
when_to_use: before and during every report_finding call
enabled: true
---

# Finding Evidence Rules

These rules are mandatory. report_finding rejects fabricated traffic ids.

## Evidence

1. Every finding MUST cite at least one `evidence_traffic_ids` value returned by http_request. If you lost the id, call list_traffic to find it.
2. The cited request/response pair must actually demonstrate the issue: anyone replaying the request must be able to see what you saw.
3. Write repro_steps as an exact recipe: method, URL, parameters, and what in the response proves the issue.
4. `asset` must be a specific URL or endpoint, never just a domain.

## Severity classification

- **critical** — remote code execution, auth bypass, direct database read/write without user interaction
- **high** — stored XSS, SQL injection with data exposure, broken access control exposing other users' data
- **medium** — reflected XSS, missing security headers with real impact, information disclosure of internal structure
- **low** — minor information leaks (version strings, verbose errors), low-impact misconfigurations
- **info** — observations worth recording but not vulnerabilities (interesting endpoints, technologies)

## Honesty

- Never inflate severity. Never report a "possible" issue as confirmed; either prove it with evidence or record it as a fact, not a finding.
- When the scan ends with zero findings, say so plainly. An empty report is a valid outcome.
