---
name: sqli-detection
description: Detect SQL injection via error-based and minimal differential techniques
when_to_use: active tier, when a parameter likely reaches a database query
enabled: true
---

# SQL Injection Detection (active tier only)

## Workflow

1. **Error-based first** — append `'` to one parameter at a time. A SQL error in the response (syntax error, database driver message, 500 with stack trace) is a strong signal. Record the traffic pair.
2. **Differential test** — for parameters that survive step 1 unchanged, compare:
   - baseline: `pzqx9k`
   - numeric context: `1 AND 1=1` vs `1 AND 1=2` — a meaningful response difference is a blind-injection signal
   - string context: `pzqx9k' AND '1'='1` vs `pzqx9k' AND '1'='2`
3. **Time-based, minimal** — only if steps 1-2 are inconclusive AND the parameter is clearly query-relevant: `1 AND 1=pg_sleep(3)` class payloads, at most once per parameter. A consistent timing difference is evidence.
4. **Classify**
   - visible SQL error or clean differential → high (critical if it reaches auth or returns data)
   - timing-only signal → medium
   - filtered/parameterized (no difference) → not a finding

## Hard rules

- NEVER send data-modifying keywords: DROP, DELETE, UPDATE, INSERT, TRUNCATE, ALTER, GRANT.
- NEVER attempt to read other users' data or dump table contents — detection ends at the differential.
- One payload per request; always compare against your baseline request's traffic_id.
