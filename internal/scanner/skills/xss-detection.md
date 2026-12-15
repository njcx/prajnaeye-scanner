---
name: xss-detection
description: Detect reflected and DOM-based cross-site scripting with harmless probes
when_to_use: active tier, when a parameter's value is reflected in the response
enabled: true
---

# XSS Detection (active tier only)

## Workflow

1. **Find reflection points** — send a unique marker like `pzqx9k` in each parameter; locate it in the response body. Record reflected parameters via record_fact.
2. **Determine context** — is the marker inside: HTML text, an attribute, a `<script>` block, a comment? The context decides which characters matter.
3. **Probe harmless sequences** — one at a time, observe what is encoded or stripped:
   - `<u>pzqx9k</u>` (tag injection)
   - `"pzqx9k` and `'pzqx9k` (quote breakout in attributes)
   - `"><u>pzqx9k</u>` (attribute escape then tag)
4. **Confirm** — a finding requires a probe that round-trips unencoded into a dangerous position. Compare the request/response pair: that traffic_id is your evidence.
5. **Classify**
   - reflected + needs user interaction → medium (higher if in a default-visible page)
   - reflected in a stored context (e.g. profile name shown to others) → high
   - only fires with unusual encoding/click → low

## Hard rules

- NEVER use payloads that exfiltrate data, call external domains, or execute real JavaScript (`alert`-class markers like `<u>` only).
- NEVER use external callback/oast domains — evidence is the request/response pair itself.
- One probe per request; observe the full response before the next probe.
