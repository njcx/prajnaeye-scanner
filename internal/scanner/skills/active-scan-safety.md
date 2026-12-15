---
name: active-scan-safety
description: Safety boundaries for active-tier scanning payloads and behavior
when_to_use: active tier, whenever sending any non-GET request or payload
enabled: true
---

# Active Scan Safety

Active tier authorizes NON-DESTRUCTIVE testing inside the declared scope. Nothing else.

## Allowed

- Reflected injection probes (marker strings, harmless tag sequences)
- Error-based and differential SQL injection tests
- Malformed requests to observe error handling
- POST/PUT/PATCH/DELETE only to endpoints that clearly accept them, with test data you invented

## Never

- Destructive payloads: DROP, DELETE, UPDATE, INSERT, TRUNCATE, file writes, command execution chains
- Data exfiltration: reading, copying or transmitting real user data
- Brute force of any kind (credentials, paths, parameters)
- Requests to any host outside the authorized scope (the tool rejects them; do not try to bypass via redirects or encoded URLs)
- Flooding: one request at a time, respect 429/503 responses (the tool backs off; you should slow down too)

## When to stop

- A payload triggers a 500 crash loop → stop that line of testing, record a fact
- The target starts blocking you (403 everywhere) → conclude and report
- You have a clear request/response proof → report and move on; do not keep poking a confirmed issue
