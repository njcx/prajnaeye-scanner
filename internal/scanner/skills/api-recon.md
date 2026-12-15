---
name: api-recon
description: Discover API endpoints, documentation and structure on a web target
when_to_use: after web-recon, when the target exposes or may expose an API
enabled: true
---

# API Recon

Map the API surface before testing it.

## Steps

1. **Documentation probes** — GET these paths and record any that return JSON/HTML docs:
   /openapi.json, /openapi.yaml, /swagger.json, /swagger/, /api-docs, /graphql, /api/v1/, /api/v2/
2. **Parse discovered specs** — an OpenAPI/Swagger document is a full endpoint inventory: record every path, method and parameter with record_fact (key: `endpoint.<n>`).
3. **JavaScript extraction** — fetch linked JS files; grep them for URL-like strings (`/api/...`, fetch/axios calls). Record candidates.
4. **Method behavior** — for interesting endpoints, an OPTIONS request may reveal allowed methods; a 405 response to GET hints the endpoint exists with another verb.
5. **Error shape** — trigger one malformed request per endpoint (e.g. missing param) and record the error format; consistent error shapes help later detection skills.

## Rules

- GET/HEAD/OPTIONS only in recon tier; in active tier you may use the verbs the API documents.
- Distinguish 404 (no endpoint) from 405 (wrong verb) from 401/403 (exists, gated). All three are facts worth recording.
- Do not spam: one probe per path, respect the rate limiter.
