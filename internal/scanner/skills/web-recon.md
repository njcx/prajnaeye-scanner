---
name: web-recon
description: Passive and lightweight active reconnaissance of a web target (content discovery, fingerprinting, common paths)
when_to_use: at the start of every scan, before any detection skills
enabled: true
---

# Web Recon

Systematic first pass over the target. Read-only: GET/HEAD only.

## Steps

1. **Baseline fetch** — GET the root `/` and record: status, headers, title, framework hints (Server, X-Powered-By, CSP, cookies).
2. **robots.txt & sitemap.xml** — fetch both; every Disallow entry is a discovery lead. Record each as a fact via record_fact.
3. **Common paths** — probe these with GET (a 200/301/302/403 is interesting; 404 is not):
   /admin, /login, /backup, /.git/, /.env, /.svn/, /phpinfo.php, /server-status, /api, /docs, /swagger, /actuator
4. **Fingerprint** — from headers and body, record technologies: server, language, framework, CMS. Store in record_fact with keys like `tech.server`, `tech.frontend`.
5. **Link extraction** — from HTML responses, extract internal links and script src URLs; these are your endpoint candidates.

## Rules

- One request at a time per host; the http_request tool rate limits for you.
- 403 responses deserve a fact (`discovery.blocked_path`) but not brute force.
- Never guess at file contents; only record what responses actually say.
- Record every discovery with record_fact before moving on.
