# Scoring, Verification & Findings Schema

## Severity rubric

Use the CVSS 4.0 base vector for consistency, then sanity-check against the practical rubric below. If they disagree, explain why in the finding (e.g. "CVSS High, but requires admin access, so it's treated as Medium in context").

| Severity | CVSS 4.0 | Practical meaning | Examples |
|---|---|---|---|
| Critical | 9.0–10.0 | Unauthenticated compromise of the system or of all users' data | Unauth RCE, SQLi on a public endpoint dumping users, a leaked prod cloud admin key, auth bypass to admin, a Supabase service_role key in the frontend |
| High | 7.0–8.9 | Compromise of other users' data/accounts, or RCE needing low privileges | BOLA across tenants, stored XSS in admin views, SSRF to cloud metadata, account takeover via reset flow, JWT alg confusion |
| Medium | 4.0–6.9 | Limited data exposure or needs user interaction / specific conditions | Reflected XSS, CSRF on non-critical actions, user enumeration + no rate limit, IDOR on low-sensitivity data, missing authz on read-only internal data |
| Low | 0.1–3.9 | Minor impact, defence-in-depth gaps | Verbose errors, missing security headers on non-HTML APIs, weak but non-exploitable configs |
| Info | n/a | Hardening recommendations, no direct vulnerability | Missing pinning in a low-risk app, no CSP on a static site |

CVSS 4.0 vector format: `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`. Give the vector and your score. If you're unsure of the exact numeric score, say "≈" and lean on the rubric.

## Confidence
- `confirmed`: exploited live, or the PoC is deterministic from the code with no doubt about reachability.
- `likely`: clear source→sink path in code, not executed; minor uncertainty (e.g. the config in prod is unknown).
- `possible`: suspicious pattern, reachability unclear. Put these in a separate "needs verification" section, never mixed in with confirmed findings.

## False-positive traps (check before reporting)
- Input is validated or typed upstream (schema validators like zod/pydantic/Joi, framework type binding to int/UUID).
- The ORM parameterizes automatically (the query builder's `where({id})` is safe; only raw or literal APIs are risky).
- Template auto-escaping applies (React JSX text, Jinja2 with autoescape, Blade `{{ }}`).
- The code is a test, a fixture, an example, a migration, or dead code.
- The "secret" is a public identifier (Stripe `pk_`, Firebase web apiKey, Google Maps key restricted by referrer, or a public key).
- The vulnerable dependency function isn't used, or it's a devDependency that never ships.
- An auth check exists in middleware or a router group you didn't look at. Search for it before reporting a missing check.
- The "hardcoded password" is a placeholder such as `changeme` in `.env.example`. Note it only if it's a default that ships.

## findings.json schema

```json
{
  "meta": {
    "project": "acme-api",
    "date": "2027-01-01",
    "mode": "full",
    "scope": ["./", "http://localhost:3000"],
    "dast_performed": true,
    "tools": ["semgrep 1.x", "gitleaks 8.x"],
    "commit": "abc1234"
  },
  "findings": [
    {
      "id": "SA-001",
      "title": "IDOR on GET /api/invoices/:id exposes other tenants' invoices",
      "severity": "high",
      "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
      "cvss_score": 7.1,
      "confidence": "confirmed",
      "cwe": "CWE-639",
      "owasp": ["A01:2025 Broken Access Control", "API1:2023 BOLA"],
      "category": "access-control",
      "locations": [{"file": "src/routes/invoices.ts", "line": 42, "end_line": 48}],
      "description": "The handler loads the invoice by primary key without checking that it belongs to the caller's organization.",
      "evidence": "const inv = await Invoice.findByPk(req.params.id)",
      "poc": "curl -H 'Authorization: Bearer <userA>' http://localhost:3000/api/invoices/<id-of-orgB-invoice>  -> 200 with org B data",
      "impact": "Any authenticated user can read every invoice in the system, including customer PII and amounts.",
      "remediation": "Scope the query to the caller's org: `Invoice.findOne({ where: { id, orgId: req.user.orgId } })` and return 404 when it's missing. Add a test for cross-tenant access.",
      "fix_diff": "--- a/src/routes/invoices.ts\n+++ b/src/routes/invoices.ts\n@@\n-const inv = await Invoice.findByPk(req.params.id)\n+const inv = await Invoice.findOne({ where: { id: req.params.id, orgId: req.user.orgId } })",
      "references": ["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
      "sources": ["manual", "dast"],
      "status": "open"
    }
  ]
}
```

Required fields: `id, title, severity, confidence, cwe, locations, description, impact, remediation`. Severity values: `critical|high|medium|low|info`.

## CWE cheat sheet (common)
Access control: CWE-639 (IDOR), CWE-285/862/863 (missing/incorrect authz), CWE-269. Injection: CWE-89 SQLi, CWE-943 NoSQL, CWE-78 OS cmd, CWE-88 arg injection, CWE-94 code, CWE-1336 SSTI, CWE-79 XSS, CWE-611 XXE, CWE-917 expression language. SSRF CWE-918. Path traversal CWE-22, zip slip CWE-23. Deserialization CWE-502. Mass assignment CWE-915. Auth: CWE-287, CWE-307 (no rate limit), CWE-384 (fixation), CWE-640 (reset), CWE-204/203 (enumeration), CWE-347 (JWT sig). Crypto: CWE-327, CWE-330/338 (weak random), CWE-321/798 (hardcoded key/credentials), CWE-295 (cert validation), CWE-916 (weak password hash). Config: CWE-16, CWE-489 (debug), CWE-942 (CORS), CWE-1021 (clickjacking), CWE-209 (error info). Secrets in code CWE-798, logs CWE-532. Race CWE-362/367. Open redirect CWE-601. CSRF CWE-352. Prototype pollution CWE-1321. ReDoS CWE-1333. Resource consumption CWE-770. Mobile storage CWE-312/922, exported component CWE-926, WebView CWE-749.
