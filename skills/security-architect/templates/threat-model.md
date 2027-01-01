# Threat Model: {{PROJECT}}

## Assets
| Asset | Sensitivity | Where it lives |
|---|---|---|
| {{user credentials}} | {{high}} | {{users table, bcrypt}} |

## Actors
- Anonymous internet user
- Authenticated user (own tenant)
- Malicious tenant / user trying to reach other tenants
- Admin / support staff
- Compromised dependency or CI pipeline
- Malicious app on the same device (mobile)

## Trust boundaries
{{internet → edge/CDN → app → DB / queue / internal services / cloud metadata / third-party APIs}}

## Key flows (STRIDE)

### Flow: {{e.g. Password reset}}
| STRIDE | Abuse case | Existing control | Gap? | Finding |
|---|---|---|---|---|
| Spoofing | {{reset link host poisoning}} | {{APP_URL env used}} | {{no}} | |
| Tampering | | | | |
| Repudiation | | | | |
| Info disclosure | {{user enumeration via response}} | | {{yes}} | {{SA-004}} |
| DoS | | | | |
| Elevation of privilege | | | | |

{{repeat for 3–6 flows: login, signup, payment, upload, admin, cross-tenant access, mobile deep link, LLM tool use}}
