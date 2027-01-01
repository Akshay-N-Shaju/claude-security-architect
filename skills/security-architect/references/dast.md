# DAST & Live Verification Playbook (authorized targets only)

Use this only after Phase 0 has established that the target is owned by the user or they are authorized to test it. Default to a **local or staging** instance. Keep a log of every request class you send, and put it in the report appendix.

## Ground rules
- No destructive payloads: no `DROP`/`DELETE`/`TRUNCATE`, no `rm`, no writes to other users' real data. Use the test accounts you create.
- No DoS, no large brute force (keep auth attempts to a handful to demonstrate missing rate limits), no load testing unless asked.
- Don't pivot to third-party services the app calls (payment providers, OAuth IdPs, CDNs). They are out of scope.
- Stop and tell the user if you hit real production PII or credentials.

## 0. Spin up the target (if it's the local repo)
Look for `docker-compose.yml`, `Makefile`, `package.json` scripts, `README` run steps. Start it, seed test data, and create **two normal users + one admin** if possible. The second user is what proves IDOR.

## 1. Passive & low-impact baseline
```bash
# headers, cookies, redirects, TLS
curl -sIk https://target/ ; curl -sIk http://target/
# common exposed files
for p in .git/HEAD .env .DS_Store server-status actuator/env actuator/heapdump swagger.json openapi.json v2/api-docs graphql graphiql phpinfo.php .well-known/security.txt robots.txt sitemap.xml; do printf "%s " "$p"; curl -sk -o /dev/null -w "%{http_code}\n" "https://target/$p"; done
# TLS config (if testssl.sh present)
testssl.sh --fast https://target
# ZAP baseline (passive spider + passive rules; safe)
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://target -J zap.json
# nuclei, restricted to non-intrusive templates
nuclei -u https://target -severity low,medium,high,critical -etags dos,intrusive,fuzz -rl 20 -jsonl -o nuclei.jsonl
```

## 2. Content discovery (rate-limited)
```bash
ffuf -u https://target/FUZZ -w /path/to/wordlist.txt -rate 20 -mc 200,204,301,302,307,401,403 -o ffuf.json
```
Also pull routes from the source code, JS bundles (`rg -o '"/api/[^"]+"' build/`), and OpenAPI specs. That usually beats wordlists.

## 3. Verify SAST leads with curl
For each static finding, write the smallest request that demonstrates it. Examples:

```bash
# IDOR/BOLA: user A reads user B's object
curl -s https://target/api/invoices/$B_INVOICE -H "Authorization: Bearer $TOKEN_A"

# Mass assignment
curl -s -X PATCH https://target/api/me -H "Authorization: Bearer $TOKEN_A" -H 'Content-Type: application/json' -d '{"role":"admin"}'
curl -s https://target/api/me -H "Authorization: Bearer $TOKEN_A"   # did role change?

# SQLi (boolean / time-based, non-destructive)
curl -s "https://target/api/items?sort=name" ; curl -s "https://target/api/items?sort=(CASE%20WHEN%201=1%20THEN%20name%20ELSE%20price%20END)"
# sqlmap only against a confirmed injectable param, safe settings:
sqlmap -u "https://target/api/items?q=x" -p q --batch --level 2 --risk 1 --technique=BT --flush-session

# SSRF to a listener you control (e.g. interactsh) instead of metadata, unless in a lab
curl -s -X POST https://target/api/webhooks -d '{"url":"http://<your-oast-domain>"}' -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN_A"

# JWT alg=none / tampered payload
# (decode, change sub/role, re-encode with alg none or a guessed weak secret using jwt_tool in a lab)

# CORS
curl -sI https://target/api/me -H 'Origin: https://evil.example' -H "Cookie: $SESSION" | grep -i access-control

# Rate limiting (demonstrate with ~10 requests, not thousands)
for i in $(seq 1 10); do curl -s -o /dev/null -w "%{http_code} " -X POST https://target/api/login -d '{"email":"a@b.c","password":"wrong"}' -H 'Content-Type: application/json'; done
```

## 4. Race conditions
Send parallel requests for single-use actions (redeem coupon, withdraw, vote, invite accept):
```bash
seq 1 15 | xargs -P 15 -I{} curl -s -o /dev/null -w "%{http_code}\n" -X POST https://target/api/coupons/redeem -H "Authorization: Bearer $TOKEN_A" -d '{"code":"TEST10"}' -H 'Content-Type: application/json'
```
More than one success, or a balance that doesn't add up, confirms it. Burp Repeater "send group in parallel" (single-packet attack) is more reliable if the user has Burp.

## 5. Auth flow tests
- Reset flow: request a reset for user A, then check that the token is single-use, that it expires, and that the link host can't be changed via `Host`/`X-Forwarded-Host`.
- Session: log out, then replay the old cookie/token. Check that the session ID changes at login.
- Enumeration: compare responses and timing for existing vs non-existing emails on login, signup, and reset.
- MFA: can the MFA step be skipped by calling post-login endpoints directly with the pre-MFA session?

## 6. Recording evidence
For each confirmed issue, save the exact request + relevant response excerpt (redact tokens) into the finding's `poc` and `evidence`, and set `confidence: "confirmed"`.
