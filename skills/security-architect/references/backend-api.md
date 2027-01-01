# Backend & API Security Playbook

Mapped to OWASP Top 10 2025 and OWASP API Security Top 10 2023. For each class you get: what to look for, how to find it quickly, how to confirm it, and what the fix looks like. Language-specific sink names are in `stacks.md`.

## Contents
1. Broken access control (IDOR/BOLA, BFLA, tenant isolation)
2. Authentication & session management
3. JWT / OAuth / OIDC
4. Injection (SQL, NoSQL, command, template, LDAP, XPath, header)
5. SSRF
6. Insecure deserialization
7. Mass assignment / excessive data exposure
8. File handling (upload, path traversal, zip slip)
9. Business logic & race conditions
10. Cryptography
11. Security misconfiguration & error handling
12. Rate limiting & resource consumption
13. Logging, monitoring, and sensitive data in logs

---

## 1. Broken access control (most common critical finding)

**Look for**
- Handlers that take an identifier (`:id`, `?userId=`, `orgId` in the body) and load a record without constraining by the current user or tenant.
  - Bad: `Invoice.findById(req.params.id)`
  - Good: `Invoice.findOne({ _id: id, orgId: req.user.orgId })`
- Role checks in the frontend only, or in some routes but not their siblings (e.g. `GET /admin/users` protected, `DELETE /admin/users/:id` not).
- Authorization decided from client-supplied data (`role` header, `isAdmin` in the JWT payload without a signature check, `X-User-Id`).
- Indirect references: export/download endpoints, signed URL generators, report jobs, websocket channels, GraphQL nested resolvers.
- Alternative paths to the same data: `/api/v1/` without checks while `/api/v2/` has them, HTTP method override (`X-HTTP-Method-Override`), trailing-slash or case variants in path-based auth.

**Find fast**
- List all routes, then list the auth middleware and decorators, and diff the two lists.
- Grep for `findById`, `get(`, `.find(`, `WHERE id =` in handlers, and check each for an owner or tenant predicate.

**Confirm**: two accounts (A, B). As A, request B's object ID. Any data returned or change applied is a confirmed BOLA.

**Fix**: enforce ownership in the data-access layer (scoped queries or a policy object such as Pundit, CASL, or Spring `@PreAuthorize` with an ownership SpEL), deny by default, and add a regression test per route.

## 2. Authentication & session management

**Check**
- Password storage: bcrypt/scrypt/argon2id with a sane cost. Not MD5, SHA-*, or unsalted hashes.
- Login: generic error messages (no user enumeration by message, status code, or timing), rate limiting or lockout, MFA enforcement where promised.
- Password reset: token generated with a CSPRNG and ≥128 bits, single use, expires in ≤1 hour, invalidated on password change, not leaked in the Referer header or logs. The reset link host must not be built from the `Host` header (host-header poisoning).
- Sessions: rotated on login and privilege change (fixation), invalidated server-side on logout, cookies `HttpOnly; Secure; SameSite=Lax|Strict`, sensible idle and absolute timeouts.
- "Remember me" tokens, API keys: hashed at rest, scoped, revocable.
- Registration: can I register `admin@target.com` or take over an existing account via case or unicode normalization (`Admin@` vs `admin@`)? Is email verified before privileges are granted?
- CSRF: cookie-authenticated state-changing routes need CSRF tokens or SameSite plus origin checks. Pure bearer-token APIs are exempt.

## 3. JWT / OAuth / OIDC

**JWT**
- Verification actually happens (`jwt.decode` without verify is a common bug), with an explicit algorithm allowlist. Reject `none`, and watch for algorithm confusion (RS256 public key used as an HS256 secret).
- The secret isn't weak or hardcoded (`secret`, `changeme`, a value in the repo). Check `exp`, `nbf`, `iss`, and `aud`.
- `kid` and `jku`/`x5u` headers not used to fetch keys from attacker-controlled locations or file paths.
- No sensitive data in the payload (it's base64, not encrypted). There's a revocation story for long-lived tokens.

**OAuth/OIDC**
- `state` parameter present and validated (login CSRF). PKCE for public clients (mobile, SPA).
- `redirect_uri` matched exactly, with no prefix or wildcard matching, no open redirects on the allowed host.
- ID token signature, `aud`, and `nonce` validated. Accounts are linked by verified email only (an unverified email from the IdP enables account takeover).
- Implicit flow not used. Tokens not stored in localStorage when avoidable.

## 4. Injection

General rule: **any string concatenation or interpolation into an interpreter** (SQL, shell, template, query DSL, regex, XML, LDAP) with data from a request, file, header, or DB-stored user content is a lead.

- **SQL**: raw queries with f-strings, `+`, `${}`, `format()`; ORM escape hatches (`raw()`, `extra()`, `Sequelize.literal`, `knex.raw`, `$queryRawUnsafe`, `createNativeQuery` with concat); dynamic `ORDER BY` or column names (can't be parameterized, so they need an allowlist).
- **NoSQL**: Mongo queries built from objects in the request body (`{ "password": { "$ne": null } }`), `$where`, `mapReduce`, and `$regex` from user input (ReDoS too).
- **OS command**: `exec`, `system`, `popen`, `child_process.exec`, `Runtime.exec` with a shell string, `subprocess(..., shell=True)`. Also argument injection (`--output=/etc/...`, `-o` for curl/git/ffmpeg/ImageMagick) even when no shell is used.
- **SSTI**: user input passed as the *template* rather than as template data (`render_template_string(user)`, `Template(user).render()`, `new Function`, Handlebars/Pug/EJS/Twig/Freemarker/Velocity compile of user strings).
- **Header/CRLF & log injection**: user input in response headers, redirects, and log lines.
- **XXE**: XML parsers with external entities enabled (Java `DocumentBuilderFactory` defaults, `lxml` with `resolve_entities`, .NET `XmlDocument` in old versions). Also SVG, DOCX, and XLSX uploads.

**Confirm** with benign payloads that show control without damage: `' OR '1'='1` changing the result count, `SLEEP(3)`/`pg_sleep(3)` timing, `{{7*7}}` → `49`, `;id` in a lab only, `$(sleep 3)`.

**Fix**: parameterized queries, allowlists for identifiers, argument arrays without a shell plus `--` separators, sandboxed templates that never compile user input, and parsers hardened against XXE.

## 5. SSRF

**Sources**: webhook URLs, "import from URL", avatar/image fetchers, link previews, PDF/HTML renderers (wkhtmltopdf, headless Chrome), XML/SVG processors, OAuth/OIDC discovery URLs, S3/GCS URLs given by users.

**Check**
- Is there an allowlist of hosts? Denylist-only checks get bypassed via `127.1`, `0`, `[::]`, `2130706433`, DNS rebinding, redirects (the check passes, then a 302 to `169.254.169.254`), `@` in URLs, and alternative schemes (`file://`, `gopher://`, `dict://`).
- Is the resolved IP checked *at connect time* (not just at validation time), and are redirects re-validated?
- Cloud metadata reachable? (IMDSv1 on AWS is the classic credential theft path.)

**Fix**: an allowlist where possible, otherwise resolve the host, reject private/link-local/loopback ranges, pin the IP for the connection, disable redirects or re-validate each hop, use a separate egress proxy, and enforce IMDSv2.

## 6. Insecure deserialization

Sinks: Python `pickle`, `yaml.load` (non-safe), `jsonpickle`, `shelve`; Java `ObjectInputStream`, XStream, Jackson default typing, SnakeYAML `new Yaml()` on old versions; .NET `BinaryFormatter`, `TypeNameHandling != None` in Json.NET; PHP `unserialize` (and `phar://`); Ruby `Marshal.load`, `YAML.load` (Psych < 4); Node `node-serialize`, `funcster`, `vm` with user input.

Any of these on data an attacker can influence (cookies, caches, queues, uploads) is potentially RCE. Fix: switch to data-only formats (JSON) with schema validation, or sign and verify before deserializing.

## 7. Mass assignment & excessive data exposure

- Request body bound straight into a model: `User.create(req.body)`, `Model(**request.json)`, Rails without strong params, Spring binding to entity classes, Laravel `$guarded = []`.
- Responses serialize whole entities: password hashes, reset tokens, internal flags, other users' emails in list endpoints. Check the serializers/DTOs, and check what GraphQL types expose.

Fix: explicit allowlisted DTOs for input *and* output.

## 8. File handling

- **Upload**: extension and Content-Type checks trusted (bypass with `shell.php.jpg`, a polyglot, or a Content-Type spoof); files stored in the webroot or an executable location; SVG/HTML served inline from the app origin (stored XSS); no size limits; ImageMagick/ExifTool/ffmpeg parsing with known CVEs.
- **Path traversal**: user input joined into paths (`os.path.join(base, name)` with an absolute `name`, or `../`), `send_file`/`res.sendFile`/`File(...)` with user paths. Confirm the resolved path stays within the base (`realpath` + prefix check).
- **Zip slip**: archive extraction that doesn't validate entry names.
- **Downloads**: `Content-Disposition` injection, IDOR on file IDs, predictable storage keys.

## 9. Business logic & race conditions

Scanners never find these, so spend real time here.
- Numeric abuse: negative or fractional quantities, integer overflow, currency rounding, a zero price.
- Client-trusted values: price, discount, total, role, plan, or `isVerified` sent from the client.
- Workflow skipping: calling step 3 without steps 1–2 (payment confirmation, email verification, KYC).
- Replays: coupons, gift cards, referral bonuses, one-time tokens reused.
- **Race conditions (TOCTOU)**: check-then-act on balances, inventory, coupon redemption, or votes without row locks, atomic updates, or unique constraints. Confirm with parallel requests (see `dast.md`). Fix with `SELECT ... FOR UPDATE`, atomic `UPDATE ... WHERE balance >= x`, idempotency keys, or unique indexes.
- Multi-tenant leaks via caches keyed without the tenant, search indexes, or background jobs that run with elevated context.

## 10. Cryptography

- Weak algorithms: MD5/SHA1 used for security purposes, DES/3DES/RC4, ECB mode, RSA PKCS#1 v1.5 encryption, static IVs/nonces (catastrophic for GCM), unauthenticated CBC.
- `Math.random`, `random.random`, `rand()`, or `java.util.Random` for tokens, IDs, OTPs, or reset links.
- Hardcoded keys or IVs. Keys stored alongside the encrypted data.
- TLS verification disabled: `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, trust-all TrustManagers.
- Non-constant-time comparison of secrets/HMACs (`==` instead of `hmac.compare_digest`/`crypto.timingSafeEqual`).

## 11. Security misconfiguration & error handling

- Debug mode in prod configs (`DEBUG=True`, Flask debugger, Spring Actuator exposed, Laravel `APP_DEBUG`, Django debug toolbar, `/graphiql`, `/swagger` with credentials, `phpinfo`).
- Stack traces or SQL errors returned to clients.
- CORS: `Access-Control-Allow-Origin` reflecting any origin **with** `Allow-Credentials: true`, `null` origin allowed, regex bugs (`example.com.attacker.com`).
- Missing security headers (most relevant for HTML responses): CSP, HSTS, X-Content-Type-Options, frame-ancestors.
- Default or hardcoded credentials, sample accounts, open admin panels, exposed `.git`/`.env`/backup files.

## 12. Rate limiting & resource consumption (API4)

- No limits on login, OTP, password reset, signup, SMS/email sending (cost abuse), expensive searches, exports.
- Unbounded pagination (`?limit=1000000`), GraphQL depth/complexity, regex on user input (ReDoS), decompression bombs, huge JSON bodies.

## 13. Logging & monitoring

- Passwords, tokens, full card numbers, or session cookies in logs (grep the logger calls near auth and payment code).
- No audit trail for admin actions, auth failures, or permission changes.
- Log injection (user input with newlines written into logs consumed by other tools).

---

## Quick grep starter (adapt per stack)

```bash
# raw SQL / interpolation
rg -n --hidden -g '!node_modules' -e 'raw\(|execute\(f?"|query\(`|\$\{.*\}.*(SELECT|INSERT|UPDATE|DELETE)' -i
# command exec
rg -n -e 'exec\(|execSync|spawn\(|system\(|popen|shell=True|Runtime\.getRuntime' 
# deserialization
rg -n -e 'pickle\.loads?|yaml\.load\(|ObjectInputStream|unserialize\(|Marshal\.load|BinaryFormatter'
# TLS disabled / weak random
rg -n -e 'verify=False|rejectUnauthorized:\s*false|InsecureSkipVerify|Math\.random\(|random\.random\('
# SSRF-prone fetches
rg -n -e 'requests\.(get|post)\(|axios\.(get|post)\(|fetch\(|http\.Get\(|urlopen\(|HttpClient' 
```
Each hit is a lead. Trace where its input comes from before calling it a finding.
