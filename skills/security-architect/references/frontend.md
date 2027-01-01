# Frontend / Browser Security Playbook

The browser runs attacker-visible code. Anything in the bundle is public, and any client-side check is advisory only. The frontend's job is to avoid becoming an injection vector (XSS) and to avoid leaking secrets or tokens.

## Contents
1. XSS (reflected, stored, DOM), by framework
2. Client-side secrets & bundle analysis
3. Token storage & session handling
4. CSP and security headers
5. CORS, postMessage, and cross-origin leaks
6. Open redirects & URL handling
7. Supply chain (npm, CDN scripts, SRI)
8. Prototype pollution (client side)
9. Clickjacking, service workers, misc

---

## 1. XSS

**Framework escape hatches (grep these first)**
- React: `dangerouslySetInnerHTML`, `href={userUrl}` (`javascript:` URLs; React only warns), `ref.current.innerHTML`, spread props from user data (`{...userProps}`) into DOM elements, SSR injection of JSON state without escaping `</script>`.
- Vue: `v-html`, `:href` with user URLs, user-controlled templates (`new Vue({template: user})`, which is client-side template injection), `v-bind` of user-controlled attribute names.
- Angular: `bypassSecurityTrustHtml/Url/ResourceUrl/Script`, `[innerHTML]` (sanitized, but it's a lead), `ElementRef.nativeElement.innerHTML`.
- Svelte: `{@html ...}`.
- jQuery / vanilla: `.html()`, `.append(userString)`, `$(userString)`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `setTimeout(string)`, `new Function`, `location = user`, `srcdoc`.
- Markdown / rich text: `marked`, `markdown-it` with `html: true`, or `showdown` without DOMPurify; WYSIWYG content rendered raw.

**DOM XSS sources**: `location.hash/search/href`, `document.referrer`, `window.name`, `postMessage` data, `localStorage` (if attacker-writable), URL params read by the router.

**Confirm**: trace source → sink. A PoC payload such as `"><img src=x onerror=alert(document.domain)>` or `javascript:alert(document.domain)` for href sinks. Stored XSS through an API needs the backend to accept the payload *and* the frontend to render it raw.

**Fix**: keep data as text (framework default), sanitize with DOMPurify for HTML you have to render, allowlist URL schemes (`https:`, `mailto:`), use Trusted Types, and add a strict CSP as defence in depth.

## 2. Client-side secrets

- Env vars compiled into the bundle: `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, anything in `window.__CONFIG__`.
- Look for: cloud keys (AWS `AKIA…`, GCP service account JSON), Stripe `sk_live_` (`pk_` is fine), Twilio/SendGrid/OpenAI/Anthropic keys, DB URLs, admin tokens, Firebase service credentials (the web `apiKey` is public by design; then audit the Firestore/RTDB/Storage **rules** instead).
- Source maps deployed to production (`*.js.map`) expose original source and comments.
- Hidden admin routes and feature flags in the bundle reveal API surface to test server-side.
- Built output: grep `dist/`, `build/`, `.next/static/` if present.

## 3. Token storage & session

- JWTs or refresh tokens in `localStorage`/`sessionStorage` are readable by any XSS. Prefer `HttpOnly` cookies with `SameSite`; if tokens must be in JS, keep access tokens short-lived and in memory.
- Tokens in URLs (leak via Referer, logs, history).
- Logout that only clears client state while the server session stays valid.
- Role or permission checks only in the router/UI (`if (user.isAdmin) showAdminPanel()`). Verify that the API enforces the same check.

## 4. CSP & headers

Review the `Content-Security-Policy` (meta or header config in `next.config.js`, nginx, helmet, vercel.json, netlify.toml):
- Weak when it has `unsafe-inline` (without nonces/hashes), `unsafe-eval`, wildcards, `data:` in `script-src`, or whitelisted CDNs that host JSONP/Angular (CSP bypass gadgets). `object-src` and `base-uri` missing.
- Good: nonce- or hash-based `script-src 'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors`.
- Other headers: HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP/COEP where relevant.

## 5. Cross-origin

- `window.addEventListener('message', ...)` without an `event.origin` check, or with a weak check (`indexOf('example.com')`), that then writes to the DOM, navigates, or performs actions.
- `postMessage(data, '*')` with sensitive data.
- JSONP endpoints, CORS misconfig (see the backend playbook), `window.opener` abuse (`target=_blank` without `noopener` on older browsers).
- OAuth popups/redirect handling that leak codes/tokens via postMessage or URL fragments.

## 6. Open redirects

`?next=`, `?returnUrl=`, `?redirect=` used in `location.href`, `router.push`, or `window.open` without checking that the value is a relative path. Bypasses: `//evil.com`, `/\evil.com`, `https:evil.com`, `javascript:`. These matter more when chained with OAuth (token theft).

## 7. Supply chain

- `package.json`: typosquats, packages with install scripts, git/URL dependencies, very new or unmaintained packages in auth/crypto roles.
- Lockfile present and committed? `npm ci` in CI?
- Third-party `<script src>` from CDNs without `integrity=` (SRI); analytics/chat widgets with full DOM access.
- Run `npm audit --omit=dev` / osv-scanner. Dev-only vulnerabilities are usually low priority unless they run in CI with secrets.

## 8. Prototype pollution (client)

Query-string parsers or deep-merge utilities that accept `__proto__[x]=y`, which can cause DOM XSS via gadgets in libraries (jQuery, Lodash template, sanitizer bypasses). Lead: custom `merge`/`set` helpers or old `deparam`/`qs` versions.

## 9. Misc

- Clickjacking on sensitive actions (no `frame-ancestors`/XFO).
- Service workers caching authenticated responses or scoped too broadly.
- Sensitive data in `console.log`, error trackers (Sentry breadcrumbs with tokens), or analytics events.
- File downloads built from blobs with user filenames.
- Electron apps: `nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`, `shell.openExternal(userUrl)`, missing IPC validation, loading remote content. Any XSS becomes RCE there.
- Browser extensions: broad host permissions, `externally_connectable`, and messages from content scripts trusted by background scripts.
