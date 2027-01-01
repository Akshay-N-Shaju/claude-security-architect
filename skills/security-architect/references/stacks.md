# Per-Stack Sources, Sinks, and Gotchas

Jump to the section for the detected stack. Each lists where attacker input enters (**sources**), the dangerous APIs (**sinks**), what the framework protects by default, and the common ways developers opt out of that protection.

## Contents
- Node.js (Express, Fastify, NestJS, Koa)
- Next.js / Nuxt / Remix (full-stack JS)
- Python (Django, Flask, FastAPI)
- Java / Kotlin (Spring Boot)
- Go (net/http, Gin, Echo, Fiber)
- PHP (Laravel, Symfony, plain)
- Ruby (Rails)
- .NET (ASP.NET Core)
- Rust (Actix, Axum)

---

## Node.js

**Sources**: `req.params`, `req.query` (can be arrays or objects with `qs`!), `req.body`, `req.headers`, `req.cookies`, `req.files`, socket messages.

**Sinks**
- SQL: `knex.raw`, `sequelize.query`, `Sequelize.literal`, `prisma.$queryRawUnsafe`/`$executeRawUnsafe`, `mysql.query` with template strings, TypeORM `query()` / `createQueryBuilder().where(\`...${}\`)`.
- NoSQL: `Model.find(req.body)`, `$where`, operator injection via `req.query.user[$ne]=x` (qs parsing). Use `express-mongo-sanitize` or validate types.
- Command: `child_process.exec/execSync`, `spawn(..., {shell:true})`, `shelljs`.
- Code: `eval`, `new Function`, `vm.runInNewContext` (not a sandbox), `setTimeout(string)`.
- Prototype pollution: deep merge/extend/set with user keys (`lodash.merge` old versions, custom `merge`, `__proto__`/`constructor.prototype` keys) → auth bypass or RCE gadgets.
- Paths: `res.sendFile(path.join(dir, req.query.f))`, `fs.readFile` with user paths, `express.static` on the project root.
- SSRF: `axios`, `node-fetch`, `got`, `request` with user URLs.
- Redirect: `res.redirect(req.query.next)`.
- Templates: EJS `<%-`, Pug `!{}`, Handlebars `{{{ }}}`; compiling user templates is SSTI.

**Gotchas**: `jsonwebtoken` `jwt.decode` doesn't verify; `jwt.verify` without an `algorithms` option; `cors({origin: true, credentials: true})`; `helmet` missing; `express-session` with the default MemoryStore or a hardcoded secret; `bodyParser` without limits; `==` comparisons of tokens; NestJS `ValidationPipe` missing `whitelist: true` (mass assignment).

## Next.js / Nuxt / Remix

- **Server Actions / route handlers / API routes are public endpoints.** Each needs its own authentication and authorization check. Middleware-only auth is fragile (matcher gaps, and CVE-2025-29927 `x-middleware-subrequest` bypass in unpatched Next.js).
- `getServerSideProps`/loaders returning whole DB objects to the client (data exposure through page props or `__NEXT_DATA__`).
- `NEXT_PUBLIC_*` / `NUXT_PUBLIC_*` / `VITE_*` env vars are shipped to the browser. Look for secrets there.
- `dangerouslySetInnerHTML`, `v-html`, and Markdown rendering without a sanitizer.
- Image optimizer / `remotePatterns: **` can cause SSRF or cost abuse. Rewrites and proxies to internal hosts.
- Check the React Server Components / Next.js versions against known advisories.

## Python

**Sources**: Django `request.GET/POST/body/FILES/META/COOKIES`; Flask `request.args/form/json/files/headers/cookies`; FastAPI path/query/body params (typed, but `str` is still attacker-controlled).

**Sinks**
- SQL: `cursor.execute(f"...")` or `%` formatting, Django `raw()`, `extra()`, `RawSQL`, SQLAlchemy `text(f"...")`, `.order_by(user_input)`.
- Command: `os.system`, `os.popen`, `subprocess.*(shell=True)`, `commands`.
- Code: `eval`, `exec`, `compile`, `__import__` with user input.
- Deserialization: `pickle`, `cPickle`, `dill`, `joblib.load` (ML models!), `yaml.load` without `SafeLoader`, `shelve`, `torch.load` without `weights_only=True`.
- SSTI: `render_template_string(user)`, `jinja2.Template(user)`, `Environment(autoescape=False)`.
- Paths: `send_file`, `open(os.path.join(base, user))` (an absolute `user` discards `base`), `tarfile.extractall` without `filter='data'`, `zipfile` extract.
- XML: `xml.etree` is mostly fine, but `lxml` with `resolve_entities=True`, or old `xml.sax`/`minidom` need `defusedxml`.
- SSRF: `requests`, `httpx`, `urllib.request.urlopen` (which also supports `file://`).

**Gotchas**: Django `DEBUG=True`, `ALLOWED_HOSTS=['*']`, `SECRET_KEY` committed, `@csrf_exempt`, `mark_safe`/`|safe` in templates, DRF `permission_classes = [AllowAny]` or a missing `get_queryset` scoping, `ModelSerializer` with `fields='__all__'`; Flask `app.run(debug=True)` (Werkzeug console = RCE), `SECRET_KEY` weak (session forgery with flask-unsign); FastAPI routes missing `Depends(auth)`, and response models not set (data exposure).

## Java / Kotlin (Spring)

**Sources**: `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `HttpServletRequest.getParameter`.

**Sinks**
- SQL: `Statement.execute*` with concat, `JdbcTemplate.query("..." + x)`, JPA `createQuery`/`createNativeQuery` with concat, `@Query` with SpEL concat, MyBatis `${}` (vs safe `#{}`).
- Command: `Runtime.exec`, `ProcessBuilder` with `sh -c`.
- Deserialization: `ObjectInputStream.readObject`, XStream, Jackson `enableDefaultTyping`/`@JsonTypeInfo(use=CLASS)`, SnakeYAML `new Yaml().load`, Hessian, Kryo.
- Expression injection: SpEL `parser.parseExpression(user)`, OGNL, MVEL, JEXL, EL in JSF/Thymeleaf (`__${...}__` preprocessing, view-name injection from a returned `String` view).
- XXE: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory` without secure features.
- Paths: `new File(base, user)`, `Paths.get(user)`, `ResourceLoader.getResource(user)`.
- SSRF: `RestTemplate`, `WebClient`, `URL.openConnection`.

**Gotchas**: Spring Security `permitAll()` ordering mistakes, `antMatchers` vs `mvcMatchers` path-matching bypasses, CSRF disabled for cookie-authenticated apps, Actuator (`/actuator/env`, `/heapdump`) exposed, data binding to entity classes (mass assignment, Spring4Shell-style), Log4j 2 < 2.17.1, `@CrossOrigin("*")`.

## Go

**Sources**: `r.URL.Query()`, `r.FormValue`, `r.Body`, `c.Param/Query/Bind` (Gin), headers.

**Sinks**: `db.Query(fmt.Sprintf(...))`/`db.Exec` with `+`; `exec.Command("sh", "-c", user)`; `text/template` for HTML (no escaping; `html/template` is safe unless you use `template.HTML(user)`); `os.Open(filepath.Join(base, user))` (Join cleans `..` but absolute paths and symlinks still escape, so use `filepath.Rel`/`os.Root` in Go 1.24+); `http.Get(user)`; `archive/zip` extraction without a name check; `unsafe`; `gob` decoding untrusted data.

**Gotchas**: `InsecureSkipVerify: true`, `math/rand` for tokens, goroutine data races on shared maps (auth-state races), `http.ListenAndServe` without timeouts (slowloris), JWT libraries (`dgrijalva/jwt-go` is unmaintained, and an unchecked `token.Method` allows alg confusion), Gin `c.Bind` into full structs (mass assignment).

## PHP

**Sources**: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER['HTTP_*']`, `php://input`; Laravel `$request->input()/all()`.

**Sinks**: `mysqli_query`/`PDO::query` with concat, Laravel `DB::raw`, `whereRaw`, `orderByRaw`; `system`, `exec`, `shell_exec`, `passthru`, backticks, `proc_open`, `popen`; `eval`, `assert` (old), `preg_replace` with `/e`, `create_function`; `include`/`require` with user paths (LFI/RFI); `unserialize` (and `phar://` wrappers via `file_exists`, etc.); `file_get_contents($url)` SSRF; `extract($_POST)`; `mail()` header injection.

**Gotchas**: loose comparison `==` (`"0e123" == "0e456"` is true, and `strcmp([], "x")` returns null, giving auth bypass); Laravel `APP_DEBUG=true` + Ignition RCE on old versions, `$guarded = []`, a leaked `APP_KEY` (cookie deserialization → RCE); `{!! !!}` in Blade; `display_errors=On`.

## Ruby on Rails

**Sinks**: `where("name = '#{params[:n]}'")`, `find_by_sql`, `order(params[:sort])`, `pluck` with user input; `system`, backticks, `%x{}`, `Open3`, `Kernel#open(user)` (a leading `|` runs commands), `send`/`public_send(params[:m])`, `constantize`; `Marshal.load`, `YAML.load` (Psych < 4); `render inline:`, `render params[:template]`; `html_safe`, `raw`, `<%==`; `redirect_to params[:url]`; `send_file params[:path]`.

**Gotchas**: `permit!` on strong params, `protect_from_forgery` skipped, a `secret_key_base` in the repo, Devise config (paranoid mode, lockable), Brakeman catches much of this, so run it.

## .NET (ASP.NET Core)

**Sinks**: `FromSqlRaw`/`ExecuteSqlRaw` with interpolation (use `FromSqlInterpolated`), `SqlCommand` with concat; `Process.Start` with user args; `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, Json.NET `TypeNameHandling.All/Auto`; `XmlDocument`/`XmlTextReader` with DTD processing on old frameworks; `Path.Combine(base, user)` (absolute paths override); `Html.Raw`; `HttpClient` with user URLs.

**Gotchas**: `[AllowAnonymous]` on controllers, `[Authorize]` missing on new actions, model binding to EF entities (over-posting), `app.UseDeveloperExceptionPage()` in prod, ViewState MAC disabled (WebForms), CORS `AllowAnyOrigin().AllowCredentials()` (the framework blocks that combo, so check `SetIsOriginAllowed(_ => true)`).

## Rust

Mostly memory safe, so focus on logic: `unsafe` blocks, `sqlx::query(&format!(...))` (vs the `query!` macro), `Command::new("sh").arg("-c")`, path joins, `danger_accept_invalid_certs(true)`, panics on untrusted input (DoS), integer overflow in release builds (wrapping), and auth extractors missing on routes.
