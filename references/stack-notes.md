# Stack-specific notes

Load only the sections that match what discovery found. These are *where bugs tend to hide* in each stack, not a replacement for tracing the code. Verify framework behavior against the **installed version's** docs and current advisories; defaults change between releases.

## Next.js (App Router / Pages Router)

- `NEXT_PUBLIC_*` values are inlined into client bundles: never secrets. Non-prefixed env vars stay server-side *only if* they are never passed into client components or returned in responses.
- **Route Handlers** (`app/**/route.ts`) and `pages/api/**` have no auth by default; each needs its own authentication and authorization.
- **Server Actions** are public POST endpoints. Authenticate and authorize *inside* each action, never rely on "only my UI calls this".
- **Middleware-only auth:** middleware is a coarse gate. Re-check identity and ownership in the handler/action/data layer; confirm the `matcher` actually covers every protected path (static assets, `/api`, `_next/data`).
- **Server → Client props leak:** passing whole DB rows or user objects into client components serializes every field to the browser. Check what's actually passed.
- **Caching leaks:** `fetch` caching, `unstable_cache`, `force-static`, ISR, or CDN caching on responses that vary by user can serve one user's data to another.
- **BFF/proxy pattern:** when Next.js forwards to a backend (Spring Boot, Directus, FastAPI), check (a) path/query passthrough into the upstream URL (SSRF/path traversal), (b) user identity is forwarded and the backend enforces authorization, (c) a single shared service token isn't used for all users (confused deputy: any BFF flaw becomes full backend access), (d) sensitive headers aren't forwarded or echoed.
- `images.remotePatterns` wildcards, `rewrites`/`redirects` to user-controlled targets, `redirect(searchParams.next)` open redirects, `productionBrowserSourceMaps: true`, missing `headers()` config.

## Express / Fastify / NestJS

- `helmet` present? `cors()` called with defaults or `origin: true` with credentials?
- Body parser size limits; `trust proxy` set correctly (affects IP-based rate limiting and `req.secure`)
- Rate limiting on auth and expensive routes; session store not `MemoryStore` in production
- Central error handler leaking stack traces; unhandled async errors crashing the process (DoS)
- NestJS: guards applied globally or per route? `ValidationPipe` with `whitelist: true`/`forbidNonWhitelisted` to stop mass assignment; DTOs vs entities in responses
- Mass assignment via `Model.create(req.body)`; prototype pollution through deep-merge of request bodies

## FastAPI / Django / Flask

- **FastAPI:** per-route `Depends()` auth (easy to forget on one router); `response_model` to filter output fields; `/docs` and `/openapi.json` exposed in prod; `CORSMiddleware` with `allow_origins=["*"]` plus credentials; `UploadFile` handling; SQLAlchemy `text()` with f-strings; background tasks running with ambient privileges
- **Django:** `DEBUG=True`, `ALLOWED_HOSTS=["*"]`, hardcoded `SECRET_KEY`, `csrf_exempt`, `mark_safe`, raw `.extra()`/`.raw()`, DRF `AllowAny`/missing `permission_classes`, serializers using `fields="__all__"`
- **Flask:** `debug=True` / Werkzeug debugger reachable (remote code execution), `render_template_string` with user input, `pickle`/`yaml.load`, missing CSRF protection
- Python-wide: `subprocess(shell=True)`, `eval`/`exec`, `requests(..., verify=False)`

## Spring Boot

- **Actuator** exposure (`management.endpoints.web.exposure.include=*`, `env`, `heapdump`, `beans`) without auth
- Spring Security: broad `permitAll`, `csrf().disable()` while using cookie sessions, missing method security (`@PreAuthorize`) so URL rules are the only gate, CORS config
- Mass assignment via binding request bodies directly to JPA entities (use DTOs); `@Query(nativeQuery = true)` with concatenation
- `application*.yml/.properties` with committed credentials; profile files for prod in the repo; H2 console enabled; `spring.jpa.show-sql` logging; Jackson polymorphic default typing; XXE in XML parsing

## Flutter / mobile

See `frontend.md` mobile notes. Additionally: secrets passed via `--dart-define` are extractable from the binary; use `flutter_secure_storage` (Keychain/Keystore) for tokens; check `AndroidManifest.xml` (`allowBackup`, `usesCleartextTraffic`, `debuggable`, exported components), iOS ATS exceptions, deep-link/intent handling, WebView JavaScript bridges, and API endpoints the app calls (the real attack surface is the backend; audit its authorization).

## Directus / headless CMS / BaaS (Supabase, Firebase)

- **Directus:** the Public role's permissions; role/policy field-level and item-level rules; static tokens vs. per-user tokens (a static admin token held by a BFF is a single point of total compromise); `CORS_ENABLED`/origins; admin app exposed to the internet; Flows/webhooks containing secrets; file-storage permissions; `SECRET`/`KEY` values; MySQL exposure
- **Supabase:** Row Level Security disabled or `using (true)` policies; service-role key anywhere in client code
- **Firebase:** Security Rules such as `allow read, write: if true`; admin SDK credentials in the repo; unrestricted browser API keys (note, not secret)

## ORMs & data access (Prisma, Drizzle, TypeORM, Sequelize, SQLAlchemy)

Raw query APIs (`$queryRawUnsafe`, `sql.raw`, `sequelize.query`, `text()`); queries without owner/tenant scoping; selecting all columns into API responses; schema auto-sync/`db push` in production; soft-delete flags that leave data in place.

## Local AI runtimes (Ollama, LM Studio, vLLM)

These servers typically have **no authentication**. Safe by default only while bound to localhost. Flag `OLLAMA_HOST=0.0.0.0`, Docker `ports` publishing the model API, or reverse proxies exposing it without auth. Also check where conversation memory and embeddings are stored (e.g. Postgres + pgvector) for tenant scoping, access control, and retention (see `ai-privacy.md`).
