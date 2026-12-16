# API security

Covers REST routes, GraphQL, RPC, Next.js route handlers and server actions, webhooks, and any other network-facing handler.

## Step 1: Endpoint inventory

List every endpoint before judging any of them. Route discovery hints: Next.js `app/**/route.ts`, `pages/api/**`, `"use server"` actions; Express/Fastify/Nest `app.get|post|use`, `@Controller`; FastAPI/Flask/Django `@app.get`, `urls.py`; Spring `@RequestMapping`; GraphQL schema/resolvers; webhook receivers; cron/internal routes.

Fill the inventory table from `assets/report-template.md`: Endpoint · Method · Authentication · Authorization · Input · Sensitive data · Risk. Classify each as public, authenticated, admin, internal, webhook, upload, search, export, or AI endpoint.

## Step 2: Per-endpoint checks

- Missing authentication or authorization (see the dedicated references)
- No rate limiting, especially login, OTP, search, export, AI/LLM endpoints (cost and abuse risk), and anything that sends email/SMS
- Excessive data exposure: returning whole DB rows/ORM objects (password hashes, tokens, internal fields, other users' PII); relying on the client to hide fields
- Mass assignment: spreading request bodies into models (`User.create(req.body)`, `...body`)
- Input validation: no schema validation (zod/joi/pydantic/bean validation), unbounded sizes, wrong types, unbounded pagination (`limit=1000000`)
- Unsafe methods: state change via GET, `PUT`/`DELETE` without checks, permissive `OPTIONS`/`TRACE`
- Injection and SSRF sinks reachable from parameters (see `injection.md`)
- CORS/CSRF/headers (see `web-hardening.md`)
- Error handling: stack traces, SQL errors, internal paths, or user data in error responses
- GraphQL: introspection on in prod, unlimited depth/complexity, batching used to bypass rate limits, field-level authorization missing
- Webhooks: missing signature verification, replay protection, or IP/secret checks; handlers that trust the payload's user/account ID
- Server actions / RPC: treat as public endpoints; each needs its own auth and authorization even if only called from your UI
- Versioning leftovers: old `/v1`, debug, test, and health endpoints that leak info or skip auth
- Internal/admin endpoints reachable from the internet, or "protected" only by an obscure path

## Step 3: Disprove

Is the endpoint actually mounted? Does a gateway, middleware, or framework default already enforce auth/limits? Confirm the middleware's matcher covers this exact path and method.

## Severity hints

Unauthenticated access to sensitive data or admin actions → Critical/High. Missing rate limit on login/OTP → Medium/High by exposure. Over-broad response fields containing PII → High/Medium. Missing validation with no reachable sink → Low.
