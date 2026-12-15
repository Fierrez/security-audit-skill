# Authorization (are you allowed?)

Analyze independently of authentication. Every request that names a resource must be checked against *who is asking*, not merely *that someone is logged in*.

## Core test

`GET /api/users/123` is requested by user 456. Is there code between the route and the data that verifies 456 may see 123? Repeat for every ID-bearing route, parameter, body field, and server action.

## Look for

- **IDOR / BOLA:** fetch/update/delete by ID with no ownership check (`findById(id)` with no `userId`/`orgId` in the filter)
- **Missing function-level checks (BFLA):** admin or privileged actions reachable by ordinary users because only the UI hides them
- **Privilege escalation:** user can set their own `role`, `isAdmin`, `plan`, `orgId` (mass assignment), or change another user's role
- **Tenant isolation:** queries missing a tenant/org filter; shared caches or storage keys across tenants; background jobs running without tenant context
- **Indirect access:** exports, reports, search, bulk endpoints, GraphQL nested fields, file download URLs, signed URLs that outlive permissions
- **Client-side trust:** role or ownership decided from a client-supplied value (header, cookie, hidden field, JWT claim the server never verifies)
- **Inconsistent enforcement:** list endpoint is scoped, detail endpoint is not; read is protected, write is not; REST is protected, the GraphQL/RPC twin is not
- **Admin and internal endpoints** exposed without separate auth or network restriction
- **Headless CMS / BaaS rules:** permissive Directus roles/policies, Supabase RLS disabled, Firebase rules `allow read, write: if true`

## Method

1. Build the endpoint inventory (see report template) and mark the identifier(s) each endpoint accepts.
2. Find the centralized authorization mechanism, if any (policy layer, middleware, row-level security). Its absence is an architecture observation.
3. For each ID-bearing endpoint, locate the line that binds the resource to the caller. If you can't find one, that's a candidate.
4. Disprove: is there a DB-level guard (RLS), a gateway rule, or a query helper that always scopes by owner? Verify it applies to this code path.

## Severity hints

Cross-user read/write of personal data, or cross-tenant access → High/Critical, depending on data sensitivity and whether IDs are guessable (sequential IDs raise exploitability; UUIDs reduce but do not remove it). Privilege escalation to admin → Critical. Missing check on non-sensitive data → Medium/Low.

## Recommendation shape

Centralize: one policy function or middleware used by every handler, deny by default, owner/tenant filter built into the data-access layer, and tests that assert user A cannot touch user B's resources.
