# Authentication (who are you?)

Keep this separate from authorization (`authorization.md`). A system can authenticate perfectly and still leak every user's data.

Inspect: `login`, `register`, `logout`, `forgot-password`, `reset-password`, `verify-email`, `refresh-token`, session handling, auth middleware, OAuth callbacks, API-key checks, webhook signature verification.

## Checklist

**Passwords**
- Plaintext or reversibly-encrypted storage; fast hashes (MD5, SHA-1/256 unsalted)
- Acceptable: argon2id, bcrypt (sensible cost), scrypt; per-user salt handled by the library
- Password policy that only enforces length/composition theatre; no breached-password check is a hardening note
- Passwords compared with `==` where a timing-safe comparison matters (tokens, HMACs)

**Sessions & tokens**
- Predictable tokens (`Math.random`, timestamps, sequential IDs); use CSPRNG
- No expiry, very long-lived sessions, no server-side invalidation on logout/password change
- Session fixation (session ID not rotated on login)
- Cookie flags (see `web-hardening.md`); tokens in `localStorage` (note XSS-theft exposure)

**JWT**
- `alg: none` accepted, algorithm taken from the token header, HS/RS confusion
- Weak/default/hardcoded signing secret; no `exp`; no `aud`/`iss` check
- Sensitive data stored in the (merely base64) payload
- Refresh tokens: no rotation, no reuse detection, stored client-accessible, never revoked

**Flows**
- Account enumeration via different messages/timing/status codes on login, register, reset
- No brute-force protection or rate limiting on login, OTP, reset, and MFA endpoints
- Password reset: guessable or reusable tokens, no expiry, token in URL logged/leaked via Referer, reset doesn't invalidate sessions, host-header poisoning in reset links
- Email verification bypass; unverified emails trusted for account linking (OAuth account takeover)
- MFA missing on admin/privileged accounts, or bypassable by skipping a step
- OAuth: missing/unchecked `state`, open redirect in `redirect_uri`, token handling in the browser

**Enforcement**
- Routes that should require auth but don't (compare the route list against the middleware matcher)
- Auth enforced only in the client, only in a layout, or only in middleware without re-checking in the handler/server action
- Default/seeded admin accounts and credentials in code, seeds, or docs
- Debug/test login backdoors, environment-gated bypasses that may be enabled in prod

## Trace method

For each auth endpoint: read the handler end to end, then ask what an attacker with no account can do, then what an attacker with one low-privilege account can do. For middleware, confirm exactly which paths it matches and whether handlers trust a header or flag set by it.

## Severity hints

Auth bypass or forgeable tokens → Critical. Weak password hashing with an accessible DB, or no rate limiting on login → High/Medium depending on exposure. Account enumeration → Low/Medium. Missing MFA → hardening unless privileged and internet-exposed.
