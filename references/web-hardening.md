# Web hardening: headers, cookies, CORS, CSRF

Explain each missing control in practical terms (what attack it enables here), not just by name.

## Security headers

| Header | Why it matters |
|---|---|
| `Content-Security-Policy` | Limits script/style/frame sources; the main mitigation if XSS slips through. Flag `unsafe-inline`/`unsafe-eval`/wildcards |
| `Strict-Transport-Security` | Forces HTTPS, blocks downgrade/stripping on repeat visits |
| `X-Content-Type-Options: nosniff` | Stops MIME sniffing of uploads into executable types |
| `X-Frame-Options` / CSP `frame-ancestors` | Prevents clickjacking |
| `Referrer-Policy` | Stops URLs (with tokens/IDs) leaking to third parties |
| `Permissions-Policy` | Disables unneeded browser features (camera, geolocation) |

Look for them in app middleware, framework config (`next.config.js` `headers()`, Helmet, Spring Security), and proxy config (nginx/Apache/Caddy/CDN). A header set at the proxy counts; verify it's the proxy that fronts the app. Also check for `X-Powered-By`/version disclosure.

## Cookies

For session/auth cookies verify: `Secure`, `HttpOnly`, `SameSite` (Lax/Strict unless cross-site is required), narrow `Domain`/`Path`, sensible expiry, `__Host-` prefix where possible. Missing `HttpOnly` on a session cookie makes XSS → account takeover trivial.

## CORS

Flag: `Access-Control-Allow-Origin: *` on authenticated/sensitive endpoints; reflecting the request `Origin`; `Allow-Credentials: true` with a wildcard or reflected origin; `null` origin allowed; overly broad regex origin checks (`endsWith("example.com")`). Wildcard CORS on a truly public, unauthenticated API is fine.

## CSRF

Applies where the browser attaches credentials automatically (cookies, HTTP auth). Check state-changing routes for CSRF tokens, `SameSite` cookies, `Origin`/`Referer` verification, or custom-header requirements. APIs authenticating via `Authorization: Bearer` header are largely not CSRF-prone. Next.js server actions have built-in origin checks; verify config hasn't weakened them.

## TLS & transport

HTTP-only production URLs, mixed content, disabled certificate verification (`rejectUnauthorized: false`, `verify=False`), old TLS versions in proxy config.

## Severity hints

Mostly Medium/Low hardening. Raise when combined with an actual weakness: no CSP + stored XSS, reflected-origin CORS + credentialed sensitive endpoints (High), disabled TLS verification on a path carrying secrets (High).
