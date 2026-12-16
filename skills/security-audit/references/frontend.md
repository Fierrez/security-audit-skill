# Frontend & client-side exposure

Rule zero: **anything shipped to the browser or a mobile app is readable by the user.** Authorization decisions made only in client code are not authorization.

## Check

- **Secrets in client code:** keys/tokens in JS bundles, `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, Flutter `--dart-define` values compiled into the app, `google-services.json`/plist with admin-level credentials. These prefixes mean *public*, so a secret there is an exposure.
- **Sensitive data in responses** rendered or stored client-side: full user objects, other users' data, internal flags
- **Token storage:** access/refresh tokens in `localStorage`/`sessionStorage` are exposed to any XSS; prefer `HttpOnly` cookies where the architecture allows. Mobile: use platform secure storage (Keychain/Keystore), not plain shared preferences
- **Client-side authorization assumptions:** hidden admin routes/buttons, role checks in React state, feature flags that gate real capability, price/quantity computed on the client and trusted by the server
- **Debug and admin surface:** debug routes, test pages, GraphQL playground/Swagger in prod, exposed `/admin`, `/_next` data routes leaking internal props
- **Source maps** published to production (exposes full source and comments)
- **Dangerous rendering:** see XSS section in `injection.md`; user-controlled URLs in `href`/`src`/`window.location`; `postMessage` handlers without origin checks; `target="_blank"` without `rel="noopener"`
- **Third-party scripts:** tags loaded without SRI, tracking SDKs receiving PII, analytics events containing emails/IDs, session-replay tools capturing form inputs/passwords
- **Cache/Service Worker:** sensitive responses cached by CDN or service worker; auth'd pages without `Cache-Control: no-store`
- **Mobile specifics (Flutter/native):** hardcoded API keys, no certificate pinning for high-risk apps (hardening), debuggable release builds, insecure deep-link handling, sensitive data in logs/screenshots/backups, cleartext HTTP allowed

## Disprove

Is the "secret" actually a public identifier (publishable key, web Firebase config)? Is the value server-only (read in a Server Component / API route and never serialized to the client)? In Next.js, check whether props passed from server to client components include more than the UI needs.

## Severity hints

Server secret in client bundle → Critical/High. Tokens in localStorage → Medium/Low (hardening) unless an XSS exists. Source maps in prod → Low. Client-only admin gating with unprotected API → High (the real bug is in the API).
