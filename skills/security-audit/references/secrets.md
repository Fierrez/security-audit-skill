# Secrets & credential exposure

Goal: find credentials that grant access to something, decide whether they are *exposed* (not merely present), and recommend rotation, without ever reproducing the secret.

Start with `python scripts/scan_secrets.py <path>` (add `--history` if `.git` exists and the user wants history covered). Then read the surrounding code, because the scanner only finds candidates.

## What to look for

- API keys, access/refresh tokens, JWT signing secrets, OAuth client secrets
- Database passwords and connection strings (`postgres://user:pass@host/db`, `mongodb+srv://`, `DATABASE_URL`)
- Redis/queue passwords, SMTP credentials, webhook signing secrets
- Cloud credentials (AWS `AKIA…`, Azure, GCP service-account JSON), Firebase admin credentials
- SSH/PEM private keys, encryption keys, signing keys, `.npmrc` / `.pypirc` auth tokens
- Third-party service credentials (payments, email, SMS, AI providers, analytics)

Places that are easy to forget: `docker-compose*.yml`, `Dockerfile` (`ENV`/`ARG`), `.github/workflows/*`, `config/*`, test fixtures, Postman/Insomnia exports, notebooks, mobile config (`google-services.json`, `.plist`), `*.pem`, `*.p12`, shell scripts, README snippets, and backup/dump files.

## Decide: secret, or not?

Not secrets (do not report as credential exposure):
- Publishable/public identifiers: Stripe `pk_*`, Firebase *web* config, Google Maps browser keys (but note if unrestricted), Sentry DSNs, analytics IDs
- Obvious placeholders: `changeme`, `your_api_key`, `xxxx`, `<token>`, `${VAR}`, `process.env.X`, values in `.env.example`
- Hashes/integrity strings in lockfiles, test vectors, public certificates

Treat as real until shown otherwise:
- Matches a provider's known format, is high-entropy, and sits in a tracked file
- A password inside a connection string that points at a non-local host
- Private key blocks (`-----BEGIN ... PRIVATE KEY-----`)

An untracked, git-ignored `.env` on a dev machine is **not** a repository exposure. Note it as INFO at most. A tracked `.env`, or a secret in any tracked file, **is** an exposure.

## Classify

| Situation | Finding |
|---|---|
| Live-looking credential in a tracked file | Credential exposure, usually Critical/High (P0): rotate |
| Credential in history, removed from HEAD | Exposure; still valid until rotated (see `git-history.md`) |
| Secret in client bundle / `NEXT_PUBLIC_*` / `VITE_*` / mobile app | Exposure by design; anything in the client is public |
| Secret baked into a Docker image layer (`ENV`, `ARG`, copied `.env`) | Exposure via image distribution |
| Hardcoded default/dev password in code that also runs in prod | Weakness, High if reachable |
| Placeholder or example value | Not a finding |

## Never do

- Print a full secret, or more than a short type prefix.
- Validate a key by calling the provider. Judge by format and context.
- Delete or rewrite the file. Recommend; don't act.

## Recommendation template

1. **Rotate/revoke** the credential now (assume compromised once committed; removing it from the repo does not un-leak it).
2. Check the provider's access logs for misuse during the exposure window.
3. Move secrets to env/secret manager; load at runtime; keep `.env*` in `.gitignore` and ship `.env.example`.
4. Only then consider purging history (`git filter-repo`/BFG), and coordinate with collaborators and forks.
5. Add prevention: pre-commit secret scanning (gitleaks/trufflehog), GitHub push protection, CI scan.

## Report format

State location and type, redacted: `Potential Stripe live key found in docker-compose.prod.yml:14 (sk_live_****, tracked in git).` Include whether the file is tracked, whether it appears in history, and whether code actually uses it.
