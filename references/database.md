# Database security

Analyze credentials, connection posture, query construction, access control, sensitive columns, and data lifecycle.

## Check

- **Credentials & connection:** hardcoded or default passwords; `sslmode=disable`/no TLS to remote DBs; app connecting as a superuser/root/owner instead of a least-privilege role; one shared credential for all services
- **Exposure:** DB or admin UI (phpMyAdmin, Adminer, Mongo Express, Directus admin) published on a public port in compose/IaC; `bind 0.0.0.0`; security groups open to `0.0.0.0/0`
- **Query construction:** see `injection.md` (raw SQL, dynamic identifiers, ORM escape hatches)
- **Access control:** row-level security present where multi-tenant (Postgres RLS, Supabase policies); DB roles and grants; migrations/seeds that create default admin users
- **Sensitive columns:** look for names like `password`, `token`, `secret`, `ssn`, `government_id`, `phone`, `email`, `address`, `resume`, `medical`, `background_check`, `dob`, `salary`, `api_key`

For each sensitive column determine whether it is:
- **Hashed** (passwords: argon2id/bcrypt) · **Encrypted** (field-level, with managed keys) · **Plaintext** (flag) · **Returned by APIs unnecessarily** · **Readable by roles that don't need it**

- **Lifecycle:** backups (encrypted? access-controlled? retention?), soft deletes that never purge, no deletion path for user data, test/dev databases loaded with production dumps, committed `.sql`/`.dump`/`.sqlite` files
- **Migrations & tooling:** migrations containing real data or credentials; `prisma db push`/auto-sync enabled in production; ORM debug/query logging that records values
- **Caches and search indexes** (Redis, Elasticsearch, Meilisearch) holding copies of sensitive data with weaker protection or no auth

## Disprove

A plaintext-looking column may be storing a hash or ciphertext. Read the write path. A superuser DB URL in a local-dev compose file is a hardening note, not a production exposure, unless the same config ships to prod.

## Severity hints

Plaintext passwords or tokens → Critical/High. Publicly reachable DB with weak/default credentials → Critical. App using DB superuser → Medium (raises blast radius of any injection). Missing encryption on sensitive PII columns → Medium (context-dependent). Production dump committed to the repo → High/Critical.
