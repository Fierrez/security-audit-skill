# Configuration & infrastructure

Inspect: `.env*`, `Dockerfile`, `docker-compose*.yml`, `.github/workflows/*` (and other CI), nginx/Apache/Caddy, PM2, systemd units, Kubernetes manifests/Helm, Terraform/Pulumi/CloudFormation, cloud config, deployment scripts.

## Configuration risks

- Debug/dev mode enabled in production config (`DEBUG=true`, `NODE_ENV=development`, Django `DEBUG`, Spring actuator fully exposed, verbose errors)
- Development/default credentials or hardcoded passwords (see `secrets.md`)
- Environment-specific bypasses (`if (process.env.SKIP_AUTH)`), seeded admin users
- Disabled TLS verification; HTTP-only prod endpoints; weak CORS (see `web-hardening.md`)

## Containers

- Running as root; `privileged: true`; `network_mode: host`; mounting the Docker socket or `/`; broad capabilities
- Secrets in `ENV`/`ARG`/copied `.env` (persist in image layers)
- Unpinned/`latest` base images; unnecessary packages; no healthcheck/read-only FS (hardening)
- `COPY . .` without `.dockerignore` (ships `.git`, `.env`, keys)
- Published ports: `ports: "5432:5432"` exposes the DB on the host's interfaces; prefer internal networks and bind to `127.0.0.1`

## CI/CD (GitHub Actions et al.)

- Secrets echoed to logs, passed on command lines, or exposed to untrusted PRs (`pull_request_target` checking out PR code; `workflow_run` pitfalls)
- Script injection via untrusted context in `run:` (`${{ github.event.pull_request.title }}`, branch names, issue bodies)
- Third-party actions pinned to a mutable tag instead of a commit SHA; overly broad `permissions:` (default write-all)
- Long-lived cloud keys instead of OIDC; deploy keys with write access; self-hosted runners on public repos
- Artifacts/caches containing secrets

## Infrastructure exposure

Build an exposure table: **Service · Port · Internet exposed? · Authentication · Encryption · Purpose · Risk**. Typical services: HTTP/HTTPS, SSH, MySQL/Postgres, Redis, MongoDB, Elasticsearch, Docker API, admin panels, monitoring dashboards (Grafana, Prometheus), message brokers, object storage.

Authentication existing does not make exposure safe: Redis/Mongo/Elasticsearch on the internet with weak or default credentials is critical. Cloud: public buckets, `0.0.0.0/0` rules on non-web ports, overly permissive IAM (`*:*`), unencrypted storage, metadata service v1 enabled.

## Evidence discipline

Repo config shows *intent*, not necessarily what's deployed. A compose file that publishes port 6379 is a finding about the config; whether the host firewall allows it is unknown unless you can see it. Mark Production Exposure "Unknown" and say what would confirm it (cloud security group, `ss -tlnp` on the host, external port check by the owner).

## Severity hints

Publicly reachable datastore without strong auth → Critical. Privileged container with sensitive host mounts → High. CI script injection on a repo with deploy secrets → High. Root user in a container → Low/Medium hardening.
