# Dependency security

Goal: turn a pile of advisories into an honest list of what actually puts production at risk. A raw `npm audit` count is not a finding.

## Collect (read-only)

Identify every manifest and lockfile first (`scripts/discover.py` lists them). Then run the ecosystem's audit tool where available:

| Ecosystem | Manifests | Audit commands |
|---|---|---|
| Node | `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` | `npm audit --json`, `npm audit --omit=dev`, `pnpm audit`, `yarn npm audit` |
| Python | `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` | `pip-audit`, `safety check` |
| Java | `pom.xml`, `build.gradle` | OWASP dependency-check, `osv-scanner` |
| Go / Rust / PHP / Ruby | `go.mod`, `Cargo.lock`, `composer.lock`, `Gemfile.lock` | `govulncheck`, `cargo audit`, `composer audit`, `bundler-audit` |
| Dart/Flutter | `pubspec.yaml`, `pubspec.lock` | `dart pub outdated`, OSV-based scanning |
| Any | lockfiles | `osv-scanner --lockfile=...` |

Audit tools query an external advisory database. If you are offline or the tool is missing, say so in Analysis Limitations and fall back to reviewing lockfile versions against advisories you can verify. Do not invent CVE details from memory; if you cite a CVE, be sure of the ID and affected range, or describe it generically.

## Triage every significant advisory

```
Advisory (e.g. CVSS 8.7)
  → Is the package installed (in the lockfile)?
  → Direct or transitive? (npm explain <pkg> / npm ls <pkg>)
  → Production or dev-only dependency?
  → Is it imported by code that ships?
  → Is the vulnerable function/feature used?
  → Can attacker-controlled input reach it?
  → Does the deployed architecture expose that path?
```

Then classify into the four buckets the report needs:

1. **Production dependencies**: reachable and relevant
2. **Development dependencies**: build/test tooling only
3. **Transitive dependencies**: note the direct parent and whether upgrading it fixes it
4. **Non-exploitable / unreachable**: with the specific reason

Reporting rules:
- Dev-only High CVE → "High-severity advisory in a development-only dependency; no production exposure identified." Not "production is critically vulnerable."
- Frameworks and runtimes that sit on the request path (web framework, auth library, ORM, body parser, template engine) are production-relevant by default. Check their installed versions against current advisories, because framework flaws are often reachable without any app-specific code.
- A ReDoS or prototype-pollution advisory matters only if attacker-controlled data reaches the affected function.

## Supply-chain hygiene (report as weaknesses)

- Lockfile missing, not committed, or ignored by CI (`npm install` instead of `npm ci`)
- Unpinned or wildcard versions, `latest`, git/URL/tarball dependencies
- `postinstall`/`preinstall` scripts in dependencies you did not expect
- Dependency confusion: private/scoped package names without explicit registry config
- Typosquatting indicators: near-miss names of popular packages, brand-new packages with few downloads, mismatched repo URL
- Abandoned/deprecated packages on security-sensitive paths (auth, crypto, parsing)
- Dependencies with excessive privileges (native modules, shell access) for what they do

## Recommendation shape

Give the smallest safe change: the exact version range that fixes it, whether it's a patch/minor/major bump, and which direct dependency to update for a transitive issue. Suggest `overrides`/`resolutions` only as a stopgap.
