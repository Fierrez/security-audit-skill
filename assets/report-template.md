# Security & Privacy Assessment

**Project:** <name> · **Scope:** <paths/services analyzed> · **Date:** <YYYY-MM-DD>
**Method:** static review of code and configuration; dependency advisories via <tool/offline>; git history <analyzed / not analyzed>.
**Assumptions:** <deployment, exposure, data sensitivity assumptions, or "none">

## Executive Summary

- **Overall risk:** <LOW / MEDIUM / HIGH / CRITICAL>
- **Production exposure identified:** <Yes / No / Unknown, and the basis>
- **Most important findings:** <2-4 bullets, plain language>
- **Major privacy concerns:** <1-3 bullets or "none identified">
- **Highest-priority remediation:** <one sentence>

## Risk Summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Informational | 0 |

## Critical & High Findings

### [SEC-001] <Finding name>

**Type:** <Confirmed vulnerability / Potential vulnerability / Weakness / Privacy risk>
**Severity:** <Critical/High> · **Confidence:** <High/Medium/Low> · **Exploitability:** <Trivial/Moderate/Difficult/Theoretical> · **Production Exposure:** <Yes/No/Unknown>
**Affected component:** <service/module>

**Location**
`path/to/file.ts:123`

**Issue**
<What is wrong, in plain language. Say whether it *exists in the codebase* and whether it is *exploitable in deployed production*, and the basis for each.>

**Evidence**
```
<minimum necessary code; secrets redacted; no real personal data>
```

**Impact**
<What an attacker could accomplish.>

**Attack path**
```
Attacker → <endpoint> → <vulnerable function> → <sensitive resource>
```

**Recommendation**
<Concrete fix, with the safer pattern.>

**Verification**
<How to confirm the fix: a test, a request that should now fail, a scan that should now be clean.>

## Medium, Low & Informational Findings

Use a compact form (ID · title · severity · confidence · location · issue · recommendation). Group related items.

## Privacy Findings

Repeat per finding:

- **Data:** <e.g. candidate resume>
- **Source → Destination:** <upload API → external AI provider>
- **Storage:** <where, retention>
- **Access:** <who can read it>
- **Exposure:** <logs, APIs, third parties, client>
- **Risk:** <Low/Medium/High + why>
- **Recommendation:** <minimize, redact, scope, retain less, document basis>

### Data-flow inventory

| Data class | Enters via | Stored in | Accessible to | Sent to (3rd parties) | Logged? | Retention | Protection (rest / transit) |
|---|---|---|---|---|---|---|---|

### Endpoint inventory

| Endpoint | Method | Authentication | Authorization | Input | Sensitive data | Risk |
|---|---|---|---|---|---|---|

## Dependency Findings

Do not label every advisory a production vulnerability. Separate by bucket and state the reachability reasoning.

- **Production dependencies:** <package · version · advisory · reachable? · fix>
- **Development dependencies:** <...; no production exposure identified from the analyzed path>
- **Transitive dependencies:** <package · via direct parent · fix path>
- **Non-exploitable / unreachable:** <package · reason>
- **Supply-chain hygiene:** <lockfile, pinning, install scripts, etc.>

## Secrets

Never print secrets. Format: `Potential <type> found in <path>:<line> (<redacted>), tracked in git: <yes/no>, in history: <yes/no/not analyzed>, used by code: <yes/no>`. Recommend rotation for any tracked live-looking credential.

## Security Architecture Observations

Systemic issues, e.g. no centralized authorization, no rate limiting, excessive API exposure, weak tenant isolation, sensitive data sent to external services, no audit logging, publicly exposed infrastructure services.

## Recommended Remediation Priority

- **P0 Immediate:** <active credential exposure, auth bypass, RCE, public sensitive DB>
- **P1 High:** <authorization bypass, sensitive data exposure, exploitable prod CVEs, SSRF, SQLi>
- **P2 Medium:** <hardening, rate limits, headers, logging>
- **P3 Long term:** <architecture, monitoring, automation, defense in depth>

## Final Assessment

```
Overall Risk:                 LOW / MEDIUM / HIGH / CRITICAL
Production Exposure:          YES / NO / UNKNOWN
Confirmed Critical Findings:  N
Confirmed High Findings:      N
Privacy Risks:                N
Credential Exposures:         N
Dependency Risks:             N
Highest Priority Action:      ...
Security Confidence:          HIGH / MEDIUM / LOW
```

**Analysis Limitations:** <what was not analyzed: git history, runtime behavior, deployed config, cloud console, network exposure, files skipped, offline advisory data, provider-side data retention, etc.>

> "The vulnerability exists in the codebase" is not the same statement as "the vulnerability is exploitable in the deployed production system." This report states which one each finding supports.
