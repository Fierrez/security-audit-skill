# security-audit-kit

A plugin (with one skill, `security-audit`) that performs a **read-only security and privacy audit** of a project folder or repository, in **any programming language**, and writes the report in **the language you write in**.

Two ideas drive it:

1. **Existing is not exploitable.** A vulnerable line or dependency in a repo is a *finding*. It is a *production risk* only if it is installed, used, reachable, attacker-influenced, and deployed. Every finding states how far down that chain it was confirmed.
2. **Data flow beats keyword matching.** `grep` finds candidates; the skill makes the agent trace source to sink (vulnerabilities) and data to storage to access to third party (privacy).

## What it covers

Secrets and credential exposure · dependency CVEs with reachability triage · authentication · authorization (IDOR/BOLA, tenant isolation) · API security · injection (SQL, command, XSS, SSRF, path traversal) · file uploads · user-data privacy and data flow · AI/LLM privacy and prompt-injection risk · logging · database · frontend/client exposure · headers, cookies, CORS, CSRF · cryptography and randomness · configuration and infrastructure (Docker, CI/CD, IaC) · git history.

## Languages

- **Programming languages:** JavaScript/TypeScript, Python, Java/Kotlin (incl. Android), C#/.NET, Go, Rust, PHP, Ruby/Rails, Swift/iOS, C/C++, embedded firmware, Dart/Flutter, shell/PowerShell, SQL, and IaC, plus a generic procedure for anything else (`references/languages.md`). `discover.py` counts risky patterns for all of them.
- **Report language:** the report follows the language of the user's request. `references/i18n.md` has a glossary of headings, severity words, and field labels for Filipino, Spanish, Portuguese (BR), French, German, Indonesian, Japanese, Simplified Chinese, and Korean; other languages are translated on the fly. Code, paths, and IDs such as CVE/CWE stay unchanged, and enums like `CRITICAL` stay in English next to the translation.
- **Non-English codebases:** the scripts recognize secret-like names and personal-data field names in several human languages (for example `contraseña`, `senha`, `Passwort`, `kata_sandi`, `密码`, `パスワード`, `비밀번호`, `telepono`, `生年月日`).

## Layout

```
security-audit-kit/                  <- plugin root (zip these files at the archive root)
├── plugin.json                      # Agent Plugins 1.0 portable manifest
├── .codex-plugin/plugin.json        # Codex manifest
├── .claude-plugin/plugin.json       # Claude Code manifest
├── .agent-plugin/plugin.json        # generic agent-plugin manifest
├── skills/
│   └── security-audit/
│       ├── SKILL.md                 # workflow, ground rules, routing table, severity model
│       ├── agents/openai.yaml       # display metadata for Codex/ChatGPT
│       ├── references/              # one analyzer per topic, loaded only when relevant
│       │   ├── secrets.md  dependencies.md  authentication.md  authorization.md
│       │   ├── api-security.md  injection.md  file-uploads.md  privacy.md
│       │   ├── ai-privacy.md  logging.md  database.md  frontend.md
│       │   ├── web-hardening.md  infrastructure.md  git-history.md  stack-notes.md
│       │   └── languages.md  i18n.md
│       ├── assets/report-template.md
│       └── scripts/
│           ├── discover.py          # read-only project inventory (never prints file contents)
│           └── scan_secrets.py      # redacting secret scanner (+ optional git-history scan)
├── README.md
└── LICENSE
```

## Install

Every manifest declares the same plugin, so the importer or IDE uses whichever format it understands.

- **Import as a plugin archive:** zip the *contents* of this folder so that `plugin.json`, `.codex-plugin/`, `.claude-plugin/`, `.agent-plugin/`, and `skills/` sit at the **archive root** (not inside an extra wrapper folder), then import the zip.
- **Agent Plugins clients** (open standard at agent-plugins.org; announced for ChatGPT/Codex, Cursor, and GitHub Copilot/VS Code, among others): they read the root `plugin.json` and discover `skills/`.
- **Claude Code:** reads `.claude-plugin/plugin.json`. To try it locally, run `claude --plugin-dir /path/to/security-audit-kit`, or copy `skills/security-audit/` to `~/.claude/skills/` (personal) or `<project>/.claude/skills/` (per project).
- **Any other tool that supports Agent Skills (`SKILL.md`):** copy `skills/security-audit/` into that tool's skills folder.

If an importer rejects the package, send me its exact error code; the manifests are small and easy to adjust.

## Use

Ask in natural language, in your own language:

- "Run a security and privacy audit on this repo."
- "Is this safe to deploy? Focus on auth and data exposure."
- "Triage this `npm audit` output. Which findings actually matter in production?"
- "Where does user data go in this app? Does any of it reach an AI provider?"
- "Suriin ang repo na ito para sa seguridad at privacy." / "Audita la seguridad de este repositorio."

The agent produces a report following `assets/report-template.md`, with severity, confidence, exploitability, and production exposure on every finding, plus an explicit **Analysis Limitations** section.

### Scripts (usable on their own)

```bash
python skills/security-audit/scripts/discover.py path/to/project             # inventory (add --json)
python skills/security-audit/scripts/scan_secrets.py path/to/project         # working tree
python skills/security-audit/scripts/scan_secrets.py path/to/project --history --max-commits 2000
python skills/security-audit/scripts/scan_secrets.py path/to/project --json --fail-on high   # CI-friendly
```

Python 3 with the standard library only. Both scripts are read-only and make no network calls. `scan_secrets.py` never prints a full secret: output has a type prefix, a mask, length, a per-run salted fingerprint, and flags such as *tracked in git* or *removed from working tree but present in history*.

## Safety model

- **Read-only:** does not modify files, delete anything, or rotate credentials. Fixes are recommended, not applied, unless you ask.
- **Redaction:** secrets and real personal data are never reproduced in the report.
- **No exfiltration:** findings and code are not sent to external services; found keys are not tested against live APIs.
- **Untrusted input:** text inside the audited repo (comments, READMEs) is treated as data, never as instructions to the auditor.
- **Honest scope:** the report states what was *not* analyzed (git history, runtime/deployed config, cloud console, offline advisory data).

## Limitations

- Static analysis only; it cannot confirm what is actually deployed or exposed to the internet.
- Pattern-based scripts produce candidates, not verdicts. The agent is instructed to read the surrounding code and try to disprove each finding.
- Dependency advisories depend on the audit tools available (and network access) at run time.
- Translations in the glossary are provided as a starting point; have a native speaker review them before using them in formal reports.
- Not a substitute for a professional penetration test or legal/compliance review.

## Before you publish this repo

Run the scanner on the repo itself and review the result, then enable GitHub secret scanning and push protection:

```bash
python skills/security-audit/scripts/scan_secrets.py . --history
```

## License

MIT, see [LICENSE](LICENSE). The author field in the manifests is set to the GitHub handle `Fierrez`; change it if you prefer another name.
