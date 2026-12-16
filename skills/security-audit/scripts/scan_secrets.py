#!/usr/bin/env python3
"""Read-only secret scanner with built-in redaction.

Finds likely credentials in a project tree (and optionally in git history) and
reports them WITHOUT ever printing a full secret. Output contains only:
file, line, secret type, variable name, a short type prefix + mask, a per-run
salted fingerprint (for de-duplication), and context flags such as
"tracked in git".

It reports *candidates*. The caller must still read the surrounding code to
decide whether a candidate is a real, exposed credential.

Usage:
    python scan_secrets.py PATH [--history] [--max-commits N]
                           [--include-build] [--json] [--fail-on LEVEL]

Stdlib only. Never modifies files. Never makes network calls.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

SALT = os.urandom(16)  # per-run, so fingerprints cannot be dictionary-attacked offline

ALWAYS_SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".dart_tool", ".gradle", ".idea", ".vscode", "coverage",
    ".cache", ".turbo", ".parcel-cache", "Pods", ".terraform",
}
BUILD_DIRS = {"dist", "build", ".next", "out", "target", ".nuxt", ".output", ".svelte-kit"}
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "poetry.lock",
    "uv.lock", "Cargo.lock", "composer.lock", "Gemfile.lock", "pubspec.lock", "go.sum",
}
MAX_BYTES = 1_000_000
LONG_LINE = 5_000
TEMPLATE_NAMES = (".example", ".sample", ".template", ".dist", ".defaults")
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}

# name, regex, group holding the secret (0 = whole match), chars of prefix safe to show, severity, note
KNOWN: List[Tuple[str, "re.Pattern[str]", int, int, str, str]] = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0, 4, "high", ""),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), 0, 4, "high", ""),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), 0, 11, "high", ""),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 0, 5, "high", ""),
    ("stripe_live_secret_key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"), 0, 8, "high", ""),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), 0, 7, "high", ""),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}\b"), 0, 3, "high", ""),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 0, 4, "medium",
     "Often a browser key that is public by design; check restrictions and where it is used."),
    ("sendgrid_api_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), 0, 3, "high", ""),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), 0, 4, "high", ""),
    ("private_key_block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
     0, -1, "high", "Private key material in a file; check whether the key is real and who can read it."),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
     0, 0, "low", "May be an expired or test token; check the claims' exp and audience in context."),
]

CONN_STRING = re.compile(
    r"\b([a-z][a-z0-9+.\-]*)://([^\s:/@'\"<>]+):([^\s@/'\"<>]{3,})@([^\s/'\"<>?#]+)"
)
SECRET_WORDS = (
    r"password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|"
    r"access[_\-]?token|refresh[_\-]?token|token|private[_\-]?key|client[_\-]?secret|"
    # local-language names: Spanish, Portuguese, German, French, Indonesian, Chinese, Japanese, Korean
    r"contrase[nñ]a|clave[_\-]?(?:api|secreta|privada|acceso)|senha|segredo|passwort|kennwort|geheim|"
    r"mot[_\-]?de[_\-]?passe|kata[_\-]?sandi|katasandi|rahasia|"
    r"密码|口令|密钥|パスワード|秘密鍵|비밀번호|암호"
)
GENERIC_QUOTED = re.compile(
    r"(?<![\w.\-])([\w.\-]*(?:" + SECRET_WORDS + r")[\w.\-]*)[\"']?\s*[:：=]>?\s*[\"']([^\"'\s]{8,})[\"']",
    re.I,
)
GENERIC_ENV = re.compile(
    r"^\s*(?:export\s+)?"
    r"([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|TOKEN|PRIVATE_KEY|ACCESS_KEY|"
    r"CONTRASE[NÑ]A|CLAVE_SECRETA|SENHA|SEGREDO|PASSWORT|KENNWORT|GEHEIM|MOT_DE_PASSE|KATA_SANDI|RAHASIA)"
    r"[A-Z0-9_]*)\s*=\s*[\"']?([^\s#\"']{8,})"
)
PASSWORD_KEY = re.compile(
    r"pass(?:word|wd)|pwd|contrase[nñ]a|senha|passwort|kennwort|mot[_\-]?de[_\-]?passe|"
    r"kata[_\-]?sandi|密码|口令|パスワード|비밀번호|암호", re.I)
PLACEHOLDER_SUBSTR = (
    "changeme", "change_me", "change-me", "your_", "your-", "yourapi", "example", "placeholder",
    "xxxx", "dummy", "sample", "<", ">", "{{", "}}", "${", "$(", "process.env", "os.environ",
    "getenv", "env(", "secrets.", "vault:", "todo", "replace_me", "insert", "redacted", "****",
    "....", "null", "undefined", "none",
)
PLACEHOLDER_EXACT = {"password", "pass", "pwd", "secret", "token", "apikey", "api_key", "string", "text", "value"}
LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal")
IDENTIFIER_LIKE = re.compile(r"[A-Za-z]+(?:[_\-.][A-Za-z]+)*")


@dataclass
class Hit:
    type: str
    file: str
    line: int
    key: str
    redacted: str
    length: int
    severity: str
    entropy: float
    fingerprint: str
    note: str = ""
    tracked: Optional[bool] = None
    source: str = "working_tree"          # or "history"
    first_seen_commit: str = ""
    commits_seen: int = 0
    in_current_tree: Optional[bool] = None
    in_history: Optional[bool] = None
    _value: str = field(default="", repr=False)  # never serialized or printed

    def as_dict(self) -> Dict[str, object]:
        d = {k: v for k, v in self.__dict__.items() if not k.startswith("_")}
        if not self.first_seen_commit:
            d.pop("commits_seen", None)
        return {k: v for k, v in d.items() if v is not None and v != ""}


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def fingerprint(value: str) -> str:
    return hmac.new(SALT, value.encode("utf-8", "ignore"), hashlib.sha256).hexdigest()[:10]


def mask(value: str, keep: int) -> str:
    if keep < 0:
        return "[private key block]"
    if keep and len(value) > keep + 4:
        return value[:keep] + "****"
    return "****"


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if low in PLACEHOLDER_EXACT:
        return True
    if any(p in low for p in PLACEHOLDER_SUBSTR):
        return True
    return len(set(low)) <= 2  # "aaaaaaaa", "00000000"


def is_env_file(name: str) -> bool:
    n = name.lower()
    return n.startswith(".env") or n.endswith(".env") or n in ("env", ".envrc")


def is_template(name: str) -> bool:
    return any(name.lower().endswith(s) for s in TEMPLATE_NAMES)


def scan_line(line: str, path: str, lineno: int, env_file: bool, template: bool) -> List[Hit]:
    hits: List[Hit] = []
    spans: List[Tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(a < e and b > s for s, e in spans)

    def add(kind: str, value: str, key: str, keep: int, sev: str, note: str, span: Tuple[int, int]) -> None:
        spans.append(span)
        hits.append(Hit(kind, path, lineno, key, mask(value, keep), len(value), sev,
                        round(entropy(value), 2), fingerprint(value), note, _value=value))

    for kind, rx, grp, keep, sev, note in KNOWN:
        for m in rx.finditer(line):
            val = m.group(grp)
            if kind != "private_key_block" and is_placeholder(val):
                continue
            if overlaps(*m.span()):
                continue
            add(kind, val, "", keep, "info" if template and sev != "high" else sev, note, m.span())

    for m in CONN_STRING.finditer(line):
        scheme, user, pwd, host = m.group(1), m.group(2), m.group(3), m.group(4)
        if is_placeholder(pwd) or overlaps(*m.span()):
            continue
        local = host.split(":")[0].lower() in LOCAL_HOSTS
        sev = "info" if (local or template) else "medium"
        note = "Credentials embedded in a connection string; host is local." if local else \
               "Credentials embedded in a connection string for a non-local host."
        value = pwd
        spans.append(m.span())
        hits.append(Hit("connection_string_password", path, lineno, f"{scheme}://{user}:****@{host}",
                        "****", len(value), sev, round(entropy(value), 2), fingerprint(value), note,
                        _value=value))

    if len(line) > LONG_LINE or template:
        return hits  # generic rules are noisy on minified bundles and example files

    generic_rx = GENERIC_ENV if env_file else GENERIC_QUOTED
    for m in generic_rx.finditer(line):
        key, val = m.group(1), m.group(2)
        if overlaps(*m.span()) or is_placeholder(val):
            continue
        is_password_key = bool(PASSWORD_KEY.search(key))
        if IDENTIFIER_LIKE.fullmatch(val) and not is_password_key:
            continue  # looks like a name/enum ("access_token"), not a secret
        if re.match(r"(?i)^(?:https?://|/|\./|\.\./)", val) and not CONN_STRING.search(val):
            continue  # URL or path
        ent = entropy(val)
        if ent >= 3.3 and len(val) >= 16:
            sev, note = "medium", "High-entropy value assigned to a secret-like name."
        else:
            sev, note = "low", "Possible hardcoded or default credential (low entropy); verify context."
        add("generic_secret_assignment", val, key, 0, sev, note, m.span())
    return hits


def decode(data: bytes) -> Optional[str]:
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="ignore")


def git(root: str, *args: str) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(["git", "-C", root, *args], capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None


def tracked_files(root: str) -> Optional[Set[str]]:
    probe = git(root, "rev-parse", "--is-inside-work-tree")
    if not probe or probe.returncode != 0:
        return None
    ls = git(root, "ls-files", "-z")
    if not ls or ls.returncode != 0:
        return None
    return {p.decode("utf-8", "ignore") for p in ls.stdout.split(b"\0") if p}


def walk(root: str, include_build: bool) -> Tuple[Iterable[str], Set[str]]:
    skipped: Set[str] = set()
    skip = set(ALWAYS_SKIP_DIRS) | (set() if include_build else BUILD_DIRS)
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept = []
        for d in sorted(dirnames):
            if d in skip:
                skipped.add(d)
            else:
                kept.append(d)
        dirnames[:] = kept
        for f in sorted(filenames):
            out.append(os.path.join(dirpath, f))
    return out, skipped


def scan_tree(root: str, include_build: bool, tracked: Optional[Set[str]]) -> Tuple[List[Hit], Dict[str, int]]:
    files, skipped_dirs = walk(root, include_build)
    stats = {"files_scanned": 0, "files_skipped_large": 0, "files_skipped_binary": 0}
    hits: List[Hit] = []
    for full in files:
        name = os.path.basename(full)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        if name in SKIP_FILES or os.path.islink(full):
            continue
        try:
            if os.path.getsize(full) > MAX_BYTES:
                stats["files_skipped_large"] += 1
                continue
            with open(full, "rb") as fh:
                text = decode(fh.read())
        except OSError:
            continue
        if text is None:
            stats["files_skipped_binary"] += 1
            continue
        stats["files_scanned"] += 1
        env_file, template = is_env_file(name), is_template(name)
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 20000:
                line = line[:20000]
            for h in scan_line(line, rel, i, env_file, template):
                h.tracked = (rel in tracked) if tracked is not None else None
                hits.append(h)
    stats["skipped_dirs"] = sorted(skipped_dirs)  # type: ignore[assignment]
    return hits, stats


def scan_history(root: str, max_commits: int, current_fps: Set[str]) -> Tuple[List[Hit], Dict[str, object]]:
    info: Dict[str, object] = {"history_scanned": False}
    probe = git(root, "rev-parse", "--is-inside-work-tree")
    if not probe or probe.returncode != 0:
        info["history_note"] = "Not a git repository; history not analyzed."
        return [], info
    shallow = git(root, "rev-parse", "--is-shallow-repository")
    info["shallow_clone"] = bool(shallow and shallow.stdout.strip() == b"true")
    cmd = ["git", "-C", root, "log", "--all", f"-n{max_commits}", "--no-color", "--no-ext-diff",
           "-U0", "--pretty=format:@@COMMIT@@%h", "-p"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        info["history_note"] = "git not available; history not analyzed."
        return [], info
    seen: Dict[Tuple[str, str, str], Hit] = {}
    commit, cur_file, commits = "", "", 0
    assert proc.stdout is not None
    for raw in proc.stdout:
        line = raw.decode("utf-8", errors="ignore").rstrip("\n")
        if line.startswith("@@COMMIT@@"):
            commit, commits = line[10:], commits + 1
            continue
        if line.startswith("+++ "):
            cur_file = line[6:] if line.startswith("+++ b/") else ""
            continue
        if not cur_file or not line.startswith("+") or line.startswith("+++"):
            continue
        base = os.path.basename(cur_file)
        if base in SKIP_FILES or any(part in ALWAYS_SKIP_DIRS for part in cur_file.split("/")):
            continue
        for h in scan_line(line[1:], cur_file, 0, is_env_file(base), is_template(base)):
            key = (h.type, h.fingerprint, h.file)
            if key in seen:
                seen[key].first_seen_commit = commit  # log is newest-first: keeps the oldest
                seen[key].commits_seen += 1
            else:
                h.source, h.first_seen_commit, h.commits_seen = "history", commit, 1
                h.tracked = True
                h.in_current_tree = h.fingerprint in current_fps
                h.line = 0
                seen[key] = h
    proc.wait()
    info.update(history_scanned=True, commits_examined=commits)
    return list(seen.values()), info


def render_text(hits: List[Hit], meta: Dict[str, object]) -> str:
    lines: List[str] = []
    order = sorted(hits, key=lambda h: (-SEV_ORDER[h.severity], h.file, h.line))
    for h in order:
        loc = f"{h.file}:{h.line}" if h.line else h.file
        flags = []
        if h.source == "working_tree":
            if h.tracked is True:
                flags.append("tracked")
            elif h.tracked is False:
                flags.append("untracked")
            if h.in_history is True:
                flags.append(f"in history since {h.first_seen_commit}")
            elif h.in_history is False:
                flags.append("not found in scanned history")
        else:
            flags.append("REMOVED from working tree but present in git history")
            flags.append(f"first seen {h.first_seen_commit}")
        key = f" key={h.key}" if h.key else ""
        lines.append(f"[{h.severity.upper():6}] {h.type:28} {loc}{key}  {h.redacted} (len {h.length})"
                     f"  [{', '.join(flags)}]  fp={h.fingerprint}")
        if h.note:
            lines.append(f"           note: {h.note}")
    counts = {s: sum(1 for h in hits if h.severity == s) for s in ("high", "medium", "low", "info")}
    lines.append("")
    lines.append("Summary: " + ", ".join(f"{n} {s}" for s, n in counts.items()) + " candidate(s)")
    lines.append(f"Scanned {meta.get('files_scanned', 0)} files; skipped dirs: "
                 f"{', '.join(meta.get('skipped_dirs', [])) or 'none'}"  # type: ignore[arg-type]
                 f"; large files skipped: {meta.get('files_skipped_large', 0)}")
    if meta.get("git_tracking") is False:
        lines.append("Git tracking status unavailable (not a git repo): 'tracked' flags are not shown.")
    if "history_note" in meta:
        lines.append(str(meta["history_note"]))
    elif meta.get("history_scanned"):
        lines.append(f"History scanned: {meta.get('commits_examined')} commits"
                     + (" (SHALLOW clone: older history missing)" if meta.get("shallow_clone") else ""))
    else:
        lines.append("Git history was not analyzed (run with --history to include it).")
    lines.append("Candidates only: read the surrounding code before reporting. Values are redacted by design.")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only, redacting secret scanner.")
    ap.add_argument("path")
    ap.add_argument("--history", action="store_true", help="also scan added lines across git history")
    ap.add_argument("--max-commits", type=int, default=2000)
    ap.add_argument("--include-build", action="store_true",
                    help="also scan dist/build/.next/out (client bundles can leak secrets)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 1 if a hit at/above this level exists")
    args = ap.parse_args()

    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"error: {args.path} is not a directory", file=sys.stderr)
        return 2

    tracked = tracked_files(root)
    hits, meta = scan_tree(root, args.include_build, tracked)
    meta["git_tracking"] = tracked is not None
    if args.history:
        by_fp: Dict[str, List[Hit]] = {}
        for h in hits:
            by_fp.setdefault(h.fingerprint, []).append(h)
        hist_hits, hist_meta = scan_history(root, args.max_commits, set(by_fp))
        meta.update(hist_meta)
        if hist_meta.get("history_scanned"):
            for h in hits:
                h.in_history = False
            for hh in hist_hits:
                if hh.in_current_tree:
                    for wt in by_fp.get(hh.fingerprint, []):   # merge into the working-tree hit
                        wt.in_history = True
                        wt.first_seen_commit = hh.first_seen_commit
                        wt.commits_seen = max(wt.commits_seen, hh.commits_seen)
                else:
                    hits.append(hh)                              # removed secrets: history-only
    else:
        meta["history_scanned"] = False

    if args.json:
        print(json.dumps({"meta": meta, "findings": [h.as_dict() for h in hits]}, indent=2))
    else:
        print(render_text(hits, meta))

    if args.fail_on and any(SEV_ORDER[h.severity] >= SEV_ORDER[args.fail_on] for h in hits):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
