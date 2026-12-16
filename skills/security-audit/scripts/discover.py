#!/usr/bin/env python3
"""Read-only project discovery for security audits.

Builds a quick inventory so the auditor knows what the system is before judging
it: languages, manifests, frameworks and notable libraries, env files (and
whether they are tracked by git), Docker/CI/IaC files, likely entry points
(routes, server actions, webhooks, uploads), AI/LLM SDK usage, dangerous-sink
hotspots, and git state.

It NEVER prints file contents. Env files are listed by name only. Git remote
URLs are printed with credentials stripped.

Usage:
    python discover.py PATH [--json]

Stdlib only. Never modifies files. Never makes network calls.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Set

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".dart_tool", ".gradle", ".idea", ".vscode", "coverage", ".cache", ".turbo", "Pods", ".terraform",
    "dist", "build", ".next", "out", "target", ".nuxt", ".output", ".svelte-kit", "vendor",
}
BUILD_DIRS = {"dist", "build", ".next", "out", "target", ".nuxt", ".output", ".svelte-kit"}
LANG_BY_EXT = {
    ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
    ".mjs": "JavaScript", ".cjs": "JavaScript", ".py": "Python", ".java": "Java", ".kt": "Kotlin",
    ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".dart": "Dart",
    ".swift": "Swift", ".c": "C", ".cpp": "C++", ".sh": "Shell", ".sql": "SQL", ".vue": "Vue",
    ".svelte": "Svelte", ".ino": "Arduino/C++", ".kts": "Kotlin", ".scala": "Scala",
    ".groovy": "Groovy", ".lua": "Lua", ".ex": "Elixir", ".exs": "Elixir", ".cc": "C++",
    ".cxx": "C++", ".h": "C/C++", ".hpp": "C++", ".m": "Objective-C", ".mm": "Objective-C++",
    ".ps1": "PowerShell",
}
SOURCE_EXT = set(LANG_BY_EXT) - {".sql"}
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb",
    "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock",
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "go.mod", "go.sum",
    "Cargo.toml", "Cargo.lock", "composer.json", "composer.lock", "Gemfile", "Gemfile.lock",
    "pubspec.yaml", "pubspec.lock",
}
MAX_READ = 400_000
MAX_FILES_READ = 15_000

NODE_INTEREST = {
    "web": ["next", "react", "vue", "nuxt", "svelte", "@sveltejs/kit", "express", "fastify",
            "@nestjs/core", "koa", "hono", "@remix-run/node", "astro"],
    "auth": ["next-auth", "@auth/core", "better-auth", "passport", "jsonwebtoken", "jose", "bcrypt",
             "bcryptjs", "argon2", "lucia", "@clerk/nextjs", "@supabase/supabase-js", "firebase",
             "firebase-admin", "iron-session"],
    "data": ["prisma", "@prisma/client", "drizzle-orm", "typeorm", "sequelize", "mongoose", "knex",
             "pg", "mysql2", "redis", "ioredis", "@directus/sdk"],
    "ai": ["openai", "@anthropic-ai/sdk", "@google/generative-ai", "@google/genai", "groq-sdk",
           "ollama", "langchain", "@langchain/core", "llamaindex", "ai", "@huggingface/inference"],
    "uploads": ["multer", "formidable", "busboy", "express-fileupload", "@aws-sdk/client-s3", "sharp"],
    "security": ["helmet", "cors", "express-rate-limit", "rate-limiter-flexible", "zod", "joi",
                 "csurf", "dompurify", "isomorphic-dompurify", "sanitize-html"],
    "payments/other": ["stripe", "@sentry/node", "@sentry/nextjs", "posthog-js", "mixpanel"],
}
PY_INTEREST = ["fastapi", "flask", "django", "sqlalchemy", "pydantic", "uvicorn", "openai", "anthropic",
               "langchain", "ollama", "pgvector", "pyjwt", "python-jose", "passlib", "bcrypt",
               "requests", "httpx", "celery", "boto3", "psycopg", "asyncpg", "alembic"]
JAVA_INTEREST = ["spring-boot", "spring-security", "spring-data-jpa", "hibernate", "jjwt",
                 "spring-boot-starter-actuator", "h2", "lombok", "mysql-connector", "postgresql"]

ROUTE_PATTERNS = {
    "express/koa style routes": re.compile(r"\b(?:app|router|server)\.(?:get|post|put|patch|delete|all|use)\s*\("),
    "fastapi/flask routes": re.compile(r"@\s*(?:app|router|bp|blueprint)\.(?:get|post|put|patch|delete|route)\s*\("),
    "spring controllers": re.compile(r"@(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping)\b"),
    "nest controllers": re.compile(r"@Controller\s*\("),
    "next server actions": re.compile(r"""['"]use server['"]"""),
    "graphql": re.compile(r"\b(?:typeDefs|gql`|buildSchema|@Resolver|@Query\()"),
    "go http routes": re.compile(r"\bhttp\.HandleFunc\(|\.HandleFunc\(|\b(?:r|e|g|router|mux|app|api)\.(?:GET|POST|PUT|PATCH|DELETE|Any)\("),
    "php routes / wordpress hooks": re.compile(r"Route::(?:get|post|put|patch|delete|any|resource|apiResource)\(|\$router->(?:get|post)|add_action\(\s*['\"]wp_ajax"),
    "rails controllers/routes": re.compile(r"class\s+\w+Controller\s*<\s*(?:Application|ActionController)|^\s*resources?\s+:", re.M),
    "asp.net controllers/minimal APIs": re.compile(r"\[(?:ApiController|HttpGet|HttpPost|HttpPut|HttpDelete|Route)\b|\.Map(?:Get|Post|Put|Delete|Controllers)\("),
    "rust web routes": re.compile(r"#\[(?:get|post|put|delete|patch)\(|\.route\(\s*\"|web::(?:get|post|resource)\("),
    "ktor routes": re.compile(r"\brouting\s*\{"),
}
SIGNAL_PATTERNS = {
    "file upload handling": re.compile(r"\b(?:multer|formidable|busboy|UploadFile|MultipartFile|multipart/form-data|express-fileupload)\b"),
    "webhook handlers": re.compile(r"(?i)\bwebhook"),
    "AI/LLM calls": re.compile(r"(?i)\b(?:openai|anthropic|generativeai|genai|groq|ollama|langchain|llamaindex|huggingface|lm[-_ ]?studio|chat\.completions|messages\.create)\b"),
    "jwt/session code": re.compile(r"(?i)\b(?:jsonwebtoken|jwt\.(?:sign|verify|decode)|getServerSession|express-session|set-cookie|PyJWT)\b"),
}
SINK_PATTERNS = {
    "dangerouslySetInnerHTML / innerHTML / v-html": re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|v-html|\{@html"),
    "shell execution": re.compile(r"\bchild_process\b|\bexecSync\s*\(|\bspawn(?:Sync)?\s*\(|\bos\.system\s*\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec"),
    "eval / dynamic code": re.compile(r"\beval\s*\(|new Function\s*\(|\bexec\s*\(\s*[a-z_]+\s*\)"),
    "raw SQL APIs": re.compile(r"\$queryRawUnsafe|\$executeRawUnsafe|\.raw\s*\(|sequelize\.query\s*\(|nativeQuery\s*=\s*true|\btext\s*\(\s*f[\"']|cursor\.execute\s*\(\s*f[\"']"),
    "outbound HTTP (check for user-controlled URLs)": re.compile(r"\b(?:fetch|axios\.(?:get|post)|requests\.(?:get|post)|httpx\.(?:get|post)|http\.get)\s*\("),
    "unsafe deserialization": re.compile(r"\bpickle\.loads?\b|\byaml\.load\s*\(|ObjectInputStream|node-serialize"),
    "TLS verification disabled": re.compile(r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify"),
    "console/print logging": re.compile(r"\bconsole\.(?:log|debug|info)\s*\(|\bprint\s*\("),
    "public env exposure (NEXT_PUBLIC/VITE/REACT_APP/EXPO_PUBLIC)": re.compile(r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_[A-Z0-9_]+"),
    "weak crypto / non-cryptographic randomness": re.compile(r"createHash\(\s*['\"](?:md5|sha1)|hashlib\.(?:md5|sha1)\(|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|Math\.random\(\)|java\.util\.Random|AES/ECB|MODE_ECB|\bmd5\s*\(|\bsha1\s*\("),
    "Go risky calls": re.compile(r"exec\.Command(?:Context)?\(|template\.HTML\(|net/http/pprof"),
    "PHP risky calls / superglobals": re.compile(r"\b(?:shell_exec|passthru|proc_open|popen|unserialize|extract)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b|\binclude(?:_once)?\s*\(?\s*\$"),
    "Ruby risky calls": re.compile(r"\bhtml_safe\b|\.permit!|YAML\.load\b|Marshal\.load|\bfind_by_sql\b|\bconstantize\b|\.send\(\s*params|\binstance_eval\b"),
    ".NET risky calls": re.compile(r"FromSqlRaw|ExecuteSqlRaw|BinaryFormatter|NetDataContractSerializer|Process\.Start\(|Html\.Raw\(|ServerCertificateValidationCallback|AllowAnyOrigin\(\)"),
    "Rust unsafe / panics / TLS": re.compile(r"\bunsafe\s*\{|\.unwrap\(\)|danger_accept_invalid_certs"),
    "C/C++ unsafe functions": re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets|scanf)\s*\("),
    "Android/iOS risky settings": re.compile(r"setJavaScriptEnabled\(true\)|addJavascriptInterface|android:exported=\"true\"|usesCleartextTraffic=\"true\"|allowBackup=\"true\"|MODE_WORLD_READABLE|NSAllowsArbitraryLoads"),
}

SCHEMA_EXT = {".sql", ".prisma", ".graphql", ".gql", ".proto"}
# Personal-data field-name hints in several human languages. Names only; values are never read or printed.
PII_PATTERNS = {
    "name": r"first[_-]?name|last[_-]?name|full[_-]?name|surname|(?<![A-Za-z])nombre(?![A-Za-z])|apellido|pr[eé]nom|vorname|nachname|(?<![A-Za-z])nama(?![A-Za-z])|pangalan|apelyido|氏名|姓名",
    "email": r"e[-_]?mail|correo|courriel|surel|メール|邮箱|이메일",
    "phone": r"phone|telephone|mobile[_-]?(?:no|number)|telepono|tel[eé]fono|telefone|celular|telefon|no[_-]?hp|nomor[_-]?telepon|電話|手机|전화",
    "address": r"street[_-]?address|home[_-]?address|billing[_-]?address|postal|zip[_-]?code|direcci[oó]n|endere[cç]o|adresse|anschrift|alamat|tirahan|住所|地址|주소",
    "birth date": r"birth[_-]?date|date[_-]?of[_-]?birth|(?<![A-Za-z])dob(?![A-Za-z])|nacimiento|nascimento|naissance|geburtsdatum|tanggal[_-]?lahir|kapanganakan|生年月日|出生日期|생년월일",
    "government ID": r"(?<![A-Za-z])ssn(?![A-Za-z])|passport|national[_-]?id|(?<![A-Za-z])dni(?![A-Za-z])|(?<![A-Za-z])cpf(?![A-Za-z])|(?<![A-Za-z])curp(?![A-Za-z])|(?<![A-Za-z])ktp(?![A-Za-z])|philhealth|aadhaar|マイナンバー|身份证|주민등록",
    "credentials": r"password|passwd|contrase[nñ]a|(?<![A-Za-z])senha(?![A-Za-z])|passwort|mot[_-]?de[_-]?passe|kata[_-]?sandi|パスワード|密码|비밀번호",
    "financial": r"(?<![A-Za-z])iban(?![A-Za-z])|card[_-]?number|credit[_-]?card|account[_-]?number|(?<![A-Za-z])salary(?![A-Za-z])|salario|sueldo|(?<![A-Za-z])gaji(?![A-Za-z])|sahod|給与|工资",
    "health": r"diagnosis|medical|medication|allerg|(?<![A-Za-z])salud(?![A-Za-z])|(?<![A-Za-z])sant[eé](?![A-Za-z])|gesundheit|kesehatan|diagn[oó]stico|病歴|诊断",
    "location / biometric": r"latitude|longitude|geoloc|fingerprint|face[_-]?id|biometric|huella",
}
PII_COMPILED = {k: re.compile(v, re.I) for k, v in PII_PATTERNS.items()}


def run_git(root: str, *args: str) -> Optional[str]:
    try:
        r = subprocess.run(["git", "-C", root, *args], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.decode("utf-8", "ignore").strip() if r.returncode == 0 else None


def strip_creds(url: str) -> str:
    return re.sub(r"(?<=://)[^/@\s]+@", "", url)


def read_text(path: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_READ:
            return None
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    return None if b"\x00" in data[:4096] else data.decode("utf-8", "ignore")


def is_env(name: str) -> bool:
    n = name.lower()
    return n.startswith(".env") or n.endswith(".env") or n == ".envrc"


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only project discovery for security audits.")
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"error: {args.path} is not a directory", file=sys.stderr)
        return 2

    langs: Counter = Counter()
    manifests: List[str] = []
    env_files: List[str] = []
    docker: List[str] = []
    ci: List[str] = []
    iac: List[str] = []
    proxy: List[str] = []
    mobile: List[str] = []
    route_files: Dict[str, List[str]] = defaultdict(list)
    route_counts: Counter = Counter()
    next_route_handlers: List[str] = []
    signals: Dict[str, List[str]] = defaultdict(list)
    sinks: Dict[str, Dict[str, object]] = {k: {"count": 0, "files": []} for k in SINK_PATTERNS}
    pii: Dict[str, Dict[str, object]] = {k: {"count": 0, "files": []} for k in PII_PATTERNS}
    skipped_present: Set[str] = set()
    committed_build_dirs: List[str] = []
    sensitive_files: List[str] = []
    files_read = 0
    pkg_jsons: List[str] = []
    py_texts: List[str] = []
    java_texts: List[str] = []
    flutter = False

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        keep = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                skipped_present.add(d)
            else:
                keep.append(d)
        dirnames[:] = keep
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            ext = os.path.splitext(fname)[1].lower()
            if os.path.islink(full):
                continue
            if ext in LANG_BY_EXT:
                langs[LANG_BY_EXT[ext]] += 1
            if fname in MANIFEST_NAMES or fnmatch.fnmatch(fname, "requirements*.txt") or fname.endswith(".csproj"):
                manifests.append(rel)
                if fname == "package.json":
                    pkg_jsons.append(full)
                elif fname == "pubspec.yaml":
                    t = read_text(full) or ""
                    flutter = flutter or bool(re.search(r"^\s*flutter:", t, re.M))
                elif fname in ("pom.xml", "build.gradle", "build.gradle.kts"):
                    java_texts.append(read_text(full) or "")
                elif fname.startswith("requirements") or fname in ("pyproject.toml", "Pipfile"):
                    py_texts.append((read_text(full) or "").lower())
            if is_env(fname):
                env_files.append(rel)
            if fname.startswith("Dockerfile") or fnmatch.fnmatch(fname, "docker-compose*.y*ml") or \
               fnmatch.fnmatch(fname, "compose*.y*ml") or fname == ".dockerignore":
                docker.append(rel)
            if rel.startswith(".github/workflows/") or fname in (".gitlab-ci.yml", "Jenkinsfile",
                                                                 "azure-pipelines.yml", "bitbucket-pipelines.yml") \
               or rel.startswith(".circleci/"):
                ci.append(rel)
            if ext in (".tf", ".tfvars") or fname in ("serverless.yml", "template.yaml", "Pulumi.yaml") \
               or re.search(r"(?:^|/)(?:k8s|kubernetes|helm|charts|deploy)/", rel + "/") and ext in (".yml", ".yaml"):
                iac.append(rel)
            if fname in ("Caddyfile", "ecosystem.config.js", "ecosystem.config.cjs") or \
               fnmatch.fnmatch(fname, "nginx*.conf") or ext == ".service" or \
               ("nginx" in rel.lower() and ext == ".conf") or fname in (".htaccess", "httpd.conf"):
                proxy.append(rel)
            if fname in ("AndroidManifest.xml", "Info.plist", "google-services.json",
                         "GoogleService-Info.plist", "firebase.json", "firestore.rules", "storage.rules"):
                mobile.append(rel)
            if ext in (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".sqlite", ".sqlite3", ".db",
                       ".dump", ".bak") or fname in ("id_rsa", "id_ed25519", ".npmrc", ".pypirc",
                                                    "credentials", "serviceAccountKey.json") \
               or (ext == ".sql" and re.search(r"(?i)dump|backup|prod", fname)):
                sensitive_files.append(rel)
            if re.search(r"(?:^|/)app/.*route\.(?:ts|js|tsx|jsx)$", rel) or \
               re.search(r"(?:^|/)pages/api/", rel):
                next_route_handlers.append(rel)
            if "webhook" in rel.lower():
                signals["webhook handlers"].append(rel)

            if (ext in SOURCE_EXT or ext in SCHEMA_EXT or fname in ("AndroidManifest.xml", "Info.plist")) \
               and files_read < MAX_FILES_READ:
                text = read_text(full)
                if text is None:
                    continue
                files_read += 1
                for label, rx in ROUTE_PATTERNS.items():
                    n = len(rx.findall(text))
                    if n:
                        route_counts[label] += n
                        if len(route_files[label]) < 12:
                            route_files[label].append(rel)
                for label, rx in SIGNAL_PATTERNS.items():
                    if rx.search(text) and len(signals[label]) < 12 and rel not in signals[label]:
                        signals[label].append(rel)
                for label, rx in SINK_PATTERNS.items():
                    n = len(rx.findall(text))
                    if n:
                        sinks[label]["count"] = int(sinks[label]["count"]) + n  # type: ignore[arg-type]
                        files = sinks[label]["files"]  # type: ignore[assignment]
                        if len(files) < 8:  # type: ignore[arg-type]
                            files.append(rel)  # type: ignore[union-attr]
                if ext in SOURCE_EXT or ext in SCHEMA_EXT:
                    for label, rx in PII_COMPILED.items():
                        n = len(rx.findall(text))
                        if n:
                            pii[label]["count"] = int(pii[label]["count"]) + n  # type: ignore[arg-type]
                            pfiles = pii[label]["files"]  # type: ignore[assignment]
                            if len(pfiles) < 6:  # type: ignore[arg-type]
                                pfiles.append(rel)  # type: ignore[union-attr]

    # --- package.json analysis (declared ranges only; no network) ---
    node_found: Dict[str, Dict[str, str]] = defaultdict(dict)
    for pj in pkg_jsons:
        try:
            with open(pj, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        prod, dev = data.get("dependencies", {}) or {}, data.get("devDependencies", {}) or {}
        where = os.path.relpath(pj, root).replace(os.sep, "/")
        for cat, names in NODE_INTEREST.items():
            for n in names:
                for kind, table in (("prod", prod), ("dev", dev)):
                    if n in table:
                        node_found[cat][f"{n} ({where})"] = f"{table[n]} [{kind}]"
        scripts = data.get("scripts", {}) or {}
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            if hook in scripts:
                node_found["install-scripts"][f"{hook} ({where})"] = "present in this project's own package.json"

    py_found = sorted({n for n in PY_INTEREST for t in py_texts if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", t)})
    java_found = sorted({n for n in JAVA_INTEREST for t in java_texts if n in t})

    # --- git state ---
    git: Dict[str, object] = {"is_repo": False}
    if run_git(root, "rev-parse", "--is-inside-work-tree") == "true":
        git["is_repo"] = True
        git["shallow_clone"] = run_git(root, "rev-parse", "--is-shallow-repository") == "true"
        count = run_git(root, "rev-list", "--count", "HEAD")
        git["commits_on_HEAD"] = int(count) if count and count.isdigit() else None
        remotes = run_git(root, "remote", "-v")
        git["remote_hosts"] = sorted({re.sub(r"^.*?://", "", strip_creds(l.split()[1])).split("/")[0].split(":")[0]
                                      for l in (remotes or "").splitlines() if len(l.split()) > 1})
        tracked_out = run_git(root, "ls-files")
        tracked = set((tracked_out or "").splitlines())
        env_status = []
        for e in env_files:
            ignored = run_git(root, "check-ignore", "-q", "--no-index", e) is not None
            env_status.append({"file": e, "tracked": e in tracked, "gitignored": ignored,
                               "template": e.lower().endswith((".example", ".sample", ".template", ".dist"))})
        git["env_files"] = env_status
        git["tracked_sensitive_looking_files"] = [f for f in sensitive_files if f in tracked]
        for b in sorted(BUILD_DIRS):
            if any(t.startswith(b + "/") or f"/{b}/" in t for t in tracked):
                committed_build_dirs.append(b)
        git["committed_build_output_dirs"] = committed_build_dirs
        git["gitignore_present"] = os.path.exists(os.path.join(root, ".gitignore"))
        git["tracked_source_maps"] = len([t for t in tracked if t.endswith(".map")]) or 0
    else:
        git["env_files"] = [{"file": e, "tracked": None} for e in env_files]
        git["tracked_sensitive_looking_files"] = None

    app_type = []
    if next_route_handlers or any("next" in k for k in node_found.get("web", {})):
        app_type.append("Next.js")
    if route_counts.get("fastapi/flask routes"):
        app_type.append("Python web API")
    if route_counts.get("spring controllers"):
        app_type.append("Spring/Java web API")
    if route_counts.get("express/koa style routes") or route_counts.get("nest controllers"):
        app_type.append("Node web API")
    if flutter:
        app_type.append("Flutter mobile")

    report = {
        "root": root,
        "likely_app_types": app_type,
        "languages_by_file_count": dict(langs.most_common()),
        "manifests": manifests,
        "node_dependencies_of_interest": {k: v for k, v in node_found.items()},
        "python_packages_of_interest": py_found,
        "java_dependencies_of_interest": java_found,
        "flutter_project": flutter,
        "env_files_names_only": env_files,
        "docker_files": docker,
        "ci_cd_files": ci,
        "iac_files": iac,
        "proxy_or_process_config": proxy,
        "mobile_or_baas_config": mobile,
        "sensitive_looking_files": sensitive_files,
        "next_route_handlers_and_api_routes": next_route_handlers,
        "route_signals": {k: {"occurrences": route_counts[k], "example_files": v} for k, v in route_files.items()},
        "other_signals": {k: v for k, v in signals.items()},
        "dangerous_sink_hotspots": {k: v for k, v in sinks.items() if v["count"]},
        "personal_data_field_name_hints": {k: v for k, v in pii.items() if v["count"]},
        "directories_skipped_present": sorted(skipped_present),
        "git": git,
        "source_files_read": files_read,
        "notes": [
            "Counts are pattern hits for orientation, not findings. Read the code and trace data flow before reporting.",
            "Skipped directories (dependencies, build output) were not reviewed; inspect build output separately if it ships to production.",
            "No file contents are printed by this script; env files are listed by name only.",
        ],
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    def section(title: str, items) -> None:
        print(f"\n## {title}")
        if not items:
            print("- none found")
        elif isinstance(items, dict):
            for k, v in items.items():
                print(f"- {k}: {v}")
        else:
            for i in items[:60]:
                print(f"- {i}")
            if len(items) > 60:
                print(f"- ... and {len(items) - 60} more")

    print(f"# Discovery report: {root}")
    section("Likely application type", app_type)
    section("Languages (file counts)", dict(langs.most_common()))
    section("Manifests & lockfiles", manifests)
    for cat, d in node_found.items():
        section(f"Node: {cat}", dict(d))
    section("Python packages of interest", py_found)
    section("Java/Gradle dependencies of interest", java_found)
    env_lines = []
    for e in git["env_files"]:  # type: ignore[union-attr]
        flags = [f"{k}: {v}" for k, v in e.items() if k != "file"]
        env_lines.append(f"{e['file']} ({', '.join(flags)})" if flags else e["file"])
    section("Env files (names only; a tracked, non-template env file is a likely secret exposure)", env_lines)
    section("Docker / compose", docker)
    section("CI/CD", ci)
    section("IaC / Kubernetes", iac)
    section("Proxy / process manager config", proxy)
    section("Mobile / BaaS config", mobile)
    section("Sensitive-looking files (by name)", sensitive_files)
    section("Next.js route handlers / API routes", next_route_handlers)
    section("Route / entry-point signals", {k: f"{v['occurrences']} in e.g. {', '.join(v['example_files'][:5])}"
                                          for k, v in report["route_signals"].items()})
    section("Other signals", {k: ", ".join(v[:6]) for k, v in signals.items()})
    section("Dangerous-sink hotspots (pattern hits, not findings)",
            {k: f"{v['count']} in e.g. {', '.join(v['files'][:4])}" for k, v in report["dangerous_sink_hotspots"].items()})  # type: ignore[union-attr]
    section("Personal-data field-name hints (class + files only, never values)",
            {k: f"{v['count']} in e.g. {', '.join(v['files'][:4])}" for k, v in report["personal_data_field_name_hints"].items()})  # type: ignore[union-attr]
    section("Git", {k: v for k, v in git.items() if k != "env_files"})
    section("Skipped directories present", sorted(skipped_present))
    print("\nNotes:")
    for n in report["notes"]:  # type: ignore[union-attr]
        print(f"- {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
