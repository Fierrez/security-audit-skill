# Language-specific security notes

The audit method is the same in every language: find entry points, find dangerous sinks, find the trust decisions between them, and trace. This file lists the sinks and idioms that matter per language. The patterns are *orientation*, not findings: a dangerous call with constant arguments is not a vulnerability.

`scripts/discover.py` reports pattern-hit counts for many of these sinks, so start there and read the files it points to.

## Generic procedure (use for any language, including ones not listed)

1. **Entry points:** HTTP handlers, RPC/GraphQL resolvers, CLI arguments, message-queue consumers, file/network/IPC parsers, deserializers, scheduled jobs, webhooks.
2. **Sinks:** process execution, database queries, filesystem paths, outbound network calls, HTML/template rendering, deserialization, dynamic evaluation/reflection, cryptography, logging.
3. **Trust decisions:** authentication and authorization checks, input validation, feature flags, debug switches, environment-gated behavior.
4. **Dependencies:** find the manifest and lockfile (`dependencies.md`).
5. **Trace and disprove:** source to sink, then try to disprove (validated? parameterized? reachable? authenticated?).
6. If you do not know the language well, say so, lower confidence, and prefer reporting "Potential" over "Confirmed".

## Cryptography and randomness (all languages)

- Password storage: fast hashes (MD5, SHA-1, plain SHA-256) are wrong; expect argon2id, bcrypt, or scrypt
- Tokens, session IDs, reset codes, API keys from non-cryptographic RNGs: `Math.random`, `rand()`, `java.util.Random`, Python `random`, Go `math/rand`, PHP `rand`/`mt_rand`
- ECB mode, static or reused IV/nonce, hardcoded keys, home-made crypto, unauthenticated encryption (no MAC/AEAD)
- Disabled certificate or hostname verification (`rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify`, trust-all `TrustManager`, `danger_accept_invalid_certs`)
- JWT: `alg: none` accepted, algorithm chosen from the token header, no `exp`/`aud`/`iss` checks
- Non-constant-time comparison of secrets/MACs

## JavaScript / TypeScript

`eval`, `new Function`, `vm` (not a sandbox), `child_process` with `shell: true`, `require(userInput)`, prototype pollution (`__proto__`, deep-merge of request bodies), `Object.assign`/spread into models (mass assignment), `path.join` with user input (traversal), ReDoS-prone regexes, `innerHTML`/`dangerouslySetInnerHTML`, `postMessage` without origin checks. TypeScript types are erased at runtime: a type annotation or `as` cast at a trust boundary is **not** validation; look for runtime schema validation (zod, joi, valibot).

## Python

`eval`/`exec`, `pickle`/`marshal`, `yaml.load` (not `safe_load`), `subprocess(..., shell=True)`, `os.system`, f-string or `%` SQL, Jinja2 with autoescape off or `render_template_string`, `assert` used for security checks (removed under `-O`), `tempfile.mktemp`, `tarfile.extractall`/`zipfile` traversal, XML parsers without XXE hardening, `requests(..., verify=False)`, `random` instead of `secrets`, Flask `debug=True`. See `stack-notes.md` for Django/FastAPI/Flask specifics.

## Java / Kotlin (including Android)

JDBC `Statement` with concatenation, `Runtime.exec`/`ProcessBuilder` with `sh -c`, `ObjectInputStream`, XXE (default `DocumentBuilderFactory`), SpEL/OGNL/EL injection, JNDI lookups with user input, `java.util.Random` for secrets, MD5/SHA-1, trust-all `TrustManager`/`HostnameVerifier`, `@CrossOrigin("*")`, `new File(base, input)` traversal, Jackson default typing.

**Android:** `android:exported="true"` components without permissions, `WebView` with `setJavaScriptEnabled(true)` plus `addJavascriptInterface`, `MODE_WORLD_READABLE`, `allowBackup="true"`, `usesCleartextTraffic="true"`, secrets in `SharedPreferences` or `BuildConfig`, `Log.d` of tokens/PII, implicit-intent and `PendingIntent` mutability issues, missing certificate pinning for high-risk apps (hardening).

## C# / .NET

`FromSqlRaw`/`ExecuteSqlRaw` with interpolation, `SqlCommand` concatenation, `Process.Start` with user input, `BinaryFormatter`/`NetDataContractSerializer`, missing `[Authorize]` or stray `[AllowAnonymous]`, mass assignment through model binding (use DTOs), `Html.Raw`, `ServerCertificateValidationCallback` returning true, `Path.Combine` with a rooted user path, `AllowAnyOrigin()` combined with credentials, antiforgery disabled, `UseDeveloperExceptionPage()` or Swagger in production, secrets in `appsettings*.json`.

## Go

`exec.Command("sh", "-c", ...)`, `fmt.Sprintf` into `db.Query`/`Exec`, `text/template` where `html/template` is needed, `template.HTML(userInput)`, `http.ServeFile`/`filepath.Join` traversal, `InsecureSkipVerify: true`, `math/rand` for secrets, ignored errors (`_ =`) on security checks, `http.Get(userURL)` (SSRF), default HTTP client/server with no timeouts (DoS), `net/http/pprof` or `expvar` exposed on the public mux, `gob`/`encoding/xml` on untrusted data, JWT keyfuncs that do not verify the signing method, trusting `X-Forwarded-For` blindly, data races on auth state or shared maps.

## Rust

Review every `unsafe` block and FFI boundary; `Command::new("sh").arg("-c")`; SQL built with `format!` (prefer bound parameters / compile-checked macros); `.unwrap()`/`.expect()` on request-derived values (panic = DoS); unbounded `serde` deserialization sizes; integer overflow in release builds; `transmute`; `danger_accept_invalid_certs`. Supply chain: check RUSTSEC advisories (`cargo audit`/`cargo-deny`) and `build.rs`/proc-macros, which execute at build time.

## PHP

Request data flows from `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER`; sinks: `eval`, `assert`, `include`/`require` with variables (LFI/RFI), `system`/`exec`/`shell_exec`/`passthru`/`popen`/`proc_open`/backticks, `unserialize`, string-built `mysqli_query`/PDO `query`, `extract()`, variable variables. Auth pitfalls: loose `==` type juggling (magic hashes like `0e...`), `md5`/`sha1` passwords instead of `password_hash`. Uploads: `move_uploaded_file` with the client's name or extension. Config: `display_errors=On`, `allow_url_include`, stray `phpinfo()`. **Laravel:** `$guarded = []`, raw Blade `{!! !!}`, `DB::raw` with input, `APP_DEBUG=true`, committed `APP_KEY`. **WordPress:** missing nonce and capability checks, `$wpdb->prepare` skipped, missing `esc_*` on output.

## Ruby / Rails

`system`/`exec`/backticks/`%x`/`open("|cmd")`, `eval`/`instance_eval`/`send(params[:m])`/`constantize` on input, `find_by_sql`/`where("... #{x}")`, `html_safe`/`raw`, `params.permit!`, `YAML.load` (use `safe_load`), `Marshal.load`, `render file:`/`inline:` with params, `redirect_to params[:url]`, `skip_before_action :authenticate...`, `protect_from_forgery` disabled, committed `secret_key_base`, `config.force_ssl = false`, public ActiveStorage, no `Rack::Attack` throttling.

## Swift / iOS

`NSAllowsArbitraryLoads` in `Info.plist`, tokens in `UserDefaults` instead of Keychain (check `kSecAttrAccessible`), `WKWebView` JS bridges or `loadHTMLString` with untrusted content, unvalidated URL-scheme/universal-link parameters, `print`/`NSLog` of secrets, no certificate pinning for high-risk apps (hardening), hardcoded keys in plists/xcconfig, biometric checks enforced only client-side.

## C / C++

Unbounded copies and formats (`strcpy`, `strcat`, `sprintf`, `gets`, `scanf("%s")`), format-string bugs (`printf(userInput)`), integer overflow in size calculations before `malloc`/`memcpy`, use-after-free, double free, off-by-one, uninitialized memory, `system`/`popen`, TOCTOU file races, `rand()` for secrets, unbounded parsers of network/file formats. Check hardening flags (PIE/ASLR, stack protector, `_FORTIFY_SOURCE`, RELRO) and recommend sanitizers and fuzzing. Check CMake/vcpkg/Conan dependency pinning.

## Embedded / IoT firmware (C/C++/Arduino/MicroPython)

Hardcoded Wi-Fi/MQTT/API credentials, default device passwords, MQTT or HTTP without TLS, OTA updates without signature verification, debug interfaces (UART/JTAG/serial console) left enabled in production, secrets in flash readable without protection, no secure boot, unauthenticated local control endpoints.

## Dart / Flutter

See `frontend.md` and `stack-notes.md`. Also: `HttpClient.badCertificateCallback` returning true, tokens in `shared_preferences` (use secure storage), `print`/`debugPrint` of sensitive data, unvalidated deep links, WebView JavaScript enabled with untrusted content, `--dart-define` secrets (extractable from the binary).

## Shell, PowerShell, Makefiles, CI scripts

Unquoted variables and word-splitting, `eval`, `curl | sh`, secrets passed as command-line arguments (visible in process lists), `chmod 777`, predictable temp files, `sudo` inside scripts, missing `set -euo pipefail` on deploy scripts. PowerShell: `Invoke-Expression`, `-ExecutionPolicy Bypass`, credentials in plain text.

## SQL and stored procedures

Dynamic SQL (`EXEC(@sql)`, `EXECUTE IMMEDIATE`, `format()` into queries), `SECURITY DEFINER` functions without a pinned `search_path`, `GRANT ALL`/grants to `PUBLIC`, default roles and passwords in seed scripts, missing row-level security in multi-tenant schemas, file/program-access privileges (`LOAD_FILE`, `INTO OUTFILE`, `COPY ... PROGRAM`).

## Infrastructure-as-code

See `infrastructure.md` (Terraform, Kubernetes, Docker, CI/CD).
