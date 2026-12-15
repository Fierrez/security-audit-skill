# Injection & dangerous sinks

Trace attacker-controlled input to the sink. A dangerous function with constant arguments is not a vulnerability.

Sources: query/path/body params, headers, cookies, uploaded filenames and contents, webhook payloads, data read from the DB that originated from users (stored injection), LLM output (untrusted), third-party API responses.

## SQL / NoSQL

Look for string-built queries, raw query APIs, and dynamic identifiers.

```js
// Vulnerable: input shapes the query structure
db.query(`SELECT * FROM users WHERE id = ${id}`)
db.query("... ORDER BY " + req.query.sort)
// Safer: parameterized values, allow-listed identifiers
db.query("SELECT * FROM users WHERE id = $1", [id])
const col = ({ name: "name", date: "created_at" })[sort] ?? "created_at"
```

Check dynamic `WHERE`, `ORDER BY`, `LIMIT`, `LIKE`, table/column names, and ORM escape hatches (`$queryRawUnsafe`, `sequelize.query`, `knex.raw`, `text()`, `.extra()`, `@Query(nativeQuery)` with concatenation). NoSQL: `find(req.body)` with operator injection (`{"$ne": null}`), `$where`.

## Command injection

`exec`, `execSync`, `spawn` with `shell: true`, `child_process`, Python `os.system`/`subprocess(..., shell=True)`, `Runtime.exec`, backticks. Prefer argument arrays with no shell; allow-list inputs. Check filenames and URLs passed to tools like ffmpeg, ImageMagick, git, curl.

## XSS

`dangerouslySetInnerHTML`, `innerHTML`/`outerHTML`/`document.write`, `v-html`, `{@html}`, `|safe`/`mark_safe`, unsanitized markdown-to-HTML, `href`/`src` built from user URLs (`javascript:`), SVG rendering, `eval`/`new Function`. Stored XSS in admin views (e.g. user-supplied resume text rendered raw) outranks reflected XSS. Check for a sanitizer (DOMPurify with a strict config) and a CSP.

## Template injection (SSTI)

Server-side templates rendering user-controlled *template strings* (Jinja2 `render_template_string`, Handlebars/EJS/Pug compiled from input, Freemarker/Thymeleaf expression injection).

## Path traversal

User-controlled paths reaching `readFile`, `createReadStream`, `sendFile`, `open()`, `File()`, archive extraction (Zip Slip), static-serving config. Look for `../`, absolute paths, encoded variants, symlinks. Safe pattern: resolve against a base directory and verify the result is still inside it; never use the user's filename for storage.

## SSRF

Server-side requests to user-influenced URLs: `fetch(url)`, `axios.get(url)`, `requests.get(url)`, `http.get`, image/URL fetchers, link previews, webhooks the user configures, PDF/HTML renderers, import-from-URL features, AI tools that browse. Impact depends on reaching `localhost`, `127.0.0.1`, private ranges, internal DNS, or cloud metadata (`169.254.169.254`). Check for allow-lists, DNS-rebinding-aware validation, redirect following, and whether responses are returned to the user (full-read SSRF vs blind).

## Other sinks worth a look

Unsafe deserialization (`pickle`, `yaml.load`, Java `ObjectInputStream`, `node-serialize`), `eval`, regex built from input (ReDoS), open redirects (`res.redirect(req.query.next)`), header/CRLF injection, XML external entities (XXE), log injection, prompt injection into LLM tools that can take actions (see `ai-privacy.md`).

## Disprove checklist

User-controlled? Parameterized or escaped? Allow-listed? Reachable and authenticated? Can the attacker influence *structure*, not just a value? If the answer to each mitigates it, record "Not exploitable based on analyzed code."

## Severity hints

Reachable unauthenticated SQLi/RCE/command injection → Critical. Authenticated SQLi, SSRF to metadata, stored XSS in admin context → High. Reflected XSS requiring a crafted link, open redirect → Medium/Low.
