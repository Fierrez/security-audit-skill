# File upload security

Inspect every upload path: multipart handlers (multer, formidable, busboy, `UploadFile`, Spring `MultipartFile`), presigned-URL flows, avatar/resume/document import, archive extraction, image/PDF processing.

## Checks

- **Type validation:** server-side allow-list of extensions *and* content (magic bytes). Never trust `filename`, `Content-Type`, extension, or any client metadata.
- **Size and count limits:** request, per-file, per-user; protection against decompression bombs and image pixel floods
- **Filename handling:** sanitize, or better, generate your own names; block `../`, absolute paths, null bytes, reserved names
- **Storage location:** outside the web root; executable bit not set; separate bucket/domain for user content
- **Dangerous types:** HTML, SVG (script-capable), executables, `.php/.jsp/.aspx`, polyglots, Office files with macros. If served inline from your origin, they become stored XSS
- **Serving:** `Content-Disposition: attachment`, correct `Content-Type`, `X-Content-Type-Options: nosniff`, no directory listing
- **Processing:** image libraries and converters fed untrusted input (ImageMagick, ffmpeg, PDF parsers, resume/document parsers); run sandboxed and patched
- **Archives:** Zip Slip (`../` in entry names), symlink entries, nested bombs
- **Access control:** who can read/replace/delete an uploaded file? Predictable URLs or public buckets for private documents are IDOR/data exposure; presigned URLs should be short-lived and scoped
- **Malware scanning** for user-shared files where relevant
- **Privacy:** uploads (resumes, IDs, medical docs) are sensitive data; see `privacy.md` for retention and third-party processing (e.g. sent to an AI parser)

## Disprove

Is the file ever served back or executed? Is storage non-executable and on a different origin? If uploads are write-only to a private bucket with validation, many classic issues don't apply.

## Severity hints

Upload leading to server-side code execution → Critical. Stored XSS via SVG/HTML served from the app origin → High. Public bucket of private documents → High/Critical. Missing size limits → Medium (DoS).
