# Logging & observability

Logs are a quiet data store with weak access control and long retention. Treat them as part of the data-flow model.

## Look for

`console.log/info/error/debug`, `print`, loggers (`winston`, `pino`, `logging`, `log4j`, `slf4j`), request/response logging middleware, ORM query logging, APM/telemetry/analytics SDKs, error trackers (Sentry etc.), audit logs, reverse-proxy access logs, AI tracing tools.

## Flag sensitive content in logs

- Passwords, tokens, API keys, session IDs, `Authorization` headers, cookies
- Database credentials and full connection strings (often logged at startup)
- PII: names, emails, phones, addresses, IDs, resumes, raw `user` objects
- Full request/response bodies on auth, payment, profile, or upload endpoints
- AI prompts and completions
- Query strings carrying tokens or emails (also leaks via Referer and proxies)

```js
console.log("User:", user)          // flag if `user` has hash, token, PII
logger.info({ req })                 // dumps headers and cookies
```

Check what the logged object actually contains by reading its type/model, not by guessing from the variable name.

## Also check

- Audit logging: are security-relevant events recorded (login success/failure, permission changes, data export, admin actions, deletions)? Absence is an architecture observation.
- Log integrity and access: who can read or modify logs? Where do they ship? Retention period?
- Log injection: user input written unsanitized into logs (newlines/format strings)
- Verbose debug logging enabled in production config
- Error responses/trackers leaking stack traces or PII to clients or third parties

## Severity hints

Credentials/tokens in logs → High. PII in application logs → Medium (High if shipped to a third party without controls). Missing audit logging → Low/Medium observation.
