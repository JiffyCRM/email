# Email Service Security Policy

This document describes the security practices and protections implemented in
the Email Service, with a focus on secret handling, sensitive data logging, and
defense-in-depth controls.

## Never Log Secrets or Credentials

The following must **never** appear in log output, error messages, API
responses, or any other observable surface:

- Passwords
- OAuth tokens (access tokens, refresh tokens, authorization codes)
- Client secrets
- API keys
- Encryption keys
- Database connection strings containing credentials
- Any other shared secret or credential

This applies to all log levels (debug, info, warn, error), including panic
recovery logs and structured log attributes.

## Never Log Email Message Bodies or Sensitive Email Data

Email message content, subject lines, sender/recipient addresses, and any other
message metadata that could reveal sensitive information must **never** be
logged. This is a strict backend enforcement, not a UI-level concern. Agents and
other callers must not gain access to sensitive data merely because the UI hides
it.

## Structured Logging Redaction (E15)

The Email service uses `log/slog` structured logging with JSON output to
`os.Stdout`. A redacting handler wraps the underlying JSON handler and replaces
the values of any attribute whose key (case-insensitive) contains one of the
following substrings:

- `secret`
- `token`
- `password`
- `oauth`
- `credential`

Redacted values are replaced with the string `<redacted>`. Nested
`slog.Group` values are recursively redacted.

### Redaction Limitations

- Redaction applies to structured attribute key-value pairs only.
- Sensitive values embedded directly in log message strings (the first argument
  to `logger.Info`, `logger.Error`, etc.) are **not** redacted. Callers must
  never include secrets or sensitive data in message strings.
- Redaction is defense in depth. It is **not** permission to log secrets or
  sensitive data under the assumption that redaction will catch them.

## Panic Recovery Logging Policy

The gRPC recovery interceptor recovers from panics in handlers and returns an
`Internal` error to the client. Raw panic values are **never** logged. Only the
gRPC method name is recorded as diagnostic context. Panic values are not
exposed to clients.

## Configuration Redaction

`Config.String()` returns a sanitized representation of configuration suitable
for logging. The `DatabaseURL` field is always redacted as `<redacted>` and its
actual value never appears in the output. No OAuth, encryption, or other secret
fields exist in `Config` at this time (see Q04, Q06, Q10 in
`kilo-notes/QUESTIONS_AND_BLOCKERS.md`).

## Defense in Depth

All logging and secret-handling protections are defense in depth. The primary
control is that developers must never write secrets, OAuth tokens, credentials,
or sensitive email data to logs. Redaction and sanitization are safety nets,
not substitutes for disciplined coding.
