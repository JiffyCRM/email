# email — JiffyCRM Email Service

The Email Service is a new JiffyCRM microservice. It is not yet implemented.

## Structure

- `cmd/server/` — gRPC server entry point (planned)
- `cmd/migrate/` — migration command entry point (planned)

## Status

Not yet implemented. Initialization only (see E02).

## Roadmap

The Email Service roadmap is tracked in `kilo-notes/EMAIL_IMPLEMENTATION_PLAN.md`.

## Configuration

Configuration is loaded from environment variables by
`internal/config/config.go` (`config.Load()`). No `.env` file is used; secrets
are managed through Infisical in development (see `overview/README.md`).

| Variable | Required | Default | Notes |
|---|---|---|---|
| `DATABASE_URL` | yes | — | Dedicated Email PostgreSQL database (name pending Q03). |
| `GRPC_PORT` | no | none | Email gRPC listen port. No default is hardcoded because the approved port is pending confirmation (Q01; 50056 is proposed only). |
| `LOG_LEVEL` | no | `info` | One of `debug`, `info`, `warn`, `error`. |

Secret values (OAuth credentials, token encryption key, database credentials)
are not documented here; their environment variable names are not yet confirmed
(Q04) and must not be invented. Secret values are never logged or returned by
`Config.String()`.
