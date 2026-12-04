# email — JiffyCRM Email Service

The Email Service is a JiffyCRM microservice foundation. It currently provides
configuration loading, structured logging, a gRPC server with health checks,
authentication middleware, PostgreSQL connection management, database migration
support, and a Membership gRPC client. Email business RPCs are not yet
implemented (E54 pending).

## Structure

- `cmd/server/` — gRPC server entry point
- `cmd/migrate/` — migration command entry point (`up` / `down`)
- `internal/auth/` — `x-user-id` authentication middleware
- `internal/config/` — environment variable configuration loading
- `internal/db/` — PostgreSQL connection pool management
- `internal/logging/` — structured JSON logging
- `internal/migrate/` — migration runner
- `internal/permission/` — Membership gRPC client
- `internal/server/` — gRPC server setup with interceptors and health
- `migrations/` — SQL migration files (`NNN_name.up.sql` / `NNN_name.down.sql`)

## Implemented Capabilities

### Configuration Loading and Validation

`internal/config/config.go` loads configuration from environment variables via
`config.Load()`. Required and optional variables:

| Variable | Required | Default | Notes |
|---|---|---|---|
| `DATABASE_URL` | yes | — | Dedicated Email PostgreSQL database connection string |
| `GRPC_PORT` | no | none | gRPC listen port. No default is hardcoded; must be set to start the server |
| `LOG_LEVEL` | no | `info` | One of `debug`, `info`, `warn`, `error` |
| `MEMBERSHIP_ADDR` | no | `localhost:50052` | Membership gRPC service address |

`Config.String()` redacts secret values and is safe for logging.

### Structured JSON Logging

`internal/logging/logging.go` provides `logging.New(level)` which creates a
`slog.Logger` writing JSON to `os.Stdout`. Level filtering is driven by the
`LOG_LEVEL` environment variable. Secret values are never logged.

## Logging
...

## Logging

Logging uses Go's standard `log/slog` (see `internal/logging/logging.go`),
following the conventions of the existing JiffyCRM backend services:

- Output is JSON written to `os.Stdout`.
- Level filtering is driven by `LOG_LEVEL` via `config.Load()`.
- Supported levels: `debug`, `info`, `warn`, `error` (default: `info`).
- `slog.SetDefault` is not called by the logging package itself; caller
  wiring (E05) owns that.

Structured key-value logging is used rather than formatted plain-text messages.
Secret values are never logged.

### gRPC Server and Health Check

`internal/server/grpc.go` creates a gRPC server with recovery, logging, and
authentication interceptors. The `grpc.health.v1.Health` service is registered
and reflection is enabled. No Email business RPCs are registered yet.

### Authentication Middleware (`x-user-id`)

`internal/auth/context.go` provides `UnaryServerInterceptor()`, which extracts
and validates the `x-user-id` gRPC metadata key on every request except the
health service. The value must be a non-empty, non-nil UUID. The authenticated
user ID is stored in the request context and retrievable via
`auth.UserIDFromContext(ctx)`. The health service (`/grpc.health.v1.Health/`)
is exempt from authentication.

### PostgreSQL Connection Pool

`internal/db/db.go` provides `db.Open(ctx, databaseURL)` which creates a
`pgxpool.Pool`, pings the database with a 10-second timeout, and returns the
pool. `db.Close(pool)` is nil-safe and releases pool resources.

### Database Migration Runner

`internal/migrate/migrate.go` provides `migrate.Up` and `migrate.Down`.
Migration files follow the `NNN_name.up.sql` / `NNN_name.down.sql` naming
convention and are read from the `migrations/` directory (configurable via the
`MIGRATIONS_DIR` environment variable). A `schema_migrations` tracking table
is created automatically. Each migration runs in its own transaction.

### Membership gRPC Client

`internal/permission/client.go` wraps the generated
`membershipv1.MembershipServiceClient` and provides:

- `CheckPermission(ctx, organizationID, internalID, code)` — checks a single
  permission code
- `CheckPermissions(ctx, organizationID, internalID, codes)` — checks multiple
  permission codes

Both methods extract the authenticated user ID from the request context via
`auth.UserIDFromContext(ctx)` and attach it as outgoing `x-user-id` metadata so
the Membership service can authenticate the caller. Each call has a 5-second
timeout.

## Requirements

- Go 1.26.5 (per `go.mod`)
- PostgreSQL database reachable via `DATABASE_URL` (for database operations)
- Membership service at `MEMBERSHIP_ADDR` (for permission checks)

## Running the Service

### Build

```bash
cd /home/areda04/JiffyCRM/email
go build ./...
```

### Run the gRPC Server

```bash
cd /home/areda04/JiffyCRM/email
export DATABASE_URL="postgres://user:pass@localhost:5432/db?sslmode=disable"
export GRPC_PORT="50056"
export LOG_LEVEL="info"
export MEMBERSHIP_ADDR="localhost:50052"
go run ./cmd/server
```

The server listens on the configured gRPC port, sets health status to
`SERVING` once listening, and handles SIGINT/SIGTERM for graceful shutdown.

### Run Migrations

```bash
cd /home/areda04/JiffyCRM/email
export DATABASE_URL="postgres://user:pass@localhost:5432/db?sslmode=disable"
go run ./cmd/migrate up
go run ./cmd/migrate down
```

Use `MIGRATIONS_DIR` to override the migration directory (default: `migrations`).

## Health Check and Authentication

The gRPC server registers `grpc.health.v1.Health`. The health service is
exempt from authentication and responds without `x-user-id`.

All other gRPC methods require the `x-user-id` metadata key containing a valid
UUID. Missing, empty, or invalid values return `codes.Unauthenticated`.

## Testing

```bash
cd /home/areda04/JiffyCRM/email
go build ./...
go vet ./...
gofmt -l .
go test ./... -count=1
```

Test coverage includes configuration validation, authentication middleware,
migration file loading and ordering, PostgreSQL connection handling, and
Membership client metadata propagation.