// Package db provides PostgreSQL connection pool management for the Email
// service, following the conventions established by the existing JiffyCRM
// backend services (record, membership, entity, user, identity-link).
//
// It uses jackc/pgx/v5 with pgxpool to create a connection pool from a
// DATABASE_URL, pings the database at startup to verify connectivity, and
// provides a nil-safe Close helper.
//
// DATABASE_URL is provided by the E03 configuration package. No database
// name, user, or credentials are hardcoded here (see Q03 in
// kilo-notes/QUESTIONS_AND_BLOCKERS.md).
package db

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Open creates a PostgreSQL connection pool from databaseURL, pings the
// database to verify connectivity, and returns the pool. The caller is
// responsible for calling Close when the pool is no longer needed.
//
// The context is used for both pool creation and the startup ping. A
// 10-second timeout is applied to the ping independently.
func Open(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("create database pool: %w", err)
	}

	startupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if err := pool.Ping(startupCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	slog.Info("database connection established")
	return pool, nil
}

// Close releases the connection pool resources. It is safe to call with a nil
// pool.
func Close(pool *pgxpool.Pool) {
	if pool != nil {
		pool.Close()
	}
}
