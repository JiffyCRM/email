package db

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenInvalidDSN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := Open(ctx, "not-a-valid-dsn")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "create database pool")
}

func TestOpenValidDSNUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Syntactically valid PostgreSQL DSN pointing to an unreachable host.
	// Open should fail at the ping step, not the pool creation step.
	_, err := Open(ctx, "postgres://email:email@127.0.0.1:1/email?sslmode=disable&connect_timeout=1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ping database")
}

func TestCloseNil(t *testing.T) {
	// Should not panic.
	Close(nil)
}
