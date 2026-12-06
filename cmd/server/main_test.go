package main

import (
	"strings"
	"testing"
)

func resetEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"DATABASE_URL", "GRPC_PORT", "LOG_LEVEL", "EMAIL_TOKEN_ENCRYPTION_KEY"} {
		t.Setenv(key, "")
	}
}

func TestRunMissingGRPCPort(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")

	err := run()
	if err == nil {
		t.Fatal("expected error when GRPC_PORT is unset")
	}
	if !strings.Contains(err.Error(), "GRPC_PORT is required") {
		t.Fatalf("expected 'GRPC_PORT is required' error, got: %v", err)
	}
}

func TestRunMissingDatabaseURL(t *testing.T) {
	resetEnv(t)
	t.Setenv("GRPC_PORT", "50056")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")

	err := run()
	if err == nil {
		t.Fatal("expected error when DATABASE_URL is unset")
	}
	if !strings.Contains(err.Error(), "DATABASE_URL is required") {
		t.Fatalf("expected 'DATABASE_URL is required' error, got: %v", err)
	}
}
