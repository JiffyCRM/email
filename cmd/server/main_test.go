package main

import (
	"strings"
	"testing"
)

func resetEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"DATABASE_URL", "GRPC_PORT", "LOG_LEVEL", "EMAIL_TOKEN_ENCRYPTION_KEY", "GMAIL_OAUTH_CLIENT_ID", "GMAIL_OAUTH_CLIENT_SECRET", "GMAIL_OAUTH_REDIRECT_URI", "EMAIL_HMAC_SECRET", "UI_ASSERTION_PUBLIC_KEY"} {
		t.Setenv(key, "")
	}
}

func TestRunMissingGRPCPort(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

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
	setRequiredOAuthEnv(t)

	err := run()
	if err == nil {
		t.Fatal("expected error when DATABASE_URL is unset")
	}
	if !strings.Contains(err.Error(), "DATABASE_URL is required") {
		t.Fatalf("expected 'DATABASE_URL is required' error, got: %v", err)
	}
}

func setRequiredOAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GMAIL_OAUTH_CLIENT_ID", "test-client-id")
	t.Setenv("GMAIL_OAUTH_CLIENT_SECRET", "test-client-secret")
	t.Setenv("GMAIL_OAUTH_REDIRECT_URI", "https://localhost:3000/api/auth/gmail/callback")
	t.Setenv("EMAIL_HMAC_SECRET", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("UI_ASSERTION_PUBLIC_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
}
