package config

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetEnv clears all Email config env vars so each test starts from a clean
// slate. DATABASE_URL must be set explicitly by tests that need it.
func resetEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"DATABASE_URL", "GRPC_PORT", "LOG_LEVEL", "EMAIL_TOKEN_ENCRYPTION_KEY", "GMAIL_OAUTH_CLIENT_ID", "GMAIL_OAUTH_CLIENT_SECRET", "GMAIL_OAUTH_REDIRECT_URI", "EMAIL_HMAC_SECRET", "UI_ASSERTION_PUBLIC_KEY"} {
		t.Setenv(key, "")
	}
}

// setRequiredOAuthEnv sets all required Gmail OAuth env vars to test values.
func setRequiredOAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GMAIL_OAUTH_CLIENT_ID", "test-client-id")
	t.Setenv("GMAIL_OAUTH_CLIENT_SECRET", "test-client-secret")
	t.Setenv("GMAIL_OAUTH_REDIRECT_URI", "https://localhost:3000/api/auth/gmail/callback")
	t.Setenv("EMAIL_HMAC_SECRET", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("UI_ASSERTION_PUBLIC_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
}

func TestLoadValidConfig(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	t.Setenv("LOG_LEVEL", "debug")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "postgres://email:email@localhost:5432/email?sslmode=disable", cfg.DatabaseURL)
	assert.Equal(t, 50056, cfg.GRPCPort)
	assert.Equal(t, slog.LevelDebug, cfg.LogLevel)
	require.Len(t, cfg.EmailEncryptionKey, 32)
	assert.Equal(t, "test-client-id", cfg.GmailOAuthClientID)
	assert.Equal(t, "test-client-secret", cfg.GmailOAuthClientSecret)
	assert.Equal(t, "https://localhost:3000/api/auth/gmail/callback", cfg.GmailOAuthRedirectURI)
	require.Len(t, cfg.EmailHMACSecret, 32)
}

func TestLoadValidConfigDefaults(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "postgres://email:email@localhost:5432/email?sslmode=disable", cfg.DatabaseURL)
	// No default port is hardcoded (Q01 pending): GRPCPort is 0 when unset.
	assert.Equal(t, 0, cfg.GRPCPort)
	assert.Equal(t, slog.LevelInfo, cfg.LogLevel)
	require.Len(t, cfg.EmailEncryptionKey, 32)
	require.Len(t, cfg.EmailHMACSecret, 32)
}

func TestLoadMissingDatabaseURL(t *testing.T) {
	resetEnv(t)
	t.Setenv("GRPC_PORT", "50056")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "DATABASE_URL is required"))
}

func TestLoadInvalidGRPCPortNonNumeric(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "not-a-port")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "GRPC_PORT must be a valid TCP port"))
}

func TestLoadInvalidGRPCPortOutOfRange(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "99999")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "GRPC_PORT must be a valid TCP port"))
}

func TestLoadInvalidLogLevel(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("LOG_LEVEL", "bogus")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "LOG_LEVEL must be one of debug, info, warn, error"))
}

func TestLoadLogLevelVariants(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cases := []struct {
		env  string
		want slog.Level
	}{
		{"", slog.LevelInfo},
		{"info", slog.LevelInfo},
		{"DEBUG", slog.LevelDebug},
		{"warn", slog.LevelWarn},
		{"WARNING", slog.LevelWarn},
		{"error", slog.LevelError},
	}

	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			resetEnv(t)
			t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
			t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
			setRequiredOAuthEnv(t)
			t.Setenv("LOG_LEVEL", tc.env)
			cfg, err := Load()
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.LogLevel)
		})
	}
}

func TestStringRedactsSecrets(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:secret@host:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cfg, err := Load()
	require.NoError(t, err)

	s := cfg.String()
	assert.NotContains(t, s, "postgres://email:secret@host:5432/email")
	assert.NotContains(t, s, "secret")
	assert.Contains(t, s, "DatabaseURL:<redacted>")
	assert.Contains(t, s, "GRPCPort:50056")
}

func TestStringRedactsDatabaseURLWithPassword(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:super-secret-password@db.example.com:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cfg, err := Load()
	require.NoError(t, err)

	s := cfg.String()
	assert.NotContains(t, s, "super-secret-password")
	assert.NotContains(t, s, "db.example.com")
	assert.Contains(t, s, "DatabaseURL:<redacted>")
}

func TestStringRedactsEmptyDatabaseURL(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "")
	t.Setenv("GRPC_PORT", "50056")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "DATABASE_URL is required"))
}

func TestLoadValidEncryptionKey(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	// 32 zero bytes, standard Base64-encoded with padding.
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cfg, err := Load()
	require.NoError(t, err)
	require.Len(t, cfg.EmailEncryptionKey, 32)
}

func TestLoadMissingEncryptionKey(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "EMAIL_TOKEN_ENCRYPTION_KEY is required"))
}

func TestLoadInvalidEncryptionKeyNotBase64(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "not-valid-base64!!!")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "EMAIL_TOKEN_ENCRYPTION_KEY must be standard Base64-encoded"))
}

func TestLoadInvalidEncryptionKeyWrongLength(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	// 16 bytes only (not 32).
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAA==")
	setRequiredOAuthEnv(t)

	_, err := Load()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "EMAIL_TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes"))
}

func TestStringRedactsEncryptionKey(t *testing.T) {
	resetEnv(t)
	t.Setenv("DATABASE_URL", "postgres://email:email@localhost:5432/email?sslmode=disable")
	t.Setenv("GRPC_PORT", "50056")
	t.Setenv("EMAIL_TOKEN_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	setRequiredOAuthEnv(t)

	cfg, err := Load()
	require.NoError(t, err)

	s := cfg.String()
	assert.Contains(t, s, "EmailEncryptionKey:<redacted>")
	// The raw Base64 value must not appear in the string representation.
	assert.NotContains(t, s, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
}
