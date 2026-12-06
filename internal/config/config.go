package config

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config holds the Email service configuration loaded from environment
// variables.
//
// DATABASE_URL is required. LOG_LEVEL is optional and defaults to info.
// GRPC_PORT is optional; no default port is hardcoded because the approved
// Email gRPC port is pending confirmation (Q01). If GRPC_PORT is unset,
// GRPCPort is left at 0 and the caller must supply it before starting the
// server (see E05).
// MEMBERSHIP_ADDR is optional and defaults to localhost:50052, matching the
// existing service convention (record, entity, user all default to
// localhost:50052 for the membership gRPC endpoint).
// EMAIL_TOKEN_ENCRYPTION_KEY is required: it must be a standard Base64-encoded
// value that decodes to exactly 32 bytes (AES-256 key). It is injected at
// runtime via Infisical secrets-manager; it is never logged or exposed.
// GMAIL_OAUTH_CLIENT_ID is required: the Gmail OAuth client ID used by the
// Gmail OAuthProvider for AuthURL and ExchangeCode.
// GMAIL_OAUTH_CLIENT_SECRET is required: the Gmail OAuth client secret used
// by the Gmail OAuthProvider for ExchangeCode and RefreshToken. It is secret
// and never logged.
// GMAIL_OAUTH_REDIRECT_URI is required: the authoritative Gmail OAuth callback
// URI. It must be a valid absolute URI. It is used by AuthURL and ExchangeCode.
// The UI does not supply a redirect URI.
// EMAIL_HMAC_SECRET is required: it must be a standard Base64-encoded value
// that decodes to at least 32 bytes. It is used for HMAC-SHA256 hashing of
// email addresses at mailbox registration. It is injected at runtime via
// Infisical secrets-manager; it is never logged or exposed.
type Config struct {
	DatabaseURL            string
	GRPCPort               int
	MembershipAddr         string
	LogLevel               slog.Level
	EmailEncryptionKey     []byte
	GmailOAuthClientID     string
	GmailOAuthClientSecret string
	GmailOAuthRedirectURI  string
	GmailOAuthScopes       []string
	EmailHMACSecret        []byte
	UIAssertionPublicKey   []byte
}

// Load reads configuration from environment variables and returns a populated
// Config, or an error if required values are missing or invalid.
func Load() (Config, error) {
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if databaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}

	grpcPort := 0
	if rawPort := strings.TrimSpace(os.Getenv("GRPC_PORT")); rawPort != "" {
		parsed, err := strconv.Atoi(rawPort)
		if err != nil || parsed < 1 || parsed > 65535 {
			return Config{}, fmt.Errorf("GRPC_PORT must be a valid TCP port")
		}
		grpcPort = parsed
	}

	membershipAddr := strings.TrimSpace(os.Getenv("MEMBERSHIP_ADDR"))
	if membershipAddr == "" {
		membershipAddr = "localhost:50052"
	}

	level, err := parseLogLevel(os.Getenv("LOG_LEVEL"))
	if err != nil {
		return Config{}, err
	}

	encKey, err := loadEmailEncryptionKey()
	if err != nil {
		return Config{}, err
	}

	gmailClientID := strings.TrimSpace(os.Getenv("GMAIL_OAUTH_CLIENT_ID"))
	if gmailClientID == "" {
		return Config{}, fmt.Errorf("GMAIL_OAUTH_CLIENT_ID is required")
	}

	gmailClientSecret := strings.TrimSpace(os.Getenv("GMAIL_OAUTH_CLIENT_SECRET"))
	if gmailClientSecret == "" {
		return Config{}, fmt.Errorf("GMAIL_OAUTH_CLIENT_SECRET is required")
	}

	redirectURI := strings.TrimSpace(os.Getenv("GMAIL_OAUTH_REDIRECT_URI"))
	if redirectURI == "" {
		return Config{}, fmt.Errorf("GMAIL_OAUTH_REDIRECT_URI is required")
	}
	if _, err := url.ParseRequestURI(redirectURI); err != nil {
		return Config{}, fmt.Errorf("GMAIL_OAUTH_REDIRECT_URI must be a valid absolute URI: %w", err)
	}

	scopesRaw := strings.TrimSpace(os.Getenv("GMAIL_OAUTH_SCOPES"))
	var scopes []string
	if scopesRaw != "" {
		scopes = strings.Fields(scopesRaw)
	}

	hmacKey, err := loadEmailHMACKey()
	if err != nil {
		return Config{}, err
	}

	uiAssertionKey, err := loadUIAssertionPublicKey()
	if err != nil {
		return Config{}, err
	}

	return Config{
		DatabaseURL:            databaseURL,
		GRPCPort:               grpcPort,
		MembershipAddr:         membershipAddr,
		LogLevel:               level,
		EmailEncryptionKey:     encKey,
		GmailOAuthClientID:     gmailClientID,
		GmailOAuthClientSecret: gmailClientSecret,
		GmailOAuthRedirectURI:  redirectURI,
		GmailOAuthScopes:       scopes,
		EmailHMACSecret:        hmacKey,
		UIAssertionPublicKey:   uiAssertionKey,
	}, nil
}

// String returns a sanitized representation of the configuration suitable for
// logging. Secret values are never exposed.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{DatabaseURL:<redacted>, GRPCPort:%d, MembershipAddr:%s, LogLevel:%s, EmailEncryptionKey:<redacted>, GmailOAuthClientID:%s, GmailOAuthRedirectURI:%s, EmailHMACSecret:<redacted>, UIAssertionPublicKey:<redacted>}",
		c.GRPCPort,
		c.MembershipAddr,
		c.LogLevel,
		c.GmailOAuthClientID,
		c.GmailOAuthRedirectURI,
	)
}

// loadEmailEncryptionKey reads EMAIL_TOKEN_ENCRYPTION_KEY from the environment,
// standard Base64-decodes it, and requires exactly 32 decoded bytes. A missing,
// empty, or invalid key causes Load() to fail so the service starts closed.
func loadEmailEncryptionKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("EMAIL_TOKEN_ENCRYPTION_KEY"))
	if raw == "" {
		return nil, fmt.Errorf("EMAIL_TOKEN_ENCRYPTION_KEY is required")
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("EMAIL_TOKEN_ENCRYPTION_KEY must be standard Base64-encoded: %w", err)
	}
	if len(decoded) != 32 {
		return nil, fmt.Errorf("EMAIL_TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes, got %d", len(decoded))
	}
	return decoded, nil
}

// loadEmailHMACKey reads EMAIL_HMAC_SECRET from the environment, standard
// Base64-decodes it, and requires at least 32 decoded bytes (HMAC-SHA256
// key). A missing, empty, or invalid key causes Load() to fail so the service
// starts closed.
func loadEmailHMACKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("EMAIL_HMAC_SECRET"))
	if raw == "" {
		return nil, fmt.Errorf("EMAIL_HMAC_SECRET is required")
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("EMAIL_HMAC_SECRET must be standard Base64-encoded: %w", err)
	}
	if len(decoded) < 32 {
		return nil, fmt.Errorf("EMAIL_HMAC_SECRET must decode to at least 32 bytes, got %d", len(decoded))
	}
	return decoded, nil
}

// loadUIAssertionPublicKey reads UI_ASSERTION_PUBLIC_KEY from the environment,
// standard Base64-decodes it, and requires exactly 32 decoded bytes (Ed25519
// public key). A missing, empty, or invalid key causes Load() to fail so the
// service starts closed.
func loadUIAssertionPublicKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("UI_ASSERTION_PUBLIC_KEY"))
	if raw == "" {
		return nil, fmt.Errorf("UI_ASSERTION_PUBLIC_KEY is required")
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("UI_ASSERTION_PUBLIC_KEY must be standard Base64-encoded: %w", err)
	}
	if len(decoded) != 32 {
		return nil, fmt.Errorf("UI_ASSERTION_PUBLIC_KEY must decode to exactly 32 bytes (Ed25519 public key), got %d", len(decoded))
	}
	return decoded, nil
}

// parseLogLevel converts an environment value to a slog.Level. An empty or
// unrecognized value defaults to info; an explicitly unknown value returns an
// error.
func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("LOG_LEVEL must be one of debug, info, warn, error")
	}
}
