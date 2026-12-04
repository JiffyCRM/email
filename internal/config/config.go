package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

// Config holds the Email service configuration loaded from environment
// variables. It intentionally contains only the fields that can be safely
// established without inventing unresolved values (see
// kilo-notes/QUESTIONS_AND_BLOCKERS.md, Q01/Q03/Q04).
//
// DATABASE_URL is required. LOG_LEVEL is optional and defaults to info.
// GRPC_PORT is optional; no default port is hardcoded because the approved
// Email gRPC port is pending confirmation (Q01). If GRPC_PORT is unset,
// GRPCPort is left at 0 and the caller must supply it before starting the
// server (see E05).
// MEMBERSHIP_ADDR is optional and defaults to localhost:50052, matching the
// existing service convention (record, entity, user all default to
// localhost:50052 for the membership gRPC endpoint).
//
// No OAuth, encryption, or database-name fields are included here: those
// secret/database values are not yet confirmed and must not be invented
// (Q03/Q04).
type Config struct {
	DatabaseURL    string
	GRPCPort       int
	MembershipAddr string
	LogLevel       slog.Level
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

	return Config{
		DatabaseURL:    databaseURL,
		GRPCPort:       grpcPort,
		MembershipAddr: membershipAddr,
		LogLevel:       level,
	}, nil
}

// String returns a sanitized representation of the configuration suitable for
// logging. Secret values are never exposed.
func (c Config) String() string {
	return fmt.Sprintf(
		"Config{DatabaseURL:<redacted>, GRPCPort:%d, MembershipAddr:%s, LogLevel:%s}",
		c.GRPCPort,
		c.MembershipAddr,
		c.LogLevel,
	)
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
