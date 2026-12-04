// Package logging provides structured logging for the Email service using Go's
// standard log/slog. It follows the conventions established by the existing
// JiffyCRM backend services (record, membership, entity, user, identity-link):
//
//   - JSON output to os.Stdout
//   - Level filtering via slog.HandlerOptions.Level
//   - slog.SetDefault is NOT called here; caller wiring (E05) owns that.
package logging

import (
	"log/slog"
	"os"
)

// New creates a structured logger that writes JSON to os.Stdout at the given
// level. The level is one of slog.LevelDebug, slog.LevelInfo,
// slog.LevelWarn, or slog.LevelError (typically sourced from config.LogLevel).
func New(level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}
