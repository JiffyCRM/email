package logging

import (
	"context"
	"log/slog"
	"testing"
)

func TestNewLoggerNonNil(t *testing.T) {
	logger := New(slog.LevelInfo)
	if logger == nil {
		t.Fatal("expected non-nil logger")
	}
}

func TestLoggerRespectsLevel(t *testing.T) {
	ctx := context.Background()

	// Debug level enables debug and all higher levels.
	debugLogger := New(slog.LevelDebug)
	if !debugLogger.Enabled(ctx, slog.LevelDebug) {
		t.Error("debug logger should be enabled for LevelDebug")
	}
	if !debugLogger.Enabled(ctx, slog.LevelInfo) {
		t.Error("debug logger should be enabled for LevelInfo")
	}
	if !debugLogger.Enabled(ctx, slog.LevelWarn) {
		t.Error("debug logger should be enabled for LevelWarn")
	}
	if !debugLogger.Enabled(ctx, slog.LevelError) {
		t.Error("debug logger should be enabled for LevelError")
	}

	// Info level enables info and above, but not debug.
	infoLogger := New(slog.LevelInfo)
	if infoLogger.Enabled(ctx, slog.LevelDebug) {
		t.Error("info logger should NOT be enabled for LevelDebug")
	}
	if !infoLogger.Enabled(ctx, slog.LevelInfo) {
		t.Error("info logger should be enabled for LevelInfo")
	}
	if !infoLogger.Enabled(ctx, slog.LevelWarn) {
		t.Error("info logger should be enabled for LevelWarn")
	}

	// Warn level enables warn and error, but not info/debug.
	warnLogger := New(slog.LevelWarn)
	if warnLogger.Enabled(ctx, slog.LevelInfo) {
		t.Error("warn logger should NOT be enabled for LevelInfo")
	}
	if !warnLogger.Enabled(ctx, slog.LevelWarn) {
		t.Error("warn logger should be enabled for LevelWarn")
	}
	if !warnLogger.Enabled(ctx, slog.LevelError) {
		t.Error("warn logger should be enabled for LevelError")
	}

	// Error level enables only error.
	errorLogger := New(slog.LevelError)
	if errorLogger.Enabled(ctx, slog.LevelWarn) {
		t.Error("error logger should NOT be enabled for LevelWarn")
	}
	if !errorLogger.Enabled(ctx, slog.LevelError) {
		t.Error("error logger should be enabled for LevelError")
	}
}

func TestLoggerAllLevels(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		logger := New(level)
		if logger == nil {
			t.Fatalf("expected non-nil logger for level %v", level)
		}
	}
}
