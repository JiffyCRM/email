package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewLoggerNonNil(t *testing.T) {
	logger := New(slog.LevelInfo)
	if logger == nil {
		t.Fatal("expected non-nil logger")
	}
}

func TestLoggerRespectsLevel(t *testing.T) {
	ctx := context.Background()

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
	if !infoLogger.Enabled(ctx, slog.LevelError) {
		t.Error("info logger should be enabled for LevelError")
	}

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

// captureLogger creates a logger writing to an in-memory buffer and returns
// both the logger and the buffer for inspection.
func captureLogger(t *testing.T) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	buf := &bytes.Buffer{}
	return newWithWriter(slog.LevelDebug, buf), buf
}

// parseLogOutput reads the buffer and returns parsed JSON objects for each
// line.
func parseLogOutput(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var entries []map[string]any
	dec := json.NewDecoder(buf)
	for {
		var entry map[string]any
		if err := dec.Decode(&entry); err != nil {
			break
		}
		entries = append(entries, entry)
	}
	return entries
}

func TestSensitiveKeysAreRedacted(t *testing.T) {
	logger, buf := captureLogger(t)

	logger.Info("test message",
		"secret", "my-secret-value",
		"password", "my-password",
		"oauth_token", "my-oauth-token",
		"api_credential", "my-credential",
		"normal_key", "normal-value",
	)

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	// Serialize the entire entry to check that sensitive values don't appear
	// anywhere in the JSON output.
	output, err := json.Marshal(entry)
	require.NoError(t, err)
	outputStr := string(output)
	assertNotContainsStr(t, outputStr, "my-secret-value")
	assertNotContainsStr(t, outputStr, "my-password")
	assertNotContainsStr(t, outputStr, "my-oauth-token")
	assertNotContainsStr(t, outputStr, "my-credential")
	// Non-sensitive values should remain unchanged.
	assertEqual(t, entry["normal_key"], "normal-value")
	// Redacted marker should be present for sensitive keys.
	assertEqual(t, entry["secret"], "<redacted>")
	assertEqual(t, entry["password"], "<redacted>")
	assertEqual(t, entry["oauth_token"], "<redacted>")
	assertEqual(t, entry["api_credential"], "<redacted>")
}

func TestSensitiveKeysCaseInsensitive(t *testing.T) {
	logger, buf := captureLogger(t)

	logger.Info("test message",
		"SECRET", "uppercase-secret",
		"OAuth_Token", "mixed-case-token",
		"Password", "mixed-case-password",
		"CREDENTIAL", "uppercase-credential",
	)

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	assertNotContains(t, entry, "uppercase-secret")
	assertNotContains(t, entry, "mixed-case-token")
	assertNotContains(t, entry, "mixed-case-password")
	assertNotContains(t, entry, "uppercase-credential")
	assertEqual(t, entry["SECRET"], "<redacted>")
	assertEqual(t, entry["OAuth_Token"], "<redacted>")
	assertEqual(t, entry["Password"], "<redacted>")
	assertEqual(t, entry["CREDENTIAL"], "<redacted>")
}

func TestNestedSlogGroupRedacted(t *testing.T) {
	logger, buf := captureLogger(t)

	logger.Info("test message",
		slog.Group("nested",
			"secret", "nested-secret",
			"normal", "nested-normal",
		),
	)

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	nested, ok := entry["nested"].(map[string]any)
	requireTrue(t, ok, "expected nested group to be a map")
	assertEqual(t, nested["secret"], "<redacted>")
	assertEqual(t, nested["normal"], "nested-normal")
}

func TestNonSensitiveAttributesUnchanged(t *testing.T) {
	logger, buf := captureLogger(t)

	logger.Info("test message",
		"method", "/email.v1.EmailService/GetEmail",
		"code", "OK",
		"duration_ms", int64(42),
	)

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	assertEqual(t, entry["method"], "/email.v1.EmailService/GetEmail")
	assertEqual(t, entry["code"], "OK")
	assertEqual(t, entry["duration_ms"], float64(42))
}

func TestWithAttrsSensitiveRedacted(t *testing.T) {
	logger, buf := captureLogger(t)

	boundLogger := logger.With(slog.String("secret", "bound-secret"), slog.String("normal", "bound-normal"))
	boundLogger.Info("test message")

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	assertEqual(t, entry["secret"], "<redacted>")
	assertEqual(t, entry["normal"], "bound-normal")

	output, err := json.Marshal(entry)
	require.NoError(t, err)
	assertNotContainsStr(t, string(output), "bound-secret")
}

func TestWithGroupSensitiveRedacted(t *testing.T) {
	logger, buf := captureLogger(t)

	groupLogger := logger.WithGroup("nested")
	groupLogger.Info("test message",
		"secret", "group-secret",
		"normal", "group-normal",
	)

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	nested, ok := entry["nested"].(map[string]any)
	requireTrue(t, ok, "expected nested group to be a map")
	assertEqual(t, nested["secret"], "<redacted>")
	assertEqual(t, nested["normal"], "group-normal")
}

func TestWithGroupAndWithAttrsCombined(t *testing.T) {
	logger, buf := captureLogger(t)

	combined := logger.WithGroup("nested").With(slog.String("secret", "combined-secret"), slog.String("normal", "combined-normal"))
	combined.Info("test message")

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]
	nested, ok := entry["nested"].(map[string]any)
	requireTrue(t, ok, "expected nested group to be a map")
	assertEqual(t, nested["secret"], "<redacted>")
	assertEqual(t, nested["normal"], "combined-normal")
}

func TestRecordFieldsPreserved(t *testing.T) {
	// Test PC preservation through the redacting handler directly.
	pc := uintptr(42)
	record := slog.NewRecord(time.Date(2024, 10, 26, 22, 13, 20, 0, time.UTC), slog.LevelInfo, "record message", pc)
	record.AddAttrs(slog.String("secret", "record-secret"), slog.String("normal", "record-normal"))

	captured := &capturedRecord{}
	capturingHandler := &capturingHandler{next: slog.NewTextHandler(io.Discard, nil), captured: captured}
	redacting := &redactingHandler{next: capturingHandler}

	redacting.Handle(context.Background(), record)

	assertEqual(t, captured.record.PC, pc)
	assertEqual(t, captured.record.Time, time.Date(2024, 10, 26, 22, 13, 20, 0, time.UTC))
	assertEqual(t, captured.record.Level, slog.LevelInfo)
	assertEqual(t, captured.record.Message, "record message")

	// Verify sensitive attr was redacted before reaching underlying handler.
	var capturedAttrs []slog.Attr
	captured.record.Attrs(func(a slog.Attr) bool {
		capturedAttrs = append(capturedAttrs, a)
		return true
	})
	var secretAttr slog.Attr
	for _, a := range capturedAttrs {
		if a.Key == "secret" {
			secretAttr = a
		}
	}
	assertEqual(t, secretAttr.Value.String(), "<redacted>")
	assertEqual(t, secretAttr.Value.Kind(), slog.KindString)

	// Test log output via the full pipeline.
	logger, buf := captureLogger(t)
	logger.Handler().Handle(context.Background(), record)

	entries := parseLogOutput(t, buf)
	requireLen(t, entries, 1)

	entry := entries[0]

	assertEqual(t, entry["time"], "2024-10-26T22:13:20Z")
	assertEqual(t, entry["level"], "INFO")
	assertEqual(t, entry["msg"], "record message")
	assertEqual(t, entry["secret"], "<redacted>")
	assertEqual(t, entry["normal"], "record-normal")
}

// capturedRecord holds a reference to the slog.Record received by a handler.
type capturedRecord struct {
	record *slog.Record
}

// capturingHandler captures the record passed to Handle before delegating.
type capturingHandler struct {
	next     slog.Handler
	captured *capturedRecord
}

func (h *capturingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *capturingHandler) Handle(ctx context.Context, r slog.Record) error {
	h.captured.record = &r
	return h.next.Handle(ctx, r)
}

func (h *capturingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &capturingHandler{next: h.next.WithAttrs(attrs), captured: h.captured}
}

func (h *capturingHandler) WithGroup(name string) slog.Handler {
	return &capturingHandler{next: h.next.WithGroup(name), captured: h.captured}
}

// Helper functions to keep test code readable.

func requireLen(t *testing.T, slice any, n int) {
	t.Helper()
	switch s := slice.(type) {
	case []map[string]any:
		if len(s) != n {
			t.Fatalf("expected length %d, got %d", n, len(s))
		}
	default:
		t.Fatalf("unsupported type %T", slice)
	}
}

func requireTrue(t *testing.T, cond bool, msg string) {
	t.Helper()
	if !cond {
		t.Fatal(msg)
	}
}

func assertEqual(t *testing.T, got, want any) {
	t.Helper()
	if got != want {
		t.Fatalf("expected %v (%T), got %v (%T)", want, want, got, got)
	}
}

func assertNotContains(t *testing.T, m map[string]any, substr string) {
	t.Helper()
	for k, v := range m {
		s := toString(v)
		if strings.Contains(s, substr) {
			t.Fatalf("key %q should not contain %q, got %v", k, substr, v)
		}
	}
}

func assertNotContainsStr(t *testing.T, s, substr string) {
	t.Helper()
	if strings.Contains(s, substr) {
		t.Fatalf("expected string %q to not contain %q", s, substr)
	}
}

func toString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	default:
		return ""
	}
}
