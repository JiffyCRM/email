// Package logging provides structured logging for the Email service using Go's
// standard log/slog. It follows the conventions established by the existing
// JiffyCRM backend services (record, membership, entity, user, identity-link):
//
//   - JSON output to os.Stdout
//   - Level filtering via slog.HandlerOptions.Level
//   - slog.SetDefault is NOT called here; caller wiring (E05) owns that.
//   - Sensitive attribute values are redacted before output (E15).
package logging

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
)

// sensitiveKeys are case-insensitive substrings that mark an attribute as
// sensitive. Attribute keys containing any of these substrings have their
// values replaced with "<redacted>" before being written to the log output.
var sensitiveKeys = []string{
	"secret",
	"token",
	"password",
	"oauth",
	"credential",
}

// isSensitiveKey reports whether the attribute key matches a sensitive pattern
// (case-insensitive substring match).
func isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, s := range sensitiveKeys {
		if strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// redactAttr returns a copy of attr with sensitive values replaced by
// "<redacted>". Nested slog.Group values are recursively redacted.
func redactAttr(attr slog.Attr) slog.Attr {
	if isSensitiveKey(attr.Key) {
		return slog.Any(attr.Key, "<redacted>")
	}
	if attr.Value.Kind() == slog.KindGroup {
		groupAttrs := make([]any, 0, len(attr.Value.Group()))
		for _, a := range attr.Value.Group() {
			groupAttrs = append(groupAttrs, redactAttr(a))
		}
		return slog.Group(attr.Key, groupAttrs...)
	}
	return attr
}

// redactingHandler wraps an slog.Handler and redacts sensitive attribute
// values before they reach the underlying handler. This is integrated into
// the actual logging pipeline via New().
type redactingHandler struct {
	next slog.Handler
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	// slog.Record.Attrs is an iteration function, not a slice. Collect the
	// attributes, redact them, and add them to a new record.
	newRecord := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		newRecord.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, newRecord)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		redacted = append(redacted, redactAttr(a))
	}
	return &redactingHandler{next: h.next.WithAttrs(redacted)}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{next: h.next.WithGroup(name)}
}

// New creates a structured logger that writes JSON to os.Stdout at the given
// level. Sensitive attribute values (keys containing secret, token, password,
// oauth, or credential) are redacted before output.
func New(level slog.Level) *slog.Logger {
	return newWithWriter(level, os.Stdout)
}

// newWithWriter is the internal constructor used by New and by tests that
// need to capture output to a buffer.
func newWithWriter(level slog.Level, w io.Writer) *slog.Logger {
	return slog.New(&redactingHandler{
		next: slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}),
	})
}
