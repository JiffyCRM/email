// Package provider defines the OAuth provider abstraction for the Email
// service. It supports Gmail initially and allows additional providers
// (e.g., Outlook/Microsoft Graph) to be added later without changing the
// service layer.
//
// The package intentionally covers OAuth capabilities only
// (authorization, token exchange, token refresh, user-profile retrieval).
// Email receive/send operations belong to E29/E33 as separate, independently
// composed interfaces, so adding them here would break existing implementations.
package provider

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// OAuthProvider is the abstraction over OAuth capabilities of an email
// provider (e.g., Gmail, Outlook). It covers authorization, token exchange,
// token refresh, and user-profile retrieval only. It intentionally does NOT
// include email receive/send operations, which belong to E29/E33 and future
// tasks as separate, independently composed interfaces.
//
// A concrete provider can implement OAuthProvider together with future
// interfaces such as MessageReceiver and MessageSender without breaking
// existing OAuthProvider implementations, because each interface is small
// and independent.
type OAuthProvider interface {
	// Name returns the provider identifier (e.g., "gmail", "outlook").
	// Must match the `provider` column value in connected_mailboxes.
	Name() string

	// AuthURL builds the OAuth authorization URL for the given redirect URI
	// and scopes. Used by the UI to start the authorization flow (E25).
	AuthURL(redirectURI string, scopes []string) (string, error)

	// ExchangeCode exchanges an OAuth authorization code for tokens (E25).
	ExchangeCode(ctx context.Context, code, redirectURI string) (*TokenInfo, error)

	// RefreshToken refreshes an expired access token using a refresh token (E27).
	RefreshToken(ctx context.Context, refreshToken string) (*TokenInfo, error)

	// UserInfo retrieves the provider account identity and email address
	// using an access token (E25/E26 — used to populate mailbox identity).
	UserInfo(ctx context.Context, accessToken string) (*UserInfo, error)
}

// UserInfo is the provider account identity returned by UserInfo.
type UserInfo struct {
	ProviderAccountID string // opaque provider account ID (e.g., Google sub claim)
	Email             string // provider email address (for HMAC hashing at registration)
}

// TokenInfo is the result of a token exchange or refresh. Plain data only;
// encryption at rest is handled by E26.
type TokenInfo struct {
	AccessToken  string
	RefreshToken string
	Expiry       time.Time
	TokenType    string
}

// Registry maps provider names to OAuthProvider implementations.
//
// Registration is intended to happen only during service startup, before any
// concurrent lookups. The registry is immutable after startup; Register is
// not safe for concurrent use and no mutex is added.
type Registry struct {
	providers map[string]OAuthProvider
}

// NewRegistry returns an empty Registry ready for startup registration.
func NewRegistry() *Registry {
	return &Registry{providers: make(map[string]OAuthProvider)}
}

// Register adds an OAuthProvider to the registry under the given name.
//
// Validation rules:
//   - name must be non-empty;
//   - p must be non-nil and must not wrap a typed nil value (for example,
//     a nil *gmailProvider pointer);
//   - p.Name() must equal name;
//   - name must not already be registered.
//
// Register on a nil Registry receiver returns an error without panicking.
func (r *Registry) Register(name string, p OAuthProvider) error {
	if r == nil {
		return errors.New("provider: registry is nil")
	}
	if len(strings.TrimSpace(name)) == 0 {
		return errors.New("provider: empty provider name")
	}
	if p == nil {
		return fmt.Errorf("provider: nil provider for %q", name)
	}
	if isTypedNil(p) {
		return fmt.Errorf("provider: typed nil provider for %q", name)
	}
	if p.Name() != name {
		return fmt.Errorf("provider: provider name %q does not match registration name %q", p.Name(), name)
	}
	if _, exists := r.providers[name]; exists {
		return fmt.Errorf("provider: duplicate registration for %q", name)
	}
	r.providers[name] = p
	return nil
}

// Get returns the OAuthProvider registered under name, or (nil, false) if
// no provider is registered under that name.
//
// Get on a nil Registry receiver returns (nil, false) without panicking.
func (r *Registry) Get(name string) (OAuthProvider, bool) {
	if r == nil {
		return nil, false
	}
	p, ok := r.providers[name]
	return p, ok
}

// isTypedNil reports whether p is an interface value that wraps a typed nil
// value (for example, a nil *gmailProvider pointer stored as an OAuthProvider).
// Such a value is non-nil as an interface but would panic if any method were
// called on it.
//
// Reflection is used here, narrowly scoped to kind checks, because Go
// interfaces do not provide a built-in way to distinguish a typed nil from a
// valid provider value.
func isTypedNil(p OAuthProvider) bool {
	v := reflect.ValueOf(p)
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func:
		return v.IsNil()
	default:
		return false
	}
}

// ProviderError represents a sanitized error from a provider operation.
//
// Message must be sanitized by the caller before assignment — it must never
// contain OAuth tokens, authorization codes, email content, or raw provider
// response bodies. ProviderError does not automatically sanitize arbitrary
// strings; callers are responsible for providing sanitized text.
type ProviderError struct {
	Provider string
	Code     string // e.g., "invalid_grant", "rate_limited", "network_error"
	Message  string // sanitized, safe for logs and API responses
	Err      error  // underlying cause (never logged raw)
}

// Error returns a sanitized message derived from Provider, Code, and Message.
// It never includes the underlying Err text.
func (e *ProviderError) Error() string {
	return fmt.Sprintf("provider %q: %s: %s", e.Provider, e.Code, e.Message)
}

// Unwrap returns the underlying error for programmatic inspection.
func (e *ProviderError) Unwrap() error {
	return e.Err
}
