package provider

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeOAuthProvider is a controllable OAuthProvider implementation for tests.
type fakeOAuthProvider struct {
	name    string
	authURL string
	err     error
}

func (f *fakeOAuthProvider) Name() string { return f.name }
func (f *fakeOAuthProvider) AuthURL(redirectURI string, scopes []string) (string, error) {
	return f.authURL, f.err
}
func (f *fakeOAuthProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*TokenInfo, error) {
	return nil, f.err
}
func (f *fakeOAuthProvider) RefreshToken(ctx context.Context, refreshToken string) (*TokenInfo, error) {
	return nil, f.err
}
func (f *fakeOAuthProvider) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	return nil, f.err
}

// typedNilProvider is a concrete type used to test typed-nil protection.
// A nil *typedNilProvider stored as an OAuthProvider is non-nil as an
// interface but would panic if any method were called on it.
type typedNilProvider struct{}

func (p *typedNilProvider) Name() string { return "typed-nil" }
func (p *typedNilProvider) AuthURL(redirectURI string, scopes []string) (string, error) {
	return "", nil
}
func (p *typedNilProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*TokenInfo, error) {
	return nil, nil
}
func (p *typedNilProvider) RefreshToken(ctx context.Context, refreshToken string) (*TokenInfo, error) {
	return nil, nil
}
func (p *typedNilProvider) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	return nil, nil
}

func TestRegistryRegisterAndGet(t *testing.T) {
	r := NewRegistry()
	p := &fakeOAuthProvider{name: "gmail", authURL: "https://accounts.google.com/o/oauth2/auth"}

	require.NoError(t, r.Register("gmail", p))

	got, ok := r.Get("gmail")
	require.True(t, ok)
	require.Equal(t, "gmail", got.Name())
	url, err := got.AuthURL("https://example.com/callback", nil)
	require.NoError(t, err)
	require.Equal(t, "https://accounts.google.com/o/oauth2/auth", url)
}

func TestRegistryGetUnknown(t *testing.T) {
	r := NewRegistry()

	got, ok := r.Get("unknown")
	require.False(t, ok)
	require.Nil(t, got)
}

func TestRegistryRegisterDuplicate(t *testing.T) {
	r := NewRegistry()
	p := &fakeOAuthProvider{name: "gmail"}

	require.NoError(t, r.Register("gmail", p))
	require.Error(t, r.Register("gmail", p), "duplicate registration must be rejected")
}

func TestRegistryRegisterEmptyName(t *testing.T) {
	r := NewRegistry()
	p := &fakeOAuthProvider{name: "gmail"}

	require.Error(t, r.Register("", p))
	require.Error(t, r.Register("   ", p))
}

func TestRegistryRegisterNilProvider(t *testing.T) {
	r := NewRegistry()

	require.Error(t, r.Register("gmail", nil), "nil provider must be rejected")
}

func TestRegistryRegisterTypedNilProvider(t *testing.T) {
	r := NewRegistry()

	// A nil *typedNilProvider stored as OAuthProvider is non-nil as an
	// interface but wraps a typed nil value.
	var p OAuthProvider = (*typedNilProvider)(nil)
	require.Error(t, r.Register("typed-nil", p), "typed nil provider must be rejected")

	// Registry must be unchanged: lookup must not find the typed nil provider.
	got, ok := r.Get("typed-nil")
	require.False(t, ok)
	require.Nil(t, got)
}

func TestRegistryRegisterNameMismatch(t *testing.T) {
	r := NewRegistry()
	p := &fakeOAuthProvider{name: "gmail"}

	require.Error(t, r.Register("outlook", p), "provider name must match registration name")
}

func TestRegistryNilReceiverGet(t *testing.T) {
	var r *Registry

	got, ok := r.Get("gmail")
	require.False(t, ok)
	require.Nil(t, got)
}

func TestRegistryNilReceiverRegister(t *testing.T) {
	var r *Registry

	require.Error(t, r.Register("gmail", &fakeOAuthProvider{name: "gmail"}))
}

func TestUserInfoFields(t *testing.T) {
	u := UserInfo{
		ProviderAccountID: "google-sub-123",
		Email:             "user@example.com",
	}
	require.Equal(t, "google-sub-123", u.ProviderAccountID)
	require.Equal(t, "user@example.com", u.Email)
}

func TestTokenInfoFields(t *testing.T) {
	expiry := time.Now().Add(time.Hour)
	ti := TokenInfo{
		AccessToken:  "ya29.access-token",
		RefreshToken: "1//refresh-token",
		Expiry:       expiry,
		TokenType:    "Bearer",
	}
	require.Equal(t, "ya29.access-token", ti.AccessToken)
	require.Equal(t, "1//refresh-token", ti.RefreshToken)
	require.Equal(t, expiry, ti.Expiry)
	require.Equal(t, "Bearer", ti.TokenType)
}

func TestProviderErrorErrorExcludesUnderlyingErr(t *testing.T) {
	underlying := errors.New("raw provider response body with secret")
	err := &ProviderError{
		Provider: "gmail",
		Code:     "invalid_grant",
		Message:  "invalid authorization code",
		Err:      underlying,
	}

	msg := err.Error()
	require.Contains(t, msg, "gmail")
	require.Contains(t, msg, "invalid_grant")
	require.Contains(t, msg, "invalid authorization code")
	require.NotContains(t, msg, underlying.Error(), "Error() must not include underlying Err text")
}

func TestProviderErrorUnwrapReturnsUnderlyingErr(t *testing.T) {
	underlying := errors.New("network timeout")
	err := &ProviderError{
		Provider: "gmail",
		Code:     "network_error",
		Message:  "network timeout",
		Err:      underlying,
	}

	require.IsType(t, &ProviderError{}, err)
	require.ErrorIs(t, err, underlying)
	require.Equal(t, underlying, err.Unwrap())
}
