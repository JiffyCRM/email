package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// testServer is a mock HTTP server that simulates Google's OAuth endpoints.
type testServer struct {
	*httptest.Server
	tokenResponse    string
	userInfoResponse string
	tokenStatus      int
	userInfoStatus   int
}

func newTestServer() *testServer {
	s := &testServer{
		tokenResponse:    `{"access_token":"ya29.access-token","refresh_token":"1//refresh-token","expires_in":3600,"token_type":"Bearer"}`,
		userInfoResponse: `{"sub":"google-sub-123","email":"user@example.com","email_verified":true}`,
		tokenStatus:      http.StatusOK,
		userInfoStatus:   http.StatusOK,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/userinfo", s.handleUserInfo)
	s.Server = httptest.NewServer(mux)
	return s
}

func (s *testServer) handleToken(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(s.tokenStatus)
	w.Header().Set("Content-Type", "application/json")
	if s.tokenStatus == http.StatusOK {
		w.Write([]byte(s.tokenResponse))
	} else {
		w.Write([]byte(`{"error":"invalid_grant"}`))
	}
}

func (s *testServer) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(s.userInfoStatus)
	w.Header().Set("Content-Type", "application/json")
	if s.userInfoStatus == http.StatusOK {
		w.Write([]byte(s.userInfoResponse))
	} else {
		w.Write([]byte(`{"error":"invalid_token"}`))
	}
}

func newTestProvider(ts *testServer) *gmailProvider {
	return &gmailProvider{
		clientID:     "test-client-id",
		clientSecret: "test-client-secret",
		client:       ts.Client(),
		tokenURL:     ts.Server.URL + "/token",
		userInfoURL:  ts.Server.URL + "/userinfo",
	}
}

func TestGmailProviderName(t *testing.T) {
	p := newTestProvider(newTestServer())
	require.Equal(t, "gmail", p.Name())
}

func TestGmailProviderAuthURL(t *testing.T) {
	p := newTestProvider(newTestServer())
	url, err := p.AuthURL("https://example.com/callback", []string{"https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/userinfo.email"})
	require.NoError(t, err)
	require.Contains(t, url, "https://accounts.google.com/o/oauth2/v2/auth")
	require.Contains(t, url, "client_id=test-client-id")
	require.Contains(t, url, "redirect_uri=https%3A%2F%2Fexample.com%2Fcallback")
	require.Contains(t, url, "response_type=code")
	require.Contains(t, url, "scope=")
	require.Contains(t, url, "access_type=offline")
	require.Contains(t, url, "prompt=consent")
}

func TestGmailProviderAuthURLEmptyRedirectURI(t *testing.T) {
	p := newTestProvider(newTestServer())
	_, err := p.AuthURL("", []string{"https://www.googleapis.com/auth/gmail.readonly"})
	require.Error(t, err)
}

func TestGmailProviderAuthURLEmptyScopes(t *testing.T) {
	p := newTestProvider(newTestServer())
	_, err := p.AuthURL("https://example.com/callback", nil)
	require.Error(t, err)
}

func TestGmailProviderExchangeCode(t *testing.T) {
	ts := newTestServer()
	p := newTestProvider(ts)

	tokenInfo, err := p.ExchangeCode(context.Background(), "test-auth-code", "https://example.com/callback")
	require.NoError(t, err)
	require.Equal(t, "ya29.access-token", tokenInfo.AccessToken)
	require.Equal(t, "1//refresh-token", tokenInfo.RefreshToken)
	require.Equal(t, "Bearer", tokenInfo.TokenType)
	require.True(t, tokenInfo.Expiry.After(time.Now()))
}

func TestGmailProviderExchangeCodeEmptyCode(t *testing.T) {
	p := newTestProvider(newTestServer())
	_, err := p.ExchangeCode(context.Background(), "", "https://example.com/callback")
	require.Error(t, err)
}

func TestGmailProviderExchangeCodeEmptyRedirectURI(t *testing.T) {
	p := newTestProvider(newTestServer())
	_, err := p.ExchangeCode(context.Background(), "test-auth-code", "")
	require.Error(t, err)
}

func TestGmailProviderExchangeCodeServerError(t *testing.T) {
	ts := newTestServer()
	ts.tokenStatus = http.StatusBadRequest
	p := newTestProvider(ts)

	_, err := p.ExchangeCode(context.Background(), "test-auth-code", "https://example.com/callback")
	require.Error(t, err)
	pe, ok := err.(*ProviderError)
	require.True(t, ok)
	require.Equal(t, "token_exchange_failed", pe.Code)
}

func TestGmailProviderRefreshToken(t *testing.T) {
	ts := newTestServer()
	p := newTestProvider(ts)

	tokenInfo, err := p.RefreshToken(context.Background(), "1//refresh-token")
	require.NoError(t, err)
	require.Equal(t, "ya29.access-token", tokenInfo.AccessToken)
	require.Equal(t, "1//refresh-token", tokenInfo.RefreshToken)
	require.Equal(t, "Bearer", tokenInfo.TokenType)
	require.True(t, tokenInfo.Expiry.After(time.Now()))
}

func TestGmailProviderRefreshTokenEmpty(t *testing.T) {
	p := newTestProvider(newTestServer())
	_, err := p.RefreshToken(context.Background(), "")
	require.Error(t, err)
}

func TestGmailProviderUserInfo(t *testing.T) {
	ts := newTestServer()
	p := newTestProvider(ts)

	userInfo, err := p.UserInfo(context.Background(), "ya29.access-token")
	require.NoError(t, err)
	require.Equal(t, "google-sub-123", userInfo.ProviderAccountID)
	require.Equal(t, "user@example.com", userInfo.Email)
}

func TestGmailProviderUserInfoEmptyToken(t *testing.T) {
	p := newTestProvider(newTestServer())
	_, err := p.UserInfo(context.Background(), "")
	require.Error(t, err)
}

func TestGmailProviderUserInfoServerError(t *testing.T) {
	ts := newTestServer()
	ts.userInfoStatus = http.StatusUnauthorized
	p := newTestProvider(ts)

	_, err := p.UserInfo(context.Background(), "invalid-token")
	require.Error(t, err)
}

func TestGmailProviderUserInfoNotVerified(t *testing.T) {
	ts := newTestServer()
	ts.userInfoResponse = `{"sub":"google-sub-456","email":"unverified@example.com","email_verified":false}`
	p := newTestProvider(ts)

	_, err := p.UserInfo(context.Background(), "ya29.access-token")
	require.Error(t, err)
	pe, ok := err.(*ProviderError)
	require.True(t, ok)
	require.Equal(t, "email_not_verified", pe.Code)
}
