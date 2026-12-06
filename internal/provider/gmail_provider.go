// Package provider contains the Gmail OAuthProvider implementation for E25.
// It wraps Google's OAuth 2.0 endpoints and implements the existing E24
// OAuthProvider interface without modifying it.
//
// All sensitive values (authorization codes, access tokens, refresh tokens,
// client secret) are treated as confidential and never logged.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// gmailProvider implements provider.OAuthProvider for Gmail using Google's
// OAuth 2.0 endpoints.
type gmailProvider struct {
	clientID     string
	clientSecret string
	client       *http.Client
	tokenURL     string
	userInfoURL  string
}

// Name returns the provider identifier "gmail".
func (p *gmailProvider) Name() string {
	return "gmail"
}

// AuthURL builds the Google OAuth 2.0 authorization URL for the given redirect
// URI and scopes. The state parameter is appended by the caller (E25 Option A)
// using net/url to preserve any existing provider parameters.
func (p *gmailProvider) AuthURL(redirectURI string, scopes []string) (string, error) {
	if len(strings.TrimSpace(redirectURI)) == 0 {
		return "", fmt.Errorf("gmail: redirect URI is required")
	}
	if len(scopes) == 0 {
		return "", fmt.Errorf("gmail: at least one scope is required")
	}

	baseURL := "https://accounts.google.com/o/oauth2/v2/auth"
	params := url.Values{}
	params.Set("client_id", p.clientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("response_type", "code")
	params.Set("scope", strings.Join(scopes, " "))
	params.Set("access_type", "offline")
	params.Set("prompt", "consent")

	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("gmail: parse auth URL: %w", err)
	}
	u.RawQuery = params.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges an OAuth authorization code for tokens using Google's
// token endpoint. The authorization code is treated as confidential and never
// logged.
func (p *gmailProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*TokenInfo, error) {
	if len(strings.TrimSpace(code)) == 0 {
		return nil, fmt.Errorf("gmail: authorization code is required")
	}
	if len(strings.TrimSpace(redirectURI)) == 0 {
		return nil, fmt.Errorf("gmail: redirect URI is required")
	}

	data := url.Values{}
	data.Set("code", code)
	data.Set("client_id", p.clientID)
	data.Set("client_secret", p.clientSecret)
	data.Set("redirect_uri", redirectURI)
	data.Set("grant_type", "authorization_code")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("gmail: create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "network_error",
			Message:  "failed to exchange authorization code",
			Err:      err,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "token_exchange_failed",
			Message:  fmt.Sprintf("token exchange failed with status %d", resp.StatusCode),
			Err:      errors.New(string(body)),
		}
	}

	var result struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		TokenType    string `json:"token_type"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "invalid_response",
			Message:  "failed to decode token response",
			Err:      err,
		}
	}

	return &TokenInfo{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		Expiry:       time.Now().Add(time.Duration(result.ExpiresIn) * time.Second),
		TokenType:    result.TokenType,
	}, nil
}

// RefreshToken refreshes an expired access token using a refresh token.
// The refresh token is treated as confidential and never logged.
func (p *gmailProvider) RefreshToken(ctx context.Context, refreshToken string) (*TokenInfo, error) {
	if len(strings.TrimSpace(refreshToken)) == 0 {
		return nil, fmt.Errorf("gmail: refresh token is required")
	}

	data := url.Values{}
	data.Set("refresh_token", refreshToken)
	data.Set("client_id", p.clientID)
	data.Set("client_secret", p.clientSecret)
	data.Set("grant_type", "refresh_token")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("gmail: create refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "network_error",
			Message:  "failed to refresh token",
			Err:      err,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "token_refresh_failed",
			Message:  fmt.Sprintf("token refresh failed with status %d", resp.StatusCode),
			Err:      errors.New(string(body)),
		}
	}

	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "invalid_response",
			Message:  "failed to decode refresh response",
			Err:      err,
		}
	}

	return &TokenInfo{
		AccessToken:  result.AccessToken,
		RefreshToken: refreshToken,
		Expiry:       time.Now().Add(time.Duration(result.ExpiresIn) * time.Second),
		TokenType:    result.TokenType,
	}, nil
}

// UserInfo retrieves the provider account identity and email address using an
// access token. The access token is treated as confidential and never logged.
// The provider account ID is Google's stable "sub" claim, not the email
// address.
func (p *gmailProvider) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	if len(strings.TrimSpace(accessToken)) == 0 {
		return nil, fmt.Errorf("gmail: access token is required")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.userInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("gmail: create userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "network_error",
			Message:  "failed to retrieve user info",
			Err:      err,
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "userinfo_failed",
			Message:  fmt.Sprintf("userinfo request failed with status %d", resp.StatusCode),
			Err:      errors.New(string(body)),
		}
	}

	var result struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "invalid_response",
			Message:  "failed to decode userinfo response",
			Err:      err,
		}
	}

	if !result.EmailVerified {
		return nil, &ProviderError{
			Provider: "gmail",
			Code:     "email_not_verified",
			Message:  "Google account email is not verified",
		}
	}

	return &UserInfo{
		ProviderAccountID: result.Sub, // Google sub claim, not email address
		Email:             result.Email,
	}, nil
}

// NewGmailProvider creates a Gmail OAuthProvider with the given client
// credentials and HTTP client. The client may be nil, in which case
// http.DefaultClient is used. The tokenURL and userInfoURL default to Google's
// production endpoints but can be overridden for testing.
func NewGmailProvider(clientID, clientSecret string, client *http.Client) *gmailProvider {
	if client == nil {
		client = http.DefaultClient
	}
	return &gmailProvider{
		clientID:     clientID,
		clientSecret: clientSecret,
		client:       client,
		tokenURL:     "https://oauth2.googleapis.com/token",
		userInfoURL:  "https://www.googleapis.com/oauth2/v3/userinfo",
	}
}
