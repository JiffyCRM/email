package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/auth"
	"github.com/JiffyCRM/email/internal/oauth"
	"github.com/JiffyCRM/email/internal/provider"
	"github.com/JiffyCRM/email/internal/service"
	emailv1 "github.com/JiffyCRM/email/internal/service/emailv1"
	membershipv1 "github.com/JiffyCRM/membership/api/membership/v1"
)

// fakePermissionChecker implements PermissionChecker for handler tests.
type fakePermissionChecker struct {
	allowed bool
	err     error
}

func (f *fakePermissionChecker) CheckPermission(ctx context.Context, organizationID, internalID uuid.UUID, code string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.allowed, nil
}

func (f *fakePermissionChecker) ListMyOrganizations(ctx context.Context) ([]*membershipv1.Organization, error) {
	if f.err != nil {
		return nil, f.err
	}
	return nil, nil
}

// fakeOAuthStore implements OAuthStore for handler tests.
type fakeOAuthStore struct {
	storeErr      error
	lookupResult  *oauth.OAuthStateCandidate
	consumeResult *oauth.OAuthState
	consumeErr    error
}

func (f *fakeOAuthStore) LookupState(ctx context.Context, stateHash []byte, flowID string) (*oauth.OAuthStateCandidate, error) {
	if f.storeErr != nil {
		return nil, f.storeErr
	}
	return f.lookupResult, nil
}

func (f *fakeOAuthStore) ValidateAndConsumeState(
	ctx context.Context,
	tx pgx.Tx,
	stateHash []byte,
	flowID string,
	nonceHash []byte,
	userID uuid.UUID,
	organizationID uuid.UUID,
	provider string,
) (*oauth.OAuthState, error) {
	if f.consumeErr != nil {
		return nil, f.consumeErr
	}
	return f.consumeResult, nil
}

func (f *fakeOAuthStore) StoreAuthRequest(
	ctx context.Context,
	tx pgx.Tx,
	userID uuid.UUID,
	organizationID uuid.UUID,
	flowID string,
	nonceHash []byte,
	stateHash []byte,
	redirectURI string,
	expiresAt time.Time,
) error {
	return f.storeErr
}

// fakeTokenStore implements TokenStore for handler tests.
type fakeTokenStore struct {
	storeErr error
}

func (f *fakeTokenStore) StoreEncryptedTokensTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	accessToken string,
	refreshToken string,
	expiry time.Time,
	scopes []string,
	tokenType string,
) error {
	return f.storeErr
}

func (f *fakeTokenStore) RetrieveEncryptedTokensTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
) (*oauth.TokenCredential, error) {
	return nil, f.storeErr
}

func (f *fakeTokenStore) AcquireRefreshLeaseTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
	leaseDurationSeconds int,
) (*oauth.TokenCredential, error) {
	return nil, f.storeErr
}

func (f *fakeTokenStore) ReleaseRefreshLeaseTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
) error {
	return f.storeErr
}

func (f *fakeTokenStore) StoreRefreshedTokensTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
	accessToken string,
	refreshToken string,
	expiry time.Time,
	scopes []string,
	tokenType string,
) error {
	return f.storeErr
}

// fakeOAuthProvider implements OAuthProvider for handler tests.
type fakeOAuthProvider struct {
	authURL        string
	token          *provider.TokenInfo
	userInfo       *provider.UserInfo
	err            *provider.ProviderError
	plainErr       error
	exchangeCalled bool
}

func (f *fakeOAuthProvider) Name() string { return "gmail" }
func (f *fakeOAuthProvider) AuthURL(redirectURI string, scopes []string) (string, error) {
	return f.authURL, nil
}
func (f *fakeOAuthProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*provider.TokenInfo, error) {
	f.exchangeCalled = true
	if f.plainErr != nil {
		return nil, f.plainErr
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.token, nil
}
func (f *fakeOAuthProvider) RefreshToken(ctx context.Context, refreshToken string) (*provider.TokenInfo, error) {
	return nil, nil
}
func (f *fakeOAuthProvider) UserInfo(ctx context.Context, accessToken string) (*provider.UserInfo, error) {
	return f.userInfo, nil
}

// mockTx is a minimal pgx.Tx mock for handler tests.
type mockTx struct {
	commitCalled   bool
	rollbackCalled bool
}

func (m *mockTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}
func (m *mockTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, nil
}
func (m *mockTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return &mockRow{}
}
func (m *mockTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	return nil
}
func (m *mockTx) Begin(ctx context.Context) (pgx.Tx, error) {
	return m, nil
}
func (m *mockTx) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	return m, nil
}
func (m *mockTx) Commit(ctx context.Context) error {
	m.commitCalled = true
	return nil
}
func (m *mockTx) Rollback(ctx context.Context) error {
	m.rollbackCalled = true
	return nil
}
func (m *mockTx) Ping(ctx context.Context) error { return nil }
func (m *mockTx) Close() error                   { return nil }
func (m *mockTx) Conn() *pgx.Conn                { return nil }
func (m *mockTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (m *mockTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (m *mockTx) LargeObjects() pgx.LargeObjects {
	return pgx.LargeObjects{}
}

var _ pgx.Tx = (*mockTx)(nil)

type mockRow struct{}

func (m *mockRow) Scan(dest ...any) error {
	for i := range dest {
		switch v := dest[i].(type) {
		case *uuid.UUID:
			*v = uuid.New()
		case *[]byte:
			*v = []byte("test-bytes")
		case *string:
			*v = "test-string"
		case *time.Time:
			*v = time.Now()
		case *bool:
			*v = false
		case *int32:
			*v = 0
		case *float64:
			*v = 0
		}
	}
	return nil
}
func (m *mockRow) Err() error     { return nil }
func (m *mockRow) Rows() pgx.Rows { return nil }

var _ pgx.Row = (*mockRow)(nil)

// newTestService creates a Service with fakes for handler unit tests.
func newTestService(
	permAllowed bool,
	permErr error,
	oauthStoreErr error,
	tokenStoreErr error,
	providerErr *provider.ProviderError,
	providerPlainErr error,
	authURL string,
	token *provider.TokenInfo,
	userInfo *provider.UserInfo,
	registerMailboxErr error,
) *service.Service {
	perm := &fakePermissionChecker{allowed: permAllowed, err: permErr}
	oauthStore := &fakeOAuthStore{storeErr: oauthStoreErr}
	tokenStore := &fakeTokenStore{storeErr: tokenStoreErr}
	provider := &fakeOAuthProvider{
		authURL:  authURL,
		token:    token,
		userInfo: userInfo,
		err:      providerErr,
		plainErr: providerPlainErr,
	}

	// Use a mailbox store that returns the configured error.
	// For tests that need the real store, we inject via the fake below.
	svc := service.New(
		perm,
		&fakeMailboxStore{registerErr: registerMailboxErr},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"https://www.googleapis.com/auth/gmail.readonly"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	return svc
}

// fakeMailboxStore implements MailboxStore with configurable register error.
type fakeMailboxStore struct {
	registerErr error
}

func (f *fakeMailboxStore) ListMailboxes(ctx context.Context, organizationID uuid.UUID) ([]service.Mailbox, error) {
	return nil, nil
}
func (f *fakeMailboxStore) RegisterMailbox(ctx context.Context, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*service.Mailbox, error) {
	if f.registerErr != nil {
		return nil, f.registerErr
	}
	return &service.Mailbox{MailboxID: uuid.New()}, nil
}
func (f *fakeMailboxStore) RegisterMailboxTx(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*service.Mailbox, error) {
	if f.registerErr != nil {
		return nil, f.registerErr
	}
	return &service.Mailbox{MailboxID: uuid.New()}, nil
}
func (f *fakeMailboxStore) DisconnectMailbox(ctx context.Context, organizationID, mailboxID uuid.UUID) error {
	return nil
}
func (f *fakeMailboxStore) GetMailboxOrganization(ctx context.Context, mailboxID uuid.UUID) (uuid.UUID, error) {
	return uuid.Nil, nil
}
func (f *fakeMailboxStore) GetMailboxByIDAndOrg(ctx context.Context, mailboxID, organizationID uuid.UUID) (*service.Mailbox, error) {
	return nil, nil
}

var _ service.MailboxStore = (*fakeMailboxStore)(nil)

func strPtr(s string) *string { return &s }

func slogTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(nil, nil))
}

func authCtx(userID uuid.UUID) context.Context {
	return auth.NewContextWithUserID(context.Background(), userID)
}

// TestCreateAuthRequestValid verifies a valid request returns an auth URL.
func TestCreateAuthRequestValid(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)

	svc := newTestService(
		true, nil, nil, nil, nil, nil,
		"https://accounts.google.com/o/oauth2/v2/auth",
		nil, nil, nil,
	)

	handler := NewEmailServiceServer(svc, slogTestLogger())
	resp, err := handler.CreateAuthRequest(authCtx(userID), &emailv1.CreateAuthRequestRequest{
		OrganizationId: orgID.String(),
		NonceHash:      nonceHash,
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.AuthUrl)
	require.True(t, strings.HasPrefix(resp.AuthUrl, "https://accounts.google.com/o/oauth2/v2/auth"))
	require.Len(t, resp.StateHash, 32)
	require.NotEmpty(t, resp.FlowId)
	require.NotNil(t, resp.ExpiresAt)
}

// TestCreateAuthRequestInvalidUUID verifies an unparseable organization UUID.
func TestCreateAuthRequestInvalidUUID(t *testing.T) {
	userID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CreateAuthRequest(authCtx(userID), &emailv1.CreateAuthRequestRequest{
		OrganizationId: "not-a-uuid",
		NonceHash:      make([]byte, 32),
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestCreateAuthRequestNilUUID verifies a nil organization UUID.
func TestCreateAuthRequestNilUUID(t *testing.T) {
	userID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CreateAuthRequest(authCtx(userID), &emailv1.CreateAuthRequestRequest{
		OrganizationId: uuid.Nil.String(),
		NonceHash:      make([]byte, 32),
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestCreateAuthRequestNonceWrongLength verifies nonce_hash must be 32 bytes.
func TestCreateAuthRequestNonceWrongLength(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CreateAuthRequest(authCtx(userID), &emailv1.CreateAuthRequestRequest{
		OrganizationId: orgID.String(),
		NonceHash:      make([]byte, 16),
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestCreateAuthRequestUnauthenticated verifies missing x-user-id.
func TestCreateAuthRequestUnauthenticated(t *testing.T) {
	orgID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CreateAuthRequest(context.Background(), &emailv1.CreateAuthRequestRequest{
		OrganizationId: orgID.String(),
		NonceHash:      make([]byte, 32),
	})
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

// TestCreateAuthRequestNoPermission verifies missing email.mailbox.manage.
func TestCreateAuthRequestNoPermission(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	svc := newTestService(false, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CreateAuthRequest(authCtx(userID), &emailv1.CreateAuthRequestRequest{
		OrganizationId: orgID.String(),
		NonceHash:      make([]byte, 32),
	})
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

// TestCompleteAuthSuccess verifies a valid success outcome.
func TestCompleteAuthSuccess(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	perm := &fakePermissionChecker{allowed: true}
	oauthStore := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStore := &fakeTokenStore{}
	provider := &fakeOAuthProvider{
		authURL: "https://example.com",
		token: &provider.TokenInfo{
			AccessToken:  "access-token",
			RefreshToken: "refresh-token",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
		userInfo: &provider.UserInfo{
			ProviderAccountID: "google-sub-123",
			Email:             "user@example.com",
		},
	}

	svc := service.New(
		perm,
		&fakeMailboxStore{},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"scope"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	resp, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr("auth-code"),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_SUCCESS,
	})
	require.NoError(t, err)
	require.NotNil(t, resp.MailboxId)
	require.Equal(t, "gmail", resp.Provider)
	require.NotNil(t, resp.ProviderAccountId)
	require.Equal(t, "google-sub-123", *resp.ProviderAccountId)
	require.NotNil(t, resp.EmailAddressHash)
	require.Len(t, resp.EmailAddressHash, 32)
	require.NotNil(t, resp.ConnectedAt)
}

// TestCompleteAuthAccessDenied verifies denial returns a successful response with empty identity fields.
func TestCompleteAuthAccessDenied(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	perm := &fakePermissionChecker{allowed: true}
	oauthStore := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStore := &fakeTokenStore{}
	provider := &fakeOAuthProvider{authURL: "https://example.com"}

	svc := service.New(
		perm,
		&fakeMailboxStore{},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"scope"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	resp, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr(""),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_ACCESS_DENIED,
	})
	require.NoError(t, err)
	require.Equal(t, "gmail", resp.Provider)
	require.Nil(t, resp.MailboxId)
	require.Nil(t, resp.ProviderAccountId)
	require.Nil(t, resp.EmailAddressHash)
	require.NotNil(t, resp.ConnectedAt)
}

// TestCompleteAuthError verifies error outcome returns a successful response.
func TestCompleteAuthError(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	perm := &fakePermissionChecker{allowed: true}
	oauthStore := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStore := &fakeTokenStore{}
	provider := &fakeOAuthProvider{authURL: "https://example.com"}

	svc := service.New(
		perm,
		&fakeMailboxStore{},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"scope"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	resp, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr(""),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_ERROR,
	})
	require.NoError(t, err)
	require.Equal(t, "gmail", resp.Provider)
	require.Nil(t, resp.MailboxId)
	require.NotNil(t, resp.ConnectedAt)
}

// TestCompleteAuthInvalidOutcomeType verifies UNSPECIFIED is rejected.
func TestCompleteAuthInvalidOutcomeType(t *testing.T) {
	userID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       []byte("state"),
		NonceHash:   make([]byte, 32),
		Code:        strPtr(""),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_UNSPECIFIED,
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestCompleteAuthSuccessWithoutCode verifies success requires a code.
func TestCompleteAuthSuccessWithoutCode(t *testing.T) {
	userID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       []byte("state"),
		NonceHash:   make([]byte, 32),
		Code:        strPtr(""),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_SUCCESS,
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestCompleteAuthDenialWithCode verifies denial must not have a code.
func TestCompleteAuthDenialWithCode(t *testing.T) {
	userID := uuid.New()
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       []byte("state"),
		NonceHash:   make([]byte, 32),
		Code:        strPtr("auth-code"),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_ACCESS_DENIED,
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestCompleteAuthUnauthenticated verifies missing x-user-id.
func TestCompleteAuthUnauthenticated(t *testing.T) {
	svc := newTestService(true, nil, nil, nil, nil, nil, "https://example.com", nil, nil, nil)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(context.Background(), &emailv1.CompleteAuthRequest{
		State:       []byte("state"),
		NonceHash:   make([]byte, 32),
		Code:        strPtr(""),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_ERROR,
	})
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

// TestCompleteAuthProviderInvalidGrant maps invalid_grant to FailedPrecondition.
func TestCompleteAuthProviderInvalidGrant(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	perm := &fakePermissionChecker{allowed: true}
	oauthStore := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStore := &fakeTokenStore{}
	provider := &fakeOAuthProvider{
		authURL: "https://example.com",
		err: &provider.ProviderError{
			Provider: "gmail",
			Code:     "invalid_grant",
			Message:  "refresh token revoked",
		},
	}

	svc := service.New(
		perm,
		&fakeMailboxStore{},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"scope"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr("auth-code"),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_SUCCESS,
	})
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
}

// TestCompleteAuthProviderGenericError maps provider errors to sanitized Internal.
func TestCompleteAuthProviderGenericError(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	perm := &fakePermissionChecker{allowed: true}
	oauthStore := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStore := &fakeTokenStore{}
	provider := &fakeOAuthProvider{
		authURL: "https://example.com",
		err: &provider.ProviderError{
			Provider: "gmail",
			Code:     "network_error",
			Message:  "failed to exchange code",
		},
	}

	svc := service.New(
		perm,
		&fakeMailboxStore{},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"scope"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr("auth-code"),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_SUCCESS,
	})
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	// Error message is sanitized by the provider package; just verify it's set.
	require.NotEmpty(t, err.Error())
}

// TestCompleteAuthMailboxAlreadyExists maps sentinel to AlreadyExists.
func TestCompleteAuthMailboxAlreadyExists(t *testing.T) {
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	perm := &fakePermissionChecker{allowed: true}
	oauthStore := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      nonceHash,
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStore := &fakeTokenStore{}
	provider := &fakeOAuthProvider{
		authURL: "https://example.com",
		token: &provider.TokenInfo{
			AccessToken:  "access-token",
			RefreshToken: "refresh-token",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
		userInfo: &provider.UserInfo{
			ProviderAccountID: "google-sub-123",
			Email:             "user@example.com",
		},
	}

	svc := service.New(
		perm,
		&fakeMailboxStore{registerErr: service.ErrMailboxAlreadyExists},
		oauthStore,
		tokenStore,
		func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
			return &mockTx{}, nil
		},
		"https://example.com/callback",
		"client-id",
		"client-secret",
		[]string{"scope"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider,
		slogTestLogger(),
	)
	handler := NewEmailServiceServer(svc, slogTestLogger())

	_, err := handler.CompleteAuth(authCtx(userID), &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr("auth-code"),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_SUCCESS,
	})
	require.Error(t, err)
	require.Equal(t, codes.AlreadyExists, status.Code(err))
}

// TestMapServiceErrorPassThrough verifies gRPC status errors pass through unchanged.
func TestMapServiceErrorPassThrough(t *testing.T) {
	orig := status.Error(codes.PermissionDenied, "missing permission")
	result := mapServiceError(orig)
	require.Error(t, result)
	require.Equal(t, codes.PermissionDenied, status.Code(result))
	require.Equal(t, orig.Error(), result.Error())
}

// TestMapServiceErrorGeneric maps unexpected errors to Internal without leaking.
func TestMapServiceErrorGeneric(t *testing.T) {
	orig := &unexpectedError{msg: "database connection refused"}
	result := mapServiceError(orig)
	require.Error(t, result)
	require.Equal(t, codes.Internal, status.Code(result))
	require.NotContains(t, result.Error(), "database connection refused")
	require.NotContains(t, result.Error(), "refused")
}

type unexpectedError struct{ msg string }

func (e *unexpectedError) Error() string { return e.msg }
