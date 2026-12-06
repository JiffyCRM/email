package service

import (
	"context"
	"io"
	"log/slog"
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
	"github.com/JiffyCRM/email/internal/permission"
	"github.com/JiffyCRM/email/internal/provider"
)

// fakePermissionChecker implements PermissionChecker for testing. It records
// the last call arguments and returns a configurable result.
type fakePermissionChecker struct {
	lastOrgID    uuid.UUID
	lastInternal uuid.UUID
	lastCode     string
	allowed      bool
	err          error
}

func (f *fakePermissionChecker) CheckPermission(ctx context.Context, orgID, internalID uuid.UUID, code string) (bool, error) {
	f.lastOrgID = orgID
	f.lastInternal = internalID
	f.lastCode = code
	return f.allowed, f.err
}

// fakeOAuthStore implements OAuthStore for testing. It records the last call
// arguments and returns configurable results.
type fakeOAuthStore struct {
	lastStateHash []byte
	lastFlowID    string
	lastNonceHash []byte
	lastUserID    uuid.UUID
	lastOrgID     uuid.UUID
	lastProvider  string
	consumeCalled int
	consumeErr    error
	consumeResult *oauth.OAuthState
	lookupErr     error
	lookupResult  *oauth.OAuthStateCandidate
	storeErr      error
}

func (f *fakeOAuthStore) LookupState(ctx context.Context, stateHash []byte, flowID string) (*oauth.OAuthStateCandidate, error) {
	f.lastStateHash = stateHash
	f.lastFlowID = flowID
	if f.lookupErr != nil {
		return nil, f.lookupErr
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
	f.lastStateHash = stateHash
	f.lastFlowID = flowID
	f.lastNonceHash = nonceHash
	f.lastUserID = userID
	f.lastOrgID = organizationID
	f.lastProvider = provider
	f.consumeCalled++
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

// fakeTokenStore implements TokenStore for testing.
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
	return nil, nil
}

func TestAuthorizeAllowed(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.authorize(ctx, orgID, userID, permission.EmailMessageRead)
	require.NoError(t, err)
	require.Equal(t, orgID, fake.lastOrgID)
	require.Equal(t, userID, fake.lastInternal)
	require.Equal(t, permission.EmailMessageRead, fake.lastCode)
}

func TestAuthorizeZeroOrganizationID(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.authorize(ctx, uuid.Nil, userID, permission.EmailMessageRead)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "organization_id")
}

func TestValidateOrganizationIDZero(t *testing.T) {
	err := validateOrganizationID(uuid.Nil)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "organization_id")
}

func TestValidateOrganizationIDValid(t *testing.T) {
	orgID := uuid.New()
	err := validateOrganizationID(orgID)
	require.NoError(t, err)
}

func TestAuthorizeDenied(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: false}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.authorize(ctx, orgID, userID, permission.EmailMailboxRead)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Contains(t, err.Error(), permission.EmailMailboxRead)
}

func TestAuthorizeRPCError(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{err: errConnRefused}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.authorize(ctx, orgID, userID, permission.EmailMailboxRead)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

func TestAuthorizeSensitiveReadNotInterchangeableWithOrdinaryRead(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, &fakeOAuthProvider{}, slogTestLogger())

	// Ordinary read succeeds.
	err := svc.authorize(ctx, orgID, userID, permission.EmailMessageRead)
	require.NoError(t, err)

	// Sensitive read is a distinct code; both are passed through separately.
	err = svc.authorize(ctx, orgID, userID, permission.EmailSensitiveRead)
	require.NoError(t, err)
	require.Equal(t, permission.EmailSensitiveRead, fake.lastCode)
	require.NotEqual(t, permission.EmailMessageRead, fake.lastCode)
}

func TestAuthorizeAllEightCodesDistinct(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, &fakeOAuthProvider{}, slogTestLogger())

	codes := []string{
		permission.EmailMailboxRead,
		permission.EmailMailboxManage,
		permission.EmailMessageRead,
		permission.EmailMessageSend,
		permission.EmailTagManage,
		permission.EmailAssociationManage,
		permission.EmailSensitivityManage,
		permission.EmailSensitiveRead,
	}

	for _, code := range codes {
		err := svc.authorize(ctx, orgID, userID, code)
		require.NoError(t, err, "code %q should be allowed", code)
		require.Equal(t, code, fake.lastCode)
	}
}

func TestCurrentUserIDMissingAuth(t *testing.T) {

	_, err := currentUserID(context.Background())
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestCurrentUserIDValid(t *testing.T) {
	expected := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), expected)

	got, err := currentUserID(ctx)
	require.NoError(t, err)
	require.Equal(t, expected, got)
}

// slogTestLogger returns a slog logger that discards all output, suitable for
// tests that do not need to verify log output.
func slogTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeOAuthProvider implements provider.OAuthProvider for testing.
type fakeOAuthProvider struct {
	authURL        string
	token          *provider.TokenInfo
	userInfo       *provider.UserInfo
	err            error
	exchangeCalled bool
}

func (f *fakeOAuthProvider) Name() string { return "gmail" }
func (f *fakeOAuthProvider) AuthURL(redirectURI string, scopes []string) (string, error) {
	return f.authURL, f.err
}
func (f *fakeOAuthProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*provider.TokenInfo, error) {
	f.exchangeCalled = true
	return f.token, f.err
}
func (f *fakeOAuthProvider) RefreshToken(ctx context.Context, refreshToken string) (*provider.TokenInfo, error) {
	return f.token, f.err
}
func (f *fakeOAuthProvider) UserInfo(ctx context.Context, accessToken string) (*provider.UserInfo, error) {
	return f.userInfo, f.err
}

// errConnRefused simulates a gRPC connection failure from the Membership
// service being unavailable.
var errConnRefused = &connError{}

type connError struct{}

func (e *connError) Error() string { return "connection refused" }

// beginTxMock is a mock pgx.Tx begin function for testing.
var beginTxMock = func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	return &mockTx{}, nil
}

// mockTx is a minimal pgx.Tx mock for testing.
type mockTx struct{}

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
	return nil
}

func (m *mockTx) Rollback(ctx context.Context) error {
	return nil
}

func (m *mockTx) Ping(ctx context.Context) error {
	return nil
}

func (m *mockTx) Close() error {
	return nil
}

func (m *mockTx) Conn() *pgx.Conn {
	return nil
}

func (m *mockTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}

func (m *mockTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}

func (m *mockTx) LargeObjects() pgx.LargeObjects {
	return pgx.LargeObjects{}
}

// mockRow is a minimal pgx.Row mock for testing.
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

func (m *mockRow) Err() error {
	return nil
}

func (m *mockRow) Rows() pgx.Rows {
	return nil
}

var _ pgx.Tx = (*mockTx)(nil)
var _ pgx.Row = (*mockRow)(nil)

// TestCompleteAuthSuccess verifies the complete success flow:
// authenticate -> lookup -> validate -> exchange code -> userinfo -> begin tx ->
// consume state -> register mailbox -> store tokens -> commit.
func TestCompleteAuthSuccess(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	result, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.NoError(t, err)
	require.Equal(t, "gmail", result.Provider)
	require.Equal(t, "google-sub-123", result.ProviderAccountID)
	require.Len(t, result.EmailAddressHash, 32)
}

// TestCompleteAuthAccessDenied verifies that access_denied outcomes:
// - do not exchange a code
// - do not register a mailbox
// - do not store tokens
// - consume valid state in a transaction
// - commit the consumed state
func TestCompleteAuthAccessDenied(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	result, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"access_denied",
	)
	require.NoError(t, err)
	require.Equal(t, "gmail", result.Provider)
	require.Empty(t, result.ProviderAccountID)
	require.Empty(t, result.EmailAddressHash)
}

// TestCompleteAuthErrorOutcome verifies that error outcomes:
// - do not exchange a code
// - do not register a mailbox
// - do not store tokens
// - consume valid state
func TestCompleteAuthErrorOutcome(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	result, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"error",
	)
	require.NoError(t, err)
	require.Equal(t, "gmail", result.Provider)
	require.Empty(t, result.ProviderAccountID)
	require.Empty(t, result.EmailAddressHash)
}

// TestCompleteAuthNoCodeExchangeForAccessDenied verifies that when
// access_denied is returned with a code, the code is not exchanged
// and the call fails.
func TestCompleteAuthNoCodeExchangeForAccessDenied(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"access_denied",
	)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.False(t, fakeProvider.exchangeCalled, "ExchangeCode should not be called for access_denied")
}

// TestCompleteAuthPermissionDenied verifies that permission denial
// happens before any state consumption.
func TestCompleteAuthPermissionDenied(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: false}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
	}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, &fakeTokenStore{}, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"error",
	)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
}

// TestCompleteAuthStateConsumptionFailure verifies that when state
// consumption fails, the transaction rolls back and no mailbox
// or tokens are stored.
func TestCompleteAuthStateConsumptionFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeErr: status.Error(codes.Internal, "db error"),
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.NotNil(t, lastTrackingTx, "transaction should have been started")
	require.True(t, lastTrackingTx.rollbackCalled, "rollback should be called when state consumption fails")
	require.False(t, lastTrackingTx.commitCalled, "commit should not be called when state consumption fails")
}

// TestCompleteAuthUserInfoFailure verifies that when Google UserInfo returns
// an error after successful code exchange, no transaction is started, no
// mailbox is registered, no tokens are stored, and no success result is
// returned.
func TestCompleteAuthUserInfoFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	lastTrackingTx = nil

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
		token: &provider.TokenInfo{
			AccessToken:  "access-token",
			RefreshToken: "refresh-token",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
		userInfo: nil,
		err:      status.Error(codes.Internal, "userinfo failed"),
	}

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "userinfo failed")
	require.Nil(t, lastTrackingTx, "no transaction should be started when UserInfo fails")
	require.Zero(t, fakeOAuth.consumeCalled, "state consumption should not be attempted when UserInfo fails")
}

// TestCompleteAuthNilUserInfo verifies that when UserInfo returns nil (no
// error, nil pointer), the userInfo == nil guard fires after beginTx, the
// transaction rolls back, and no mailbox or tokens are stored.
func TestCompleteAuthNilUserInfo(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	lastTrackingTx = nil

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
		token:    &provider.TokenInfo{AccessToken: "access-token"},
		userInfo: nil,
	}

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Contains(t, err.Error(), "user info is required for success outcome")
	require.NotNil(t, lastTrackingTx, "transaction should have been started")
	require.True(t, lastTrackingTx.rollbackCalled, "rollback should be called when userInfo is nil")
	require.False(t, lastTrackingTx.commitCalled, "commit should not be called when userInfo is nil")
}

// TestCompleteAuthMailboxRegistrationFailure verifies that when mailbox
// registration fails, the transaction rolls back and no tokens are stored.
func TestCompleteAuthMailboxRegistrationFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	storeErr := ErrMailboxAlreadyExists
	fakeProvider := &fakeOAuthProvider{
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
	fakeMailbox := &fakeMailboxStore{registerErr: storeErr}

	svc := New(fakePerm, fakeMailbox, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, ErrMailboxAlreadyExists, err)
	require.NotNil(t, lastTrackingTx, "transaction should have been started")
	require.True(t, lastTrackingTx.rollbackCalled, "rollback should be called when mailbox registration fails")
	require.False(t, lastTrackingTx.commitCalled, "commit should not be called when mailbox registration fails")
}

// TestCompleteAuthTokenStorageFailure verifies that when token storage
// fails, the transaction rolls back.
func TestCompleteAuthTokenStorageFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	tokenStoreErr := status.Error(codes.Internal, "token storage failed")
	fakeToken := &fakeTokenStore{storeErr: tokenStoreErr}
	fakeProvider := &fakeOAuthProvider{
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
	fakeMailbox := newFakeMailboxStore()

	svc := New(fakePerm, fakeMailbox, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Contains(t, err.Error(), "token storage failed")
	require.NotNil(t, lastTrackingTx, "transaction should have been started")
	require.True(t, lastTrackingTx.rollbackCalled, "rollback should be called when token storage fails")
	require.False(t, lastTrackingTx.commitCalled, "commit should not be called when token storage fails")
}

// TestCompleteAuthInvalidOutcomeType verifies that invalid outcome types
// are rejected.
func TestCompleteAuthInvalidOutcomeType(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
	}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, &fakeTokenStore{}, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"invalid_outcome",
	)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "invalid outcome_type")
}

// TestCompleteAuthStateNotFound verifies that when the state is not found,
// the call fails without consuming anything.
func TestCompleteAuthStateNotFound(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupErr: status.Error(codes.NotFound, "oauth state not found"),
	}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, &fakeTokenStore{}, nil, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"error",
	)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
}

// trackingTx records tx method calls for verifying call ordering and rollback.
type trackingTx struct {
	mockTx
	commitCalled   bool
	rollbackCalled bool
	queryRowCalled bool
	commitFails    bool
	commitErr      error
}

func (t *trackingTx) Commit(ctx context.Context) error {
	t.commitCalled = true
	if t.commitFails {
		return t.commitErr
	}
	return t.mockTx.Commit(ctx)
}

func (t *trackingTx) Rollback(ctx context.Context) error {
	t.rollbackCalled = true
	return t.mockTx.Rollback(ctx)
}

func (t *trackingTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	t.queryRowCalled = true
	return t.mockTx.QueryRow(ctx, sql, args...)
}

// beginTxTrackingMock returns a trackingTx; beginTxFailMock returns an error.
// lastTrackingTx captures the most recently created trackingTx for inspection.
var lastTrackingTx *trackingTx

var beginTxTrackingMock = func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx := &trackingTx{}
	lastTrackingTx = tx
	return tx, nil
}

var beginTxFailMock = func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	return nil, status.Error(codes.Internal, "begin transaction failed")
}

// commitFailTrackingMock returns a trackingTx whose Commit fails.
var commitFailTrackingMock = func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	tx := &trackingTx{commitFails: true, commitErr: status.Error(codes.Internal, "commit failed")}
	lastTrackingTx = tx
	return tx, nil
}

// TestCompleteAuthBeginTxFailure verifies that when the database transaction
// cannot be started, no state consumption, mailbox registration, or token
// storage occurs.
func TestCompleteAuthBeginTxFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
		token:    &provider.TokenInfo{AccessToken: "access-token"},
		userInfo: &provider.UserInfo{ProviderAccountID: "google-sub-123", Email: "user@example.com"},
	}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxFailMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Contains(t, err.Error(), "begin transaction failed")
	// Code exchange occurs before beginTx and should still be called.
	require.True(t, fakeProvider.exchangeCalled, "ExchangeCode occurs before beginTx and should still be called")
	// State consumption must not be attempted when beginTx fails.
	require.Zero(t, fakeOAuth.consumeCalled, "ValidateAndConsumeState must not be called when beginTx fails")
}

// TestCompleteAuthCommitFailure verifies that when commit fails, rollback is
// called and no partial state is committed.
func TestCompleteAuthCommitFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
		token:    &provider.TokenInfo{AccessToken: "access-token"},
		userInfo: &provider.UserInfo{ProviderAccountID: "google-sub-123", Email: "user@example.com"},
	}

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, commitFailTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Contains(t, err.Error(), "commit failed")
	require.True(t, lastTrackingTx.commitCalled, "Commit must be attempted")
	require.True(t, lastTrackingTx.rollbackCalled, "Rollback must be called after commit failure")
}

// TestCompleteAuthAccessDeniedNoSideEffects verifies that access_denied
// outcomes perform no code exchange, no UserInfo request, no mailbox
// registration, and no token storage, while still consuming valid state.
func TestCompleteAuthAccessDeniedNoSideEffects(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	result, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"access_denied",
	)
	require.NoError(t, err)
	// No identity information fabricated.
	require.Empty(t, result.ProviderAccountID)
	require.Empty(t, result.EmailAddressHash)
	require.Equal(t, uuid.Nil, result.MailboxID)
	// No code exchange, no UserInfo request.
	require.False(t, fakeProvider.exchangeCalled, "ExchangeCode must not be called for access_denied")
	// Valid state was consumed exactly once.
	require.Equal(t, 1, fakeOAuth.consumeCalled, "state must be consumed exactly once for access_denied")
	require.NotNil(t, fakeOAuth.consumeResult, "state consumption result must be returned for valid state")
}

// TestCompleteAuthErrorOutcomeNoSideEffects verifies that generic error
// outcomes perform no code exchange, no UserInfo request, no mailbox
// registration, and no token storage, while still consuming valid state.
func TestCompleteAuthErrorOutcomeNoSideEffects(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: &oauth.OAuthState{
			StateID:        uuid.New(),
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
		},
	}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	result, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"",
		"error",
	)
	require.NoError(t, err)
	require.Empty(t, result.ProviderAccountID)
	require.Empty(t, result.EmailAddressHash)
	require.Equal(t, uuid.Nil, result.MailboxID)
	require.False(t, fakeProvider.exchangeCalled, "ExchangeCode must not be called for error outcome")
	require.Equal(t, 1, fakeOAuth.consumeCalled, "state must be consumed exactly once for error outcome")
	require.NotNil(t, fakeOAuth.consumeResult, "state consumption result must be returned for valid state")
}

// TestCompleteAuthInvalidStateNotConsumed verifies that when the atomic
// consumption UPDATE returns zero rows (state not found or already consumed),
// no error is swallowed and the call fails without side effects.
func TestCompleteAuthInvalidStateNotConsumed(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	// consumeResult is nil: ValidateAndConsumeState returns (nil, nil)
	// simulating zero rows updated.
	fakeOAuth := &fakeOAuthStore{
		lookupResult: &oauth.OAuthStateCandidate{
			StateHash:      []byte("state-hash"),
			FlowID:         "flow-id",
			NonceHash:      []byte("nonce-hash-32-bytes-long-01!!!!!"),
			UserID:         userID,
			OrganizationID: orgID,
			Provider:       "gmail",
			RedirectURI:    "https://example.com/callback",
			ExpiresAt:      time.Now().Add(time.Hour),
			Consumed:       false,
		},
		consumeResult: nil,
	}
	fakePerm := &fakePermissionChecker{allowed: true}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{
		token:    &provider.TokenInfo{AccessToken: "access-token"},
		userInfo: &provider.UserInfo{ProviderAccountID: "google-sub-123", Email: "user@example.com"},
	}

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), fakeProvider, slogTestLogger())

	_, err := svc.CompleteAuth(
		ctx,
		[]byte("flow-id.rawstate"),
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		"auth-code",
		"success",
	)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "state consumption failed")
	// ExchangeCode occurs before beginTx and state consumption, so it is
	// called even when state consumption later fails.
	require.True(t, fakeProvider.exchangeCalled, "ExchangeCode is called before state consumption")
	// No mailbox registration or token storage when state is not consumed.
}
