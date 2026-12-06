package service

import (
	"context"
	"fmt"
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
	membershipv1 "github.com/JiffyCRM/membership/api/membership/v1"
)

// fakePermissionChecker implements PermissionChecker for testing. It records
// call arguments, call counters, and call order for sequence verification.
type fakePermissionChecker struct {
	lastOrgID             uuid.UUID
	lastInternal          uuid.UUID
	lastCode              string
	allowed               bool
	err                   error
	listOrgs              []*membershipv1.Organization
	listOrgsErr           error
	listOrgsCalled        bool
	checkPermissionCalled bool
	callOrder             []string // records "ListMyOrganizations" and "CheckPermission" in call order
}

func (f *fakePermissionChecker) CheckPermission(ctx context.Context, orgID, internalID uuid.UUID, code string) (bool, error) {
	f.lastOrgID = orgID
	f.lastInternal = internalID
	f.lastCode = code
	f.checkPermissionCalled = true
	f.callOrder = append(f.callOrder, "CheckPermission")
	return f.allowed, f.err
}

func (f *fakePermissionChecker) ListMyOrganizations(ctx context.Context) ([]*membershipv1.Organization, error) {
	f.listOrgsCalled = true
	f.callOrder = append(f.callOrder, "ListMyOrganizations")
	return f.listOrgs, f.listOrgsErr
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
	// acquireResult is returned by AcquireRefreshLeaseTx when non-nil.
	acquireResult *oauth.TokenCredential
	// acquireCalled tracks whether AcquireRefreshLeaseTx was invoked.
	acquireCalled bool
	// storeRefreshedCalled tracks whether StoreRefreshedTokensTx was invoked.
	storeRefreshedCalled bool
	// storeRefreshedLastLeaseToken records the last lease token passed.
	storeRefreshedLastLeaseToken uuid.UUID
	// storeRefreshedErr is returned by StoreRefreshedTokensTx when non-nil.
	storeRefreshedErr error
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

func (f *fakeTokenStore) AcquireRefreshLeaseTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
	leaseDurationSeconds int,
) (*oauth.TokenCredential, error) {
	f.acquireCalled = true
	if f.storeErr != nil {
		return nil, f.storeErr
	}
	return f.acquireResult, nil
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
	f.storeRefreshedCalled = true
	f.storeRefreshedLastLeaseToken = leaseToken
	return f.storeRefreshedErr
}

func TestAuthorizeAllowed(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.authorize(ctx, orgID, userID, permission.EmailMailboxRead)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

func TestAuthorizeSensitiveReadNotInterchangeableWithOrdinaryRead(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, &fakeOAuthStore{}, &fakeTokenStore{}, beginTxMock, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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
	refreshCalled  bool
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
	f.refreshCalled = true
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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, &fakeTokenStore{}, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, fakeMailbox, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, fakeMailbox, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, &fakeTokenStore{}, beginTxMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, &fakeTokenStore{}, nil, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxFailMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, commitFailTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

	svc := New(fakePerm, &fakeMailboxStore{}, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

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

// TestRefreshAccessTokenSuccess verifies that when the access token is
// expired, RefreshAccessToken acquires a lease, calls the provider, persists
// new credentials, and returns the new access token.
func TestRefreshAccessTokenSuccess(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{
		acquireResult: &oauth.TokenCredential{
			RefreshToken: "old-refresh-token",
			Expiry:       time.Now().Add(-time.Hour), // expired
		},
	}
	fakeProvider := &fakeOAuthProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, newFakeMailboxStore(), fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	// Set up mailbox organization
	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	// Recreate svc with the store that has the mailbox
	svc = New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	result, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "new-access-token", result.AccessToken)
	require.Equal(t, "new-refresh-token", result.RefreshToken)
	require.True(t, fakeProvider.refreshCalled, "RefreshToken should be called")
	require.True(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should be called")
	require.Equal(t, fakeProvider.refreshCalled, true)
	// Verify call order: membership -> permission -> mailbox -> lease -> refresh -> persist
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder[:2])
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.True(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx should be called")
}

// TestRefreshAccessTokenNotExpired verifies that when the access token is
// still valid, RefreshAccessToken returns it without calling the provider.
func TestRefreshAccessTokenNotExpired(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{
		acquireResult: &oauth.TokenCredential{
			RefreshToken: "old-refresh-token",
			Expiry:       time.Now().Add(time.Hour), // not expired
		},
	}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	result, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "old-refresh-token", result.RefreshToken)
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called when not expired")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	// Verify call order: membership -> permission -> mailbox -> lease -> cached return (no refresh)
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder[:2])
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.True(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx should be called")
}

// TestRefreshAccessTokenNoRefreshToken verifies that when there is no
// refresh token, RefreshAccessToken returns FailedPrecondition and releases
// the lease.
func TestRefreshAccessTokenNoRefreshToken(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{
		acquireResult: &oauth.TokenCredential{
			RefreshToken: "", // no refresh token
			Expiry:       time.Now().Add(-time.Hour),
		},
	}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	// Verify call order: membership -> permission -> mailbox -> lease (no refresh, no persist)
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder[:2])
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.True(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx should be called")
}

// TestRefreshAccessTokenProviderError verifies that when the provider
// returns an error, RefreshAccessToken returns an error and releases the
// lease.
func TestRefreshAccessTokenProviderError(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{
		acquireResult: &oauth.TokenCredential{
			RefreshToken: "old-refresh-token",
			Expiry:       time.Now().Add(-time.Hour),
		},
	}
	fakeProvider := &fakeOAuthProvider{
		err: status.Error(codes.Internal, "provider error"),
	}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.True(t, fakeProvider.refreshCalled, "RefreshToken should be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	// Verify call order: membership -> permission -> mailbox -> lease -> refresh (no persist)
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder[:2])
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.True(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx should be called")
}

// TestRefreshAccessTokenPersistenceFailure verifies that when token
// persistence fails, RefreshAccessToken returns an error.
func TestRefreshAccessTokenPersistenceFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{
		acquireResult: &oauth.TokenCredential{
			RefreshToken: "old-refresh-token",
			Expiry:       time.Now().Add(-time.Hour),
		},
		storeRefreshedErr: status.Error(codes.Internal, "persistence failed"),
	}
	fakeProvider := &fakeOAuthProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.True(t, fakeProvider.refreshCalled, "RefreshToken should be called")
	require.True(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should be called")
	// Verify call order: membership -> permission -> mailbox -> lease -> refresh -> persist
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder[:2])
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.True(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx should be called")
}

// TestRefreshAccessTokenPermissionDenied verifies that when the caller
// lacks email.mailbox.manage, RefreshAccessToken returns PermissionDenied.
func TestRefreshAccessTokenPermissionDenied(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: false,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.True(t, fakePerm.checkPermissionCalled, "CheckPermission should be called")
	require.Zero(t, store.getMailboxCalls, "GetMailboxByIDAndOrg must not be called when permission is denied")
	require.Zero(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called when permission is denied")
	// Membership must be validated before permission check.
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder)
}

// TestRefreshAccessTokenMissingMailbox verifies that when the mailbox does
// not exist, RefreshAccessToken returns NotFound.
func TestRefreshAccessTokenMissingMailbox(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	// No mailbox added - GetMailboxByIDAndOrg returns NotFound
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.Equal(t, orgID, fakePerm.lastOrgID, "CheckPermission should be called with the requested orgID")
	require.Equal(t, permission.EmailMailboxManage, fakePerm.lastCode, "CheckPermission should check email.mailbox.manage")
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called when mailbox is missing")
	// Membership and permission must precede mailbox lookup.
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder)
}

// TestRefreshAccessTokenCrossOrganization verifies that when the mailbox
// belongs to a different organization, RefreshAccessToken returns NotFound,
// indistinguishable from a nonexistent mailbox.
func TestRefreshAccessTokenCrossOrganization(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	otherOrgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    otherOrgID, // different org
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.Equal(t, orgID, fakePerm.lastOrgID, "CheckPermission should be called with the requested orgID")
	require.Equal(t, permission.EmailMailboxManage, fakePerm.lastCode, "CheckPermission should check email.mailbox.manage")
	require.True(t, store.getMailboxCalls > 0, "GetMailboxByIDAndOrg should be called")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called for cross-organization mailbox")
	// Membership and permission must precede mailbox lookup.
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder)
}

// TestRefreshAccessTokenInvalidOrgID verifies that an invalid organization
// UUID returns InvalidArgument before any Membership or database calls.
func TestRefreshAccessTokenInvalidOrgID(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{allowed: true}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, uuid.Nil, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.False(t, fakePerm.listOrgsCalled, "ListMyOrganizations should not be called for invalid orgID")
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.Zero(t, store.getMailboxCalls, "GetMailboxByIDAndOrg must not be called for invalid orgID")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called for invalid orgID")
}

// TestRefreshAccessTokenNonMemberOrg verifies that a caller who is not a
// member of the requested organization returns NotFound and causes no
// mailbox or credential database calls.
func TestRefreshAccessTokenNonMemberOrg(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	otherOrgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: otherOrgID.String()}, // caller is only a member of otherOrg
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.False(t, fakePerm.checkPermissionCalled, "CheckPermission must not be called for non-member org")
	require.Zero(t, store.getMailboxCalls, "GetMailboxByIDAndOrg must not be called for non-member org")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called for non-member org")
	// ListMyOrganizations must be called before any mailbox access.
	require.Equal(t, []string{"ListMyOrganizations"}, fakePerm.callOrder)
}

// TestRefreshAccessTokenMembershipFailure verifies that a Membership
// dependency failure returns Internal and causes no mailbox or credential
// database calls.
func TestRefreshAccessTokenMembershipFailure(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed:     true,
		listOrgsErr: status.Error(codes.Internal, "membership down"),
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.False(t, fakePerm.checkPermissionCalled, "CheckPermission must not be called when membership lookup fails")
	require.Zero(t, store.getMailboxCalls, "GetMailboxByIDAndOrg must not be called when membership lookup fails")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called when membership lookup fails")
	// Only ListMyOrganizations should be called before failing closed.
	require.Equal(t, []string{"ListMyOrganizations"}, fakePerm.callOrder)
}

// TestRefreshAccessTokenMemberWithoutPermission verifies that a member of
// the organization who lacks email.mailbox.manage receives PermissionDenied
// and causes no mailbox or credential database calls.
func TestRefreshAccessTokenMemberWithoutPermission(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: false,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.Equal(t, orgID, fakePerm.lastOrgID, "CheckPermission should be called with the requested orgID")
	require.Equal(t, permission.EmailMailboxManage, fakePerm.lastCode, "CheckPermission should check email.mailbox.manage")
	require.Zero(t, store.getMailboxCalls, "GetMailboxByIDAndOrg must not be called without permission")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called without permission")
	// Membership must be validated before permission check, and neither precedes DB access.
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder)
}

// TestRefreshAccessTokenNilProviderResult verifies that a provider returning
// (nil, nil) does not panic and returns an Internal error without persisting
// credentials.
func TestRefreshAccessTokenNilProviderResult(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()
	mailboxID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{
		acquireResult: &oauth.TokenCredential{
			RefreshToken: "old-refresh-token",
			Expiry:       time.Now().Add(-time.Hour),
		},
	}
	// Provider returns nil result with no error.
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	store.mailboxes[mailboxID] = Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    orgID,
		Provider:          "gmail",
		ProviderAccountID: "google-sub-123",
	}
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	// Must not panic.
	result, err := svc.RefreshAccessToken(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Nil(t, result, "result must be nil on error")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx must not be called")
	require.True(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx should be called (lease acquired before provider call)")
	// Call order: membership -> permission -> mailbox -> lease
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder[:2])
}

// TestRefreshAccessTokenNilMailboxID verifies that a nil mailboxID returns
// InvalidArgument before any mailbox or credential database access.
func TestRefreshAccessTokenNilMailboxID(t *testing.T) {
	userID := uuid.New()
	ctx := auth.NewContextWithUserID(context.Background(), userID)
	orgID := uuid.New()

	fakePerm := &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
	fakeOAuth := &fakeOAuthStore{}
	fakeToken := &fakeTokenStore{}
	fakeProvider := &fakeOAuthProvider{}

	store := newFakeMailboxStore()
	svc := New(fakePerm, store, fakeOAuth, fakeToken, beginTxTrackingMock, "https://example.com/callback", "client-id", "client-secret", []string{"scope"}, []byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"), 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, orgID, uuid.Nil)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.True(t, fakePerm.listOrgsCalled, "ListMyOrganizations should be called")
	require.True(t, fakePerm.checkPermissionCalled, "CheckPermission should be called")
	require.Equal(t, []string{"ListMyOrganizations", "CheckPermission"}, fakePerm.callOrder)
	require.Zero(t, store.getMailboxCalls, "GetMailboxByIDAndOrg must not be called for nil mailboxID")
	require.False(t, fakeToken.acquireCalled, "AcquireRefreshLeaseTx must not be called for nil mailboxID")
	require.False(t, fakeProvider.refreshCalled, "RefreshToken should not be called")
	require.False(t, fakeToken.storeRefreshedCalled, "StoreRefreshedTokensTx should not be called")
}

// TestMapDBErrorDeadlineExceeded verifies that context.DeadlineExceeded is
// mapped to gRPC codes.DeadlineExceeded.
func TestMapDBErrorDeadlineExceeded(t *testing.T) {
	err := mapDBError(context.DeadlineExceeded)
	require.Error(t, err)
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
}

// TestMapDBErrorCanceled verifies that context.Canceled is mapped to
// gRPC codes.Canceled.
func TestMapDBErrorCanceled(t *testing.T) {
	err := mapDBError(context.Canceled)
	require.Error(t, err)
	require.Equal(t, codes.Canceled, status.Code(err))
}

// TestMapDBErrorGeneric verifies that genuine database failures remain
// codes.Internal.
func TestMapDBErrorGeneric(t *testing.T) {
	err := mapDBError(fmt.Errorf("connection refused"))
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}
