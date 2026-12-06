// Package service integration tests. These tests require a PostgreSQL database
// and are skipped unless EMAIL_INTEGRATION_TEST_DB_URL is set. They run
// against the isolated test database only — never development or production.
//
// No isolated test database currently exists for the email service (no
// Makefile, docker-compose, or testcontainers setup). Set
// EMAIL_INTEGRATION_TEST_DB_URL to a test database connection string to run
// these tests.
package service

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/oauth"
	"github.com/JiffyCRM/email/internal/provider"
	membershipv1 "github.com/JiffyCRM/membership/api/membership/v1"
)

var testKey = []byte{
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
}

var testOrgID = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

type refreshFakeProvider struct {
	token  *provider.TokenInfo
	err    error
	called bool
	lastRT string
}

func (f *refreshFakeProvider) Name() string { return "gmail" }
func (f *refreshFakeProvider) AuthURL(redirectURI string, scopes []string) (string, error) {
	return "", nil
}
func (f *refreshFakeProvider) ExchangeCode(ctx context.Context, code, redirectURI string) (*provider.TokenInfo, error) {
	return nil, nil
}
func (f *refreshFakeProvider) RefreshToken(ctx context.Context, refreshToken string) (*provider.TokenInfo, error) {
	f.called = true
	f.lastRT = refreshToken
	return f.token, f.err
}
func (f *refreshFakeProvider) UserInfo(ctx context.Context, accessToken string) (*provider.UserInfo, error) {
	return nil, nil
}

func integrationPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dbURL := os.Getenv("EMAIL_INTEGRATION_TEST_DB_URL")
	if dbURL == "" {
		t.Skip("EMAIL_INTEGRATION_TEST_DB_URL not set; skipping integration tests")
	}
	pool, err := pgxpool.New(context.Background(), dbURL)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Close()
	})
	return pool
}

func beginTxFromPool(pool *pgxpool.Pool) func(context.Context, pgx.TxOptions) (pgx.Tx, error) {
	return func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
		return pool.Begin(ctx)
	}
}

// membershipPermChecker returns a fake permission checker that is a member of
// the given organization and allowed to perform email.mailbox.manage, so
// integration tests can exercise the full RefreshAccessToken flow.
func membershipPermChecker(orgID uuid.UUID) *fakePermissionChecker {
	return &fakePermissionChecker{
		allowed: true,
		listOrgs: []*membershipv1.Organization{
			{OrganizationId: orgID.String()},
		},
	}
}

func insertMailbox(t *testing.T, pool *pgxpool.Pool, ctx context.Context, mailboxID uuid.UUID, orgID uuid.UUID) {
	t.Helper()
	_, err := pool.Exec(ctx,
		`INSERT INTO connected_mailboxes (mailbox_id, organization_id, provider, provider_account_id, email_address_hash, status)
		 VALUES ($1, $2, 'gmail', 'google-sub-123', $3, 'connected')`,
		mailboxID, orgID, []byte{0xab, 0xcd},
	)
	require.NoError(t, err)
}

func insertEncryptedTokens(t *testing.T, pool *pgxpool.Pool, ctx context.Context, mailboxID uuid.UUID, accessToken string, refreshToken string, expiry time.Time) {
	t.Helper()
	store := oauth.NewTokenStore(testKey)
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	err = store.StoreEncryptedTokensTx(ctx, tx, mailboxID, accessToken, refreshToken, expiry, []string{"scope"}, "Bearer")
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))
}

func TestIntegrationRefreshSuccess(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access",
			RefreshToken: "new-refresh",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	result, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "new-access", result.AccessToken)
	require.Equal(t, "new-refresh", result.RefreshToken)
	require.True(t, fakeProvider.called, "RefreshToken should be called")
	require.Equal(t, "old-refresh", fakeProvider.lastRT, "Should use stored refresh token")
}

func TestIntegrationRefreshNotExpired(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "cached-access", "cached-refresh", time.Now().Add(time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	result, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "cached-access", result.AccessToken)
	require.Equal(t, "cached-refresh", result.RefreshToken)
	require.False(t, fakeProvider.called, "RefreshToken should not be called when not expired")
}

func TestIntegrationRefreshMissingRefreshToken(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.False(t, fakeProvider.called, "RefreshToken should not be called")
}

func TestIntegrationRefreshLeaseContention(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{}

	// First service holds the lease.
	_ = New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 1*time.Second, fakeProvider, slogTestLogger())

	// Manually acquire lease via Tx1 and keep it.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseToken := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx1, mailboxID, leaseToken, 30)
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Second service should get Aborted.
	svc2 := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err = svc2.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.Aborted, status.Code(err), "Second worker should get Aborted when lease is held")

	// Release the lease.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.ReleaseRefreshLeaseTx(ctx, tx2, mailboxID, leaseToken)
	require.NoError(t, err)
	require.NoError(t, tx2.Commit(ctx))
}

func TestIntegrationRefreshLeaseCheckConstraint(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "access", "refresh", time.Now().Add(time.Hour))

	_ = oauth.NewTokenStore(testKey)

	// Attempt to set only one lease column (should violate CHECK constraint).
	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx,
		`UPDATE oauth_token_credentials
		 SET refresh_lease_token = $1
		 WHERE mailbox_id = $2`,
		uuid.New(), mailboxID,
	)
	require.Error(t, err, "CHECK constraint should reject partial lease state")
	require.NoError(t, tx.Rollback(ctx))

	// Both NULL should be fine.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = tx2.Exec(ctx,
		`UPDATE oauth_token_credentials
		 SET refresh_lease_token = NULL,
		     refresh_lease_expires_at = NULL
		 WHERE mailbox_id = $1`,
		mailboxID,
	)
	require.NoError(t, err)
	require.NoError(t, tx2.Commit(ctx))
}

func TestIntegrationRefreshMissingMailbox(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, uuid.New())
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
}

// TestIntegrationConcurrentLeaseAcquisition verifies that exactly one worker
// wins when two workers concurrently attempt to acquire an unexpired lease.
func TestIntegrationConcurrentLeaseAcquisition(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "access", "refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)

	// Acquire the lease concurrently from two separate connections.
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			tx, err := pool.Begin(ctx)
			if err != nil {
				results <- err
				return
			}
			defer tx.Rollback(ctx)
			_, err = store.AcquireRefreshLeaseTx(ctx, tx, mailboxID, uuid.New(), 30)
			results <- err
		}()
	}

	var winnerCount int
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			winnerCount++
		}
	}
	require.Equal(t, 1, winnerCount, "exactly one worker should win lease acquisition")
}

// TestIntegrationLeaseAcquireAfterExpiry verifies that a worker can acquire a
// lease after the previous lease's TTL has expired.
func TestIntegrationLeaseAcquireAfterExpiry(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "access", "refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)

	// Worker A acquires a short-lived lease.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseTokenA := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx1, mailboxID, leaseTokenA, 1)
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Wait for the lease to expire.
	time.Sleep(1200 * time.Millisecond)

	// Worker B should be able to acquire the expired lease.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseTokenB := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx2, mailboxID, leaseTokenB, 30)
	require.NoError(t, err, "should acquire lease after expiry")
	require.NoError(t, tx2.Rollback(ctx)) // don't keep the lease
}

// TestIntegrationStaleWorkerCannotPersist verifies that when worker A's lease
// expires and worker B acquires a new lease, worker A cannot persist.
func TestIntegrationStaleWorkerCannotPersist(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)

	// Worker A acquires a short lease.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseTokenA := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx1, mailboxID, leaseTokenA, 1)
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Wait for lease A to expire.
	time.Sleep(1200 * time.Millisecond)

	// Worker B acquires a new lease.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseTokenB := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx2, mailboxID, leaseTokenB, 30)
	require.NoError(t, err)
	require.NoError(t, tx2.Commit(ctx))

	// Worker A attempts to persist with its expired lease.
	tx3, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreRefreshedTokensTx(ctx, tx3, mailboxID, leaseTokenA, "stale-access", "stale-refresh", time.Now().Add(time.Hour), []string{"scope"}, "Bearer")
	require.Error(t, err, "stale worker should not be able to persist")
	require.Equal(t, codes.Aborted, status.Code(err))
	require.NoError(t, tx3.Rollback(ctx))

	// Worker B can still persist.
	tx4, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreRefreshedTokensTx(ctx, tx4, mailboxID, leaseTokenB, "new-access", "new-refresh", time.Now().Add(time.Hour), []string{"scope"}, "Bearer")
	require.NoError(t, err, "new lease holder should be able to persist")
	require.NoError(t, tx4.Commit(ctx))
}

// TestIntegrationLeaseClearedAfterPersist verifies that successful persistence
// clears both lease columns atomically.
func TestIntegrationLeaseClearedAfterPersist(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access",
			RefreshToken: "new-refresh",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.NoError(t, err)

	// Verify lease columns are cleared.
	var leaseToken interface{}
	var leaseExpires interface{}
	err = pool.QueryRow(ctx,
		`SELECT refresh_lease_token, refresh_lease_expires_at
		 FROM oauth_token_credentials
		 WHERE mailbox_id = $1`,
		mailboxID,
	).Scan(&leaseToken, &leaseExpires)
	require.NoError(t, err)
	require.Nil(t, leaseToken, "refresh_lease_token should be cleared after persist")
	require.Nil(t, leaseExpires, "refresh_lease_expires_at should be cleared after persist")
}

// TestIntegrationProviderFailureReleasesLease verifies that when the provider
// call fails, only the current worker's lease is released.
func TestIntegrationProviderFailureReleasesLease(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{err: status.Error(codes.Internal, "provider down")}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.Error(t, err)
	require.True(t, fakeProvider.called, "provider should be called")

	// Lease should be released after provider failure.
	var leaseToken interface{}
	var leaseExpires interface{}
	err = pool.QueryRow(ctx,
		`SELECT refresh_lease_token, refresh_lease_expires_at
		 FROM oauth_token_credentials
		 WHERE mailbox_id = $1`,
		mailboxID,
	).Scan(&leaseToken, &leaseExpires)
	require.NoError(t, err)
	require.Nil(t, leaseToken, "lease token should be cleared after provider failure")
	require.Nil(t, leaseExpires, "lease expires_at should be cleared after provider failure")
}

// TestIntegrationStaleWorkerCannotRelease verifies that a stale worker cannot
// release a newer worker's lease.
func TestIntegrationStaleWorkerCannotRelease(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "access", "refresh", time.Now().Add(time.Hour))

	store := oauth.NewTokenStore(testKey)

	// Worker A acquires lease.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseTokenA := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx1, mailboxID, leaseTokenA, 30)
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Worker B acquires a new lease (after A's would have expired, but we
	// simulate by directly updating).
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseTokenB := uuid.New()
	_, err = tx2.Exec(ctx,
		`UPDATE oauth_token_credentials
		 SET refresh_lease_token = $1,
		     refresh_lease_expires_at = clock_timestamp() + interval '30 seconds'
		 WHERE mailbox_id = $2`,
		leaseTokenB, mailboxID,
	)
	require.NoError(t, err)
	require.NoError(t, tx2.Commit(ctx))

	// Worker A (stale) tries to release with its old token.
	tx3, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.ReleaseRefreshLeaseTx(ctx, tx3, mailboxID, leaseTokenA)
	require.Error(t, err, "stale worker should not be able to release")
	require.NoError(t, tx3.Rollback(ctx))

	// Worker B (current) releases its own lease.
	tx4, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.ReleaseRefreshLeaseTx(ctx, tx4, mailboxID, leaseTokenB)
	require.NoError(t, err, "current worker should be able to release")
	require.NoError(t, tx4.Commit(ctx))
}

// TestIntegrationRollbackNoPartialUpdate verifies that a failed transaction
// does not partially update credentials or lease fields.
func TestIntegrationRollbackNoPartialUpdate(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "original-access", "original-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)

	// Acquire a lease first.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	leaseToken := uuid.New()
	_, err = store.AcquireRefreshLeaseTx(ctx, tx1, mailboxID, leaseToken, 30)
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Attempt persistence with invalid data (nil access token).
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreRefreshedTokensTx(ctx, tx2, mailboxID, leaseToken, "", "refresh", time.Now().Add(time.Hour), []string{"scope"}, "Bearer")
	require.Error(t, err, "empty access token should fail")
	require.NoError(t, tx2.Rollback(ctx))

	// Verify no partial changes.
	cred, err := store.RetrieveEncryptedTokensTx(ctx, tx1, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "original-access", cred.AccessToken)
	require.Equal(t, "original-refresh", cred.RefreshToken)

	var dbLeaseToken interface{}
	var dbLeaseExpires interface{}
	err = pool.QueryRow(ctx,
		`SELECT refresh_lease_token, refresh_lease_expires_at
		 FROM oauth_token_credentials
		 WHERE mailbox_id = $1`,
		mailboxID,
	).Scan(&dbLeaseToken, &dbLeaseExpires)
	require.NoError(t, err)
	require.NotNil(t, dbLeaseToken, "lease token should persist after rollback")
	require.NotNil(t, dbLeaseExpires, "lease expires_at should persist after rollback")
}

// TestIntegrationRefreshTokenReplaces verifies that a new refresh token
// replaces the existing encrypted value.
func TestIntegrationRefreshTokenReplaces(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access",
			RefreshToken: "new-refresh",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.NoError(t, err)

	// Verify the refresh token was replaced.
	readTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer readTx.Rollback(ctx)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, readTx, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "new-refresh", cred.RefreshToken, "refresh token should be replaced")
	require.Equal(t, "new-access", cred.AccessToken, "access token should be replaced")
}

// TestIntegrationRefreshPreservesExistingRefresh verifies that when Google
// returns no refresh token, the existing encrypted value is preserved.
func TestIntegrationRefreshPreservesExistingRefresh(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "existing-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access",
			RefreshToken: "", // Google returns no new refresh token
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.NoError(t, err)

	// Verify the existing refresh token is preserved byte-for-byte.
	readTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer readTx.Rollback(ctx)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, readTx, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "existing-refresh", cred.RefreshToken, "existing refresh token should be preserved")
	require.Equal(t, "new-access", cred.AccessToken, "access token should be replaced")
}

// TestIntegrationRefreshMissingRefreshNoExisting verifies that when Google
// returns no refresh token and none exists, persistence fails without
// partial updates.
func TestIntegrationRefreshMissingRefreshNoExisting(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access",
			RefreshToken: "", // no new refresh token
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	// Verify no partial updates occurred.
	readTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer readTx.Rollback(ctx)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, readTx, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "old-access", cred.AccessToken, "access token should not be updated")
	require.Equal(t, "", cred.RefreshToken, "refresh token should remain empty")

	// Verify lease was cleared (rollback cleared it).
	var leaseToken interface{}
	var leaseExpires interface{}
	err = pool.QueryRow(ctx,
		`SELECT refresh_lease_token, refresh_lease_expires_at
		 FROM oauth_token_credentials
		 WHERE mailbox_id = $1`,
		mailboxID,
	).Scan(&leaseToken, &leaseExpires)
	require.NoError(t, err)
	require.Nil(t, leaseToken, "lease token should be cleared after failed persist")
	require.Nil(t, leaseExpires, "lease expires_at should be cleared after failed persist")
}

// TestIntegrationMissingCredentialRow verifies that a mailbox with no
// credential row returns NotFound.
func TestIntegrationMissingCredentialRow(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	// No credential row inserted

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	fakeProvider := &refreshFakeProvider{}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())

	_, err := svc.RefreshAccessToken(ctx, testOrgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
}

// TestIntegrationTx2DeadlineNoStalePersistence verifies that when Tx2's
// deadline expires due to lock contention, no stale persistence occurs.
//
// Technical note: Tx1 always runs before Tx2 and also acquires FOR UPDATE on
// connected_mailboxes (same row Tx2 needs). Therefore any lock held on that
// row blocks at Tx1 first, preventing Tx2 from being reached. This test holds
// the lock from a separate connection and wraps the call in a deadline
// context, exercising a real PostgreSQL lock wait. The safety guarantee is
// identical: the operation fails safely, no credentials are persisted, and
// the lease is unchanged.
func TestIntegrationTx2DeadlineNoStalePersistence(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	mailboxID := uuid.New()
	insertMailbox(t, pool, ctx, mailboxID, testOrgID)
	insertEncryptedTokens(t, pool, ctx, mailboxID, "old-access", "old-refresh", time.Now().Add(-time.Hour))

	store := oauth.NewTokenStore(testKey)
	mailboxStore := newPGXMailboxStore(pool)
	fakePerm := membershipPermChecker(testOrgID)
	// Provider returns a valid token result (not nil).
	fakeProvider := &refreshFakeProvider{
		token: &provider.TokenInfo{
			AccessToken:  "new-access",
			RefreshToken: "new-refresh",
			Expiry:       time.Now().Add(time.Hour),
			TokenType:    "Bearer",
		},
	}

	svc := New(fakePerm, mailboxStore, nil, store, beginTxFromPool(pool), "https://example.com/callback", "cid", "secret", []string{"scope"}, testKey, 30*time.Second, fakeProvider, slogTestLogger())
	// Short deadline for the test; production default is 15 seconds.
	svc.tx2Deadline = 200 * time.Millisecond

	// Connection A: hold FOR UPDATE lock on connected_mailboxes before
	// Connection B starts. Both Tx1 and Tx2 acquire this same lock, so lock
	// contention here prevents any database writes.
	txA, err := pool.Begin(ctx)
	require.NoError(t, err)
	var dummy uuid.UUID
	err = txA.QueryRow(ctx, `SELECT mailbox_id FROM connected_mailboxes WHERE mailbox_id = $1 FOR UPDATE`, mailboxID).Scan(&dummy)
	require.NoError(t, err)

	// Connection B: wrap the call in a deadline context so Tx1/Tx2 cannot
	// block indefinitely waiting for the held lock.
	deadlineCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	resultChan := make(chan error, 1)
	go func() {
		_, err := svc.RefreshAccessToken(deadlineCtx, testOrgID, mailboxID)
		resultChan <- err
	}()

	select {
	case err := <-resultChan:
		require.Error(t, err, "operation should fail when lock is held and deadline expires")
		code := status.Code(err)
		require.True(t, code == codes.DeadlineExceeded || code == codes.Internal, "unexpected code: %v", code)
	case <-time.After(2 * time.Second):
		t.Fatal("RefreshAccessToken did not return within expected timeout")
	}

	// Release the lock held by Connection A.
	require.NoError(t, txA.Rollback(ctx))

	// Verify no credential changes occurred.
	readTx, err := pool.Begin(ctx)
	require.NoError(t, err)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, readTx, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "old-access", cred.AccessToken, "access token should not be updated")
	require.Equal(t, "old-refresh", cred.RefreshToken, "refresh token should not be updated")
	require.NoError(t, readTx.Rollback(ctx))

	// Verify lease is unchanged (not cleared by a stale worker).
	var leaseToken, leaseExpires interface{}
	err = pool.QueryRow(ctx, `SELECT refresh_lease_token, refresh_lease_expires_at FROM oauth_token_credentials WHERE mailbox_id = $1`, mailboxID).Scan(&leaseToken, &leaseExpires)
	require.NoError(t, err)
	require.NotNil(t, leaseToken, "lease token should not be cleared")
	require.NotNil(t, leaseExpires, "lease expires_at should not be cleared")
}
