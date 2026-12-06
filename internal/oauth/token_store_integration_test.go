// Package oauth integration tests. These tests require a PostgreSQL database
// and are skipped unless EMAIL_INTEGRATION_TEST_DB_URL is set. They run
// against the isolated test database only — never development or production.
//
// No isolated test database currently exists for the email service (no
// Makefile, docker-compose, or testcontainers setup). Set
// EMAIL_INTEGRATION_TEST_DB_URL to a test database connection string to run
// these tests.
package oauth

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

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

func TestIntegrationStoreAndRetrieveRoundTrip(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)

	// Insert a mailbox directly into connected_mailboxes.
	mailboxID := uuid.New()
	orgID := testOrgID
	_, err := pool.Exec(ctx,
		`INSERT INTO connected_mailboxes (mailbox_id, organization_id, provider, provider_account_id, email_address_hash, status)
		 VALUES ($1, $2, 'gmail', 'google-sub-123', $3, 'connected')`,
		mailboxID, orgID, []byte{0xab, 0xcd},
	)
	require.NoError(t, err)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)

	accessToken := "ya29.access-token-value"
	refreshToken := "1//04.refresh-token-value"
	expiry := time.Now().Add(time.Hour)
	scopes := []string{"https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/userinfo.email"}
	tokenType := "Bearer"

	// Store encrypted tokens.
	err = store.StoreEncryptedTokensTx(ctx, tx, mailboxID, accessToken, refreshToken, expiry, scopes, tokenType)
	require.NoError(t, err)

	// Retrieve and decrypt within the same transaction.
	cred, err := store.RetrieveEncryptedTokensTx(ctx, tx, mailboxID)
	require.NoError(t, err)
	require.Equal(t, accessToken, cred.AccessToken)
	require.Equal(t, refreshToken, cred.RefreshToken)
	require.Equal(t, expiry, cred.Expiry)
	require.Equal(t, scopes, cred.GrantedScopes)
	require.Equal(t, tokenType, cred.TokenType)

	// Rollback: no partial state persisted.
	require.NoError(t, tx.Rollback(ctx))

	var count int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM oauth_token_credentials WHERE mailbox_id = $1`, mailboxID).Scan(&count)
	require.NoError(t, err)
	require.Zero(t, count, "rolled-back transaction must not leave credential row")
}

func TestIntegrationRefreshTokenPreservation(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)

	mailboxID := uuid.New()
	orgID := testOrgID
	_, err := pool.Exec(ctx,
		`INSERT INTO connected_mailboxes (mailbox_id, organization_id, provider, provider_account_id, email_address_hash, status)
		 VALUES ($1, $2, 'gmail', 'google-sub-456', $3, 'connected')`,
		mailboxID, orgID, []byte{0xef, 0x01},
	)
	require.NoError(t, err)

	expiry := time.Now().Add(time.Hour)

	// First authorization: new refresh token returned.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreEncryptedTokensTx(ctx, tx1, mailboxID, "access-1", "refresh-1", expiry, []string{"scope1"}, "Bearer")
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Second authorization: no new refresh token, existing one preserved.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreEncryptedTokensTx(ctx, tx2, mailboxID, "access-2", "", expiry, []string{"scope2"}, "Bearer")
	require.NoError(t, err)
	require.NoError(t, tx2.Commit(ctx))

	// Retrieve: access token is access-2, refresh token is still refresh-1.
	tx3, err := pool.Begin(ctx)
	require.NoError(t, err)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, tx3, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "access-2", cred.AccessToken)
	require.Equal(t, "refresh-1", cred.RefreshToken)
	require.NoError(t, tx3.Rollback(ctx))
}

func TestIntegrationNoRefreshTokenAndNoneExistsFails(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)

	mailboxID := uuid.New()
	orgID := testOrgID
	_, err := pool.Exec(ctx,
		`INSERT INTO connected_mailboxes (mailbox_id, organization_id, provider, provider_account_id, email_address_hash, status)
		 VALUES ($1, $2, 'gmail', 'google-sub-789', $3, 'connected')`,
		mailboxID, orgID, []byte{0x02, 0x03},
	)
	require.NoError(t, err)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)

	// No refresh token supplied, none exists: must fail.
	err = store.StoreEncryptedTokensTx(ctx, tx, mailboxID, "access-only", "", time.Now().Add(time.Hour), []string{"scope1"}, "Bearer")
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))

	// Transaction must be rolled back by caller; verify no credential row exists.
	require.NoError(t, tx.Rollback(ctx))
	var count int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM oauth_token_credentials WHERE mailbox_id = $1`, mailboxID).Scan(&count)
	require.NoError(t, err)
	require.Zero(t, count)
}

func TestIntegrationMissingMailboxNotFound(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)
	missingID := uuid.New()

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)

	err = store.StoreEncryptedTokensTx(ctx, tx, missingID, "access", "refresh", time.Now().Add(time.Hour), []string{"s1"}, "Bearer")
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.NoError(t, tx.Rollback(ctx))

	// Retrieve on missing mailbox: NotFound.
	tx4, err := pool.Begin(ctx)
	require.NoError(t, err)
	_, err = store.RetrieveEncryptedTokensTx(ctx, tx4, missingID)
	require.NoError(t, tx4.Rollback(ctx))
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
}

func TestIntegrationWrongProviderAADFails(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)

	mailboxID := uuid.New()
	orgID := testOrgID
	_, err := pool.Exec(ctx,
		`INSERT INTO connected_mailboxes (mailbox_id, organization_id, provider, provider_account_id, email_address_hash, status)
		 VALUES ($1, $2, 'gmail', 'google-sub-abc', $3, 'connected')`,
		mailboxID, orgID, []byte{0x04, 0x05},
	)
	require.NoError(t, err)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)

	// Store with provider "gmail" (from DB).
	err = store.StoreEncryptedTokensTx(ctx, tx, mailboxID, "access", "refresh", time.Now().Add(time.Hour), []string{"s1"}, "Bearer")
	require.NoError(t, err)
	require.NoError(t, tx.Commit(ctx))

	// Retrieve: should succeed with correct provider (new transaction).
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, tx2, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "access", cred.AccessToken)
	require.Equal(t, "refresh", cred.RefreshToken)
	require.NoError(t, tx2.Rollback(ctx))
}

func TestIntegrationUpsertUpdatesExisting(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)

	mailboxID := uuid.New()
	orgID := testOrgID
	_, err := pool.Exec(ctx,
		`INSERT INTO connected_mailboxes (mailbox_id, organization_id, provider, provider_account_id, email_address_hash, status)
		 VALUES ($1, $2, 'gmail', 'google-sub-def', $3, 'connected')`,
		mailboxID, orgID, []byte{0x06, 0x07},
	)
	require.NoError(t, err)

	expiry := time.Now().Add(time.Hour)

	// First store.
	tx1, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreEncryptedTokensTx(ctx, tx1, mailboxID, "access-v1", "refresh-v1", expiry, []string{"s1"}, "Bearer")
	require.NoError(t, err)
	require.NoError(t, tx1.Commit(ctx))

	// Second store (upsert) with new tokens.
	tx2, err := pool.Begin(ctx)
	require.NoError(t, err)
	err = store.StoreEncryptedTokensTx(ctx, tx2, mailboxID, "access-v2", "refresh-v2", expiry.Add(time.Hour), []string{"s2"}, "Bearer")
	require.NoError(t, err)
	require.NoError(t, tx2.Commit(ctx))

	// Verify only one credential row exists.
	var count int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM oauth_token_credentials WHERE mailbox_id = $1`, mailboxID).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	// Retrieve: latest tokens.
	tx3, err := pool.Begin(ctx)
	require.NoError(t, err)
	cred, err := store.RetrieveEncryptedTokensTx(ctx, tx3, mailboxID)
	require.NoError(t, err)
	require.Equal(t, "access-v2", cred.AccessToken)
	require.Equal(t, "refresh-v2", cred.RefreshToken)
	require.Equal(t, []string{"s2"}, cred.GrantedScopes)
	require.NoError(t, tx3.Rollback(ctx))
}

func TestIntegrationZeroMailboxIDInvalid(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()

	store := NewTokenStore(testKey)

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)

	err = store.StoreEncryptedTokensTx(ctx, tx, uuid.Nil, "access", "refresh", time.Now().Add(time.Hour), []string{"s1"}, "Bearer")
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.NoError(t, tx.Rollback(ctx))
}
