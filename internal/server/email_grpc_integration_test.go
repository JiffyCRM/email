package server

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

	"github.com/JiffyCRM/email/internal/auth"
	"github.com/JiffyCRM/email/internal/db"
	"github.com/JiffyCRM/email/internal/migrate"
	"github.com/JiffyCRM/email/internal/oauth"
	"github.com/JiffyCRM/email/internal/permission"
	"github.com/JiffyCRM/email/internal/provider"
	"github.com/JiffyCRM/email/internal/service"
	emailv1 "github.com/JiffyCRM/email/internal/service/emailv1"
)

// integrationDBURL returns the test database URL from the environment,
// or empty string if not configured.
func integrationDBURL() string {
	return os.Getenv("EMAIL_INTEGRATION_TEST_DB_URL")
}

// newIntegrationService creates a real Service backed by a test database.
func newIntegrationService(t *testing.T) (*service.Service, *pgxpool.Pool, func()) {
	dbURL := integrationDBURL()
	if dbURL == "" {
		t.Skip("EMAIL_INTEGRATION_TEST_DB_URL not set")
	}

	t.Helper()

	ctx := context.Background()
	pool, err := db.Open(ctx, dbURL)
	require.NoError(t, err)

	// Run migrations.
	require.NoError(t, migrate.Up(ctx, pool, "migrations"))

	permClient, err := permission.New("localhost:50052")
	require.NoError(t, err)

	oauthStore := oauth.NewOAuthStore(pool)
	tokenStore := oauth.NewTokenStore([]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"))
	mailboxStore := service.NewPGXMailboxStore(pool)

	svc := service.New(
		permClient,
		mailboxStore,
		oauthStore,
		tokenStore,
		pool.BeginTx,
		"https://example.com/callback",
		"test-client-id",
		"test-client-secret",
		[]string{"https://www.googleapis.com/auth/gmail.readonly"},
		[]byte("key-32-bytes-long!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
		30*time.Second,
		provider.NewGmailProvider("test-client-id", "test-client-secret", nil),
		slogTestLogger(),
	)

	cleanup := func() {
		pool.Close()
		permClient.Close()
	}

	return svc, pool, cleanup
}

// TestIntegrationCreateAuthRequest verifies CreateAuthRequest end-to-end with a real database.
func TestIntegrationCreateAuthRequest(t *testing.T) {
	svc, _, cleanup := newIntegrationService(t)
	defer cleanup()

	handler := NewEmailServiceServer(svc, slogTestLogger())
	userID := uuid.New()
	orgID := uuid.New()
	nonceHash := make([]byte, 32)

	ctx := auth.NewContextWithUserID(context.Background(), userID)
	resp, err := handler.CreateAuthRequest(ctx, &emailv1.CreateAuthRequestRequest{
		OrganizationId: orgID.String(),
		NonceHash:      nonceHash,
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.AuthUrl)
	require.Len(t, resp.StateHash, 32)
	require.NotEmpty(t, resp.FlowId)
	require.NotNil(t, resp.ExpiresAt)
}

// TestIntegrationCreateAuthRequestUnauthenticated verifies missing x-user-id.
func TestIntegrationCreateAuthRequestUnauthenticated(t *testing.T) {
	svc, _, cleanup := newIntegrationService(t)
	defer cleanup()

	handler := NewEmailServiceServer(svc, slogTestLogger())
	orgID := uuid.New()
	nonceHash := make([]byte, 32)

	_, err := handler.CreateAuthRequest(context.Background(), &emailv1.CreateAuthRequestRequest{
		OrganizationId: orgID.String(),
		NonceHash:      nonceHash,
	})
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

// TestIntegrationCompleteAuthAccessDenied verifies denial end-to-end with a real database.
// State won't exist in the DB, so LookupState returns NotFound.
func TestIntegrationCompleteAuthAccessDenied(t *testing.T) {
	svc, _, cleanup := newIntegrationService(t)
	defer cleanup()

	handler := NewEmailServiceServer(svc, slogTestLogger())
	userID := uuid.New()
	nonceHash := make([]byte, 32)
	state := []byte("flow-id.entropy")

	ctx := auth.NewContextWithUserID(context.Background(), userID)
	resp, err := handler.CompleteAuth(ctx, &emailv1.CompleteAuthRequest{
		State:       state,
		NonceHash:   nonceHash,
		Code:        strPtr(""),
		OutcomeType: emailv1.OutcomeType_OUTCOME_TYPE_ACCESS_DENIED,
	})
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Nil(t, resp)
}

// TestIntegrationInvalidOrganizationUUID verifies invalid UUID with real DB.
func TestIntegrationInvalidOrganizationUUID(t *testing.T) {
	svc, _, cleanup := newIntegrationService(t)
	defer cleanup()

	handler := NewEmailServiceServer(svc, slogTestLogger())
	userID := uuid.New()
	nonceHash := make([]byte, 32)

	ctx := auth.NewContextWithUserID(context.Background(), userID)
	_, err := handler.CreateAuthRequest(ctx, &emailv1.CreateAuthRequestRequest{
		OrganizationId: "not-a-uuid",
		NonceHash:      nonceHash,
	})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
