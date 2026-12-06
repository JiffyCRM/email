package service

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/auth"
	"github.com/JiffyCRM/email/internal/permission"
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

func TestAuthorizeAllowed(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, slogTestLogger())

	err := svc.authorize(ctx, orgID, userID, permission.EmailMessageRead)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Contains(t, err.Error(), permission.EmailMessageRead)
}

func TestAuthorizeRPCError(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{err: errConnRefused}
	svc := New(fake, &fakeMailboxStore{}, slogTestLogger())

	err := svc.authorize(ctx, orgID, userID, permission.EmailMailboxRead)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

func TestAuthorizeSensitiveReadNotInterchangeableWithOrdinaryRead(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	userID := uuid.New()

	fake := &fakePermissionChecker{allowed: true}
	svc := New(fake, &fakeMailboxStore{}, slogTestLogger())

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
	svc := New(fake, &fakeMailboxStore{}, slogTestLogger())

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

// errConnRefused simulates a gRPC connection failure from the Membership
// service being unavailable.
var errConnRefused = &connError{}

type connError struct{}

func (e *connError) Error() string { return "connection refused" }
