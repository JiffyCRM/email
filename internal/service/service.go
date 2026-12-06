package service

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/auth"
)

// PermissionChecker is the membership authorization interface, injected so the
// service layer is testable without a live membership service. The existing
// email/internal/permission.Client satisfies this interface.
type PermissionChecker interface {
	CheckPermission(ctx context.Context, organizationID, internalID uuid.UUID, code string) (bool, error)
}

// Service provides Email business logic with membership-based authorization.
type Service struct {
	permClient   PermissionChecker
	mailboxStore MailboxStore
	logger       *slog.Logger
}

// New creates a Service wired to the given membership permission checker and
// mailbox store. The mailbox store is injected so the service layer is
// testable without a live database.
func New(permClient PermissionChecker, mailboxStore MailboxStore, logger *slog.Logger) *Service {
	return &Service{
		permClient:   permClient,
		mailboxStore: mailboxStore,
		logger:       logger,
	}
}

// currentUserID extracts the authenticated internal user ID from the context.
// Returns Unauthenticated when no valid x-user-id is present.
func currentUserID(ctx context.Context) (uuid.UUID, error) {
	userID, ok := auth.UserIDFromContext(ctx)
	if !ok {
		return uuid.Nil, status.Error(codes.Unauthenticated, "x-user-id metadata is required")
	}
	return userID, nil
}

// validateOrganizationID ensures the organization ID is a valid, non-zero UUID.
// It is called before any authorization or data access to guarantee that
// every operation is explicitly scoped to a real organization. There is no
// implicit default organization and no global fallback.
func validateOrganizationID(orgID uuid.UUID) error {
	if orgID == uuid.Nil {
		return status.Error(codes.InvalidArgument, "organization_id is required")
	}
	return nil
}

// authorize validates the organization ID, then checks whether the given user
// holds the required permission code within the organization. It fails closed:
// any Membership RPC error or a denied result returns an error, never allowing
// access by default. Organization membership and active status are validated
// by Membership's own authorize (via CheckPermission), so authentication alone
// never proves organization membership.
func (s *Service) authorize(ctx context.Context, organizationID, userID uuid.UUID, code string) error {
	if err := validateOrganizationID(organizationID); err != nil {
		return err
	}
	allowed, err := s.permClient.CheckPermission(ctx, organizationID, userID, code)
	if err != nil {
		return status.Error(codes.Internal, "permission check failed")
	}
	if !allowed {
		return status.Errorf(codes.PermissionDenied, "missing permission %q", code)
	}
	return nil
}
