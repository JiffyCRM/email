package server

import (
	"context"
	"errors"
	"log/slog"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/JiffyCRM/email/internal/provider"
	"github.com/JiffyCRM/email/internal/service"
	emailv1 "github.com/JiffyCRM/email/internal/service/emailv1"
)

// EmailServiceServer implements emailv1.EmailServiceServer by wrapping the
// existing *service.Service business logic. Handlers are thin: they convert
// proto types to/from Go types and pass service errors through mapServiceError.
// No business authorization, OAuth state validation, token persistence, or
// mailbox registration logic is duplicated here.
type EmailServiceServer struct {
	emailv1.UnimplementedEmailServiceServer
	svc *service.Service
	log *slog.Logger
}

// NewEmailServiceServer creates an EmailServiceServer wrapping the given
// service. The logger is used for diagnostic context only; sensitive values
// are never logged.
func NewEmailServiceServer(svc *service.Service, log *slog.Logger) *EmailServiceServer {
	return &EmailServiceServer{svc: svc, log: log}
}

// CreateAuthRequest initiates a Gmail OAuth authorization flow.
//
// The caller must be authenticated (x-user-id) and hold
// email.mailbox.manage on the target organization. Organization UUID is
// parsed from the request; nonce_hash is passed through unchanged.
func (s *EmailServiceServer) CreateAuthRequest(
	ctx context.Context,
	req *emailv1.CreateAuthRequestRequest,
) (*emailv1.CreateAuthRequestResponse, error) {
	orgID, err := uuid.Parse(req.GetOrganizationId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "organization_id must be a valid UUID")
	}
	if orgID == uuid.Nil {
		return nil, status.Error(codes.InvalidArgument, "organization_id is required")
	}

	result, err := s.svc.CreateAuthRequest(ctx, orgID, req.GetNonceHash())
	if err != nil {
		return nil, mapServiceError(err)
	}

	return &emailv1.CreateAuthRequestResponse{
		AuthUrl:   result.AuthURL,
		StateHash: result.StateHash,
		FlowId:    result.FlowID,
		ExpiresAt: timestamppb.New(result.ExpiresAt),
	}, nil
}

// CompleteAuth completes the OAuth callback after Google redirects the user
// back. State and nonce_hash are passed through unchanged. OutcomeType is
// mapped to the exact service outcome string. Code is passed unchanged.
//
// Provider denial (access_denied) and generic error outcomes are returned as
// successful responses with empty identity fields; they are not gRPC errors.
// Only protocol violations produce errors.
func (s *EmailServiceServer) CompleteAuth(
	ctx context.Context,
	req *emailv1.CompleteAuthRequest,
) (*emailv1.CompleteAuthResponse, error) {
	outcomeType, err := mapOutcomeType(req.GetOutcomeType())
	if err != nil {
		return nil, err
	}

	result, err := s.svc.CompleteAuth(
		ctx,
		req.GetState(),
		req.GetNonceHash(),
		req.GetCode(),
		outcomeType,
	)
	if err != nil {
		return nil, mapServiceError(err)
	}

	resp := &emailv1.CompleteAuthResponse{
		Provider: result.Provider,
	}

	if result.MailboxID != uuid.Nil {
		mailboxIDStr := result.MailboxID.String()
		resp.MailboxId = &mailboxIDStr
	}
	if result.ProviderAccountID != "" {
		resp.ProviderAccountId = &result.ProviderAccountID
	}
	if len(result.EmailAddressHash) > 0 {
		resp.EmailAddressHash = result.EmailAddressHash
	}
	resp.ConnectedAt = timestamppb.New(result.ConnectedAt)

	return resp, nil
}

// mapOutcomeType converts the proto OutcomeType enum to the exact service
// outcome string. UNSPECIFIED (0) is rejected as invalid.
func mapOutcomeType(ot emailv1.OutcomeType) (string, error) {
	switch ot {
	case emailv1.OutcomeType_OUTCOME_TYPE_SUCCESS:
		return "success", nil
	case emailv1.OutcomeType_OUTCOME_TYPE_ACCESS_DENIED:
		return "access_denied", nil
	case emailv1.OutcomeType_OUTCOME_TYPE_ERROR:
		return "error", nil
	default:
		return "", status.Error(codes.InvalidArgument, "invalid outcome_type")
	}
}

// mapServiceError maps service-layer errors to gRPC status codes without
// leaking sensitive OAuth information, provider response bodies, or internal
// credentials.
//
// Existing gRPC status errors are preserved unchanged. Provider errors are
// mapped based on their sanitized Code. The mailbox-already-exists sentinel
// maps to AlreadyExists. All unexpected errors map to a generic Internal.
func mapServiceError(err error) error {
	if err == nil {
		return nil
	}

	// Preserve existing gRPC status errors unchanged.
	if _, ok := status.FromError(err); ok {
		return err
	}

	// Map provider errors (sanitized by the provider package).
	var providerErr *provider.ProviderError
	if errors.As(err, &providerErr) {
		if providerErr.Code == "invalid_grant" {
			return status.Error(codes.FailedPrecondition, providerErr.Message)
		}
		return status.Error(codes.Internal, providerErr.Message)
	}

	// Map mailbox conflict sentinel.
	if errors.Is(err, service.ErrMailboxAlreadyExists) {
		return status.Error(codes.AlreadyExists, "mailbox already exists")
	}

	// Generic internal error: no sensitive details leaked.
	return status.Error(codes.Internal, "internal error")
}
