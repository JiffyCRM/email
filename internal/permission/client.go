package permission

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/JiffyCRM/email/internal/auth"
	membershipv1 "github.com/JiffyCRM/membership/api/membership/v1"
)

const requestTimeout = 5 * time.Second

// Client is a gRPC client for the Membership service. It wraps the generated
// MembershipServiceClient and provides typed helpers for permission checks.
type Client struct {
	conn   *grpc.ClientConn
	client membershipv1.MembershipServiceClient
}

// New creates a Membership gRPC client connected to addr. The connection uses
// insecure transport credentials, matching the existing service convention
// (trusted network, no mTLS in v1).
func New(addr string) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("create membership client: %w", err)
	}
	return &Client{
		conn:   conn,
		client: membershipv1.NewMembershipServiceClient(conn),
	}, nil
}

// Close releases the gRPC connection. It is safe to call with a nil receiver.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// CheckPermission checks whether the identified internal user holds the given
// permission code within the organization. It extracts the authenticated
// internal user ID from the context (set by the auth interceptor via
// auth.UserIDFromContext) and attaches it as outgoing x-user-id metadata so
// the Membership service can authenticate the caller. It returns an error if
// no authenticated user identity is present in the context.
func (c *Client) CheckPermission(ctx context.Context, organizationID, internalID uuid.UUID, code string) (bool, error) {
	actorID, ok := auth.UserIDFromContext(ctx)
	if !ok {
		return false, fmt.Errorf("missing authenticated user identity in context")
	}

	md := metadata.New(map[string]string{"x-user-id": actorID.String()})
	callCtx := metadata.NewOutgoingContext(ctx, md)
	callCtx, cancel := context.WithTimeout(callCtx, requestTimeout)
	defer cancel()

	internalIDStr := internalID.String()
	resp, err := c.client.CheckPermission(callCtx, &membershipv1.CheckPermissionRequest{
		OrganizationId: organizationID.String(),
		InternalId:     &internalIDStr,
		Permission:     code,
	})
	if err != nil {
		return false, fmt.Errorf("membership CheckPermission: %w", err)
	}
	return resp.GetAllowed(), nil
}

// CheckPermissions checks whether the identified internal user holds every
// requested permission code within the organization. It extracts the
// authenticated internal user ID from the context (set by the auth interceptor
// via auth.UserIDFromContext) and attaches it as outgoing x-user-id metadata
// so the Membership service can authenticate the caller. It returns an error if
// no authenticated user identity is present in the context.
func (c *Client) CheckPermissions(ctx context.Context, organizationID, internalID uuid.UUID, codes []string) (bool, error) {
	actorID, ok := auth.UserIDFromContext(ctx)
	if !ok {
		return false, fmt.Errorf("missing authenticated user identity in context")
	}

	md := metadata.New(map[string]string{"x-user-id": actorID.String()})
	callCtx := metadata.NewOutgoingContext(ctx, md)
	callCtx, cancel := context.WithTimeout(callCtx, requestTimeout)
	defer cancel()

	internalIDStr := internalID.String()
	resp, err := c.client.CheckPermissions(callCtx, &membershipv1.CheckPermissionsRequest{
		OrganizationId: organizationID.String(),
		InternalId:     &internalIDStr,
		Permissions:    codes,
	})
	if err != nil {
		return false, fmt.Errorf("membership CheckPermissions: %w", err)
	}
	return resp.GetAllowed(), nil
}

// ListMyOrganizations returns the list of organizations the authenticated user
// is a member of. It extracts the authenticated internal user ID from the
// context and attaches it as outgoing x-user-id metadata so the Membership
// service can authenticate the caller.
func (c *Client) ListMyOrganizations(ctx context.Context) ([]*membershipv1.Organization, error) {
	actorID, ok := auth.UserIDFromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("missing authenticated user identity in context")
	}

	md := metadata.New(map[string]string{"x-user-id": actorID.String()})
	callCtx := metadata.NewOutgoingContext(ctx, md)
	callCtx, cancel := context.WithTimeout(callCtx, requestTimeout)
	defer cancel()

	resp, err := c.client.ListMyOrganizations(callCtx, &membershipv1.ListMyOrganizationsRequest{})
	if err != nil {
		return nil, fmt.Errorf("membership ListMyOrganizations: %w", err)
	}
	return resp.GetOrganizations(), nil
}
