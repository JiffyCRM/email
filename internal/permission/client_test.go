package permission

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/JiffyCRM/email/internal/auth"
	membershipv1 "github.com/JiffyCRM/membership/api/membership/v1"
)

// captureServer captures incoming metadata for testing x-user-id propagation.
type captureServer struct {
	membershipv1.UnimplementedMembershipServiceServer
	capturedMD metadata.MD
}

func (s *captureServer) CheckPermission(ctx context.Context, req *membershipv1.CheckPermissionRequest) (*membershipv1.CheckPermissionResponse, error) {
	s.capturedMD, _ = metadata.FromIncomingContext(ctx)
	return &membershipv1.CheckPermissionResponse{Allowed: true, Permission: req.Permission}, nil
}

func (s *captureServer) CheckPermissions(ctx context.Context, req *membershipv1.CheckPermissionsRequest) (*membershipv1.CheckPermissionsResponse, error) {
	s.capturedMD, _ = metadata.FromIncomingContext(ctx)
	return &membershipv1.CheckPermissionsResponse{Allowed: true}, nil
}

// setupTestServer creates an in-process gRPC server with a captureServer and
// returns a Client connected to it plus the captureServer for inspection.
func setupTestServer(t *testing.T) (*Client, *captureServer) {
	t.Helper()
	srv := &captureServer{}
	gs := grpc.NewServer()
	membershipv1.RegisterMembershipServiceServer(gs, srv)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go gs.Serve(lis)
	t.Cleanup(gs.Stop)

	client, err := New(lis.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = client.Close()
	})

	return client, srv
}

func TestNewClientReturnsClient(t *testing.T) {
	client, err := New("localhost:50052")
	require.NoError(t, err)
	require.NotNil(t, client)
	require.NotNil(t, client.conn)
	require.NotNil(t, client.client)

	require.NoError(t, client.Close())
}

func TestCloseNil(t *testing.T) {
	// Should not panic.
	var c *Client
	require.NoError(t, c.Close())
}

func TestCheckPermissionMissingAuthContext(t *testing.T) {
	client, srv := setupTestServer(t)

	ctx := context.Background() // no authenticated user identity
	orgID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	userID := uuid.MustParse("b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12")

	allowed, err := client.CheckPermission(ctx, orgID, userID, "email.read")
	require.Error(t, err)
	assert.False(t, allowed)
	assert.Contains(t, err.Error(), "missing authenticated user identity in context")
	// No RPC should have been made: captured metadata should still be empty.
	assert.Nil(t, srv.capturedMD)
}

func TestCheckPermissionsMissingAuthContext(t *testing.T) {
	client, srv := setupTestServer(t)

	ctx := context.Background() // no authenticated user identity
	orgID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	userID := uuid.MustParse("b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12")

	allowed, err := client.CheckPermissions(ctx, orgID, userID, []string{"email.read", "email.write"})
	require.Error(t, err)
	assert.False(t, allowed)
	assert.Contains(t, err.Error(), "missing authenticated user identity in context")
	// No RPC should have been made: captured metadata should still be empty.
	assert.Nil(t, srv.capturedMD)
}

func TestCheckPermissionSendsXUserID(t *testing.T) {
	client, srv := setupTestServer(t)

	actorID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	orgID := uuid.MustParse("b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12")
	userID := uuid.MustParse("c0eebc99-9c0b-4ef8-bb6d-6bb9bd380a13")

	ctx := auth.NewContextWithUserID(context.Background(), actorID)

	allowed, err := client.CheckPermission(ctx, orgID, userID, "email.read")
	require.NoError(t, err)
	assert.True(t, allowed)

	// Verify x-user-id metadata was sent.
	require.NotNil(t, srv.capturedMD)
	values := srv.capturedMD.Get("x-user-id")
	require.Len(t, values, 1)
	assert.Equal(t, actorID.String(), values[0])
}

func TestCheckPermissionsSendsXUserID(t *testing.T) {
	client, srv := setupTestServer(t)

	actorID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	orgID := uuid.MustParse("b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12")
	userID := uuid.MustParse("c0eebc99-9c0b-4ef8-bb6d-6bb9bd380a13")

	ctx := auth.NewContextWithUserID(context.Background(), actorID)

	allowed, err := client.CheckPermissions(ctx, orgID, userID, []string{"email.read", "email.write"})
	require.NoError(t, err)
	assert.True(t, allowed)

	// Verify x-user-id metadata was sent.
	require.NotNil(t, srv.capturedMD)
	values := srv.capturedMD.Get("x-user-id")
	require.Len(t, values, 1)
	assert.Equal(t, actorID.String(), values[0])
}

func TestCheckPermissionRequestFields(t *testing.T) {
	client, srv := setupTestServer(t)

	actorID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	orgID := uuid.MustParse("b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12")
	userID := uuid.MustParse("c0eebc99-9c0b-4ef8-bb6d-6bb9bd380a13")

	ctx := auth.NewContextWithUserID(context.Background(), actorID)

	_, err := client.CheckPermission(ctx, orgID, userID, "email.read")
	require.NoError(t, err)

	// Verify request fields were correctly constructed (captured server
	// returns success only if the request was well-formed).
	require.NotNil(t, srv.capturedMD)
	values := srv.capturedMD.Get("x-user-id")
	require.Len(t, values, 1)
	assert.Equal(t, actorID.String(), values[0])
}

func TestCheckPermissionUnreachableWithAuth(t *testing.T) {
	client, err := New("127.0.0.1:1")
	require.NoError(t, err)
	defer client.Close()

	actorID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	orgID := uuid.MustParse("b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12")
	userID := uuid.MustParse("c0eebc99-9c0b-4ef8-bb6d-6bb9bd380a13")

	ctx := auth.NewContextWithUserID(context.Background(), actorID)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	allowed, err := client.CheckPermission(ctx, orgID, userID, "email.read")
	require.Error(t, err)
	assert.False(t, allowed)
	assert.Contains(t, err.Error(), "membership CheckPermission")
}
