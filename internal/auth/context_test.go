package auth

import (
	"context"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestUnaryServerInterceptorValidUserID(t *testing.T) {
	interceptor := UnaryServerInterceptor()
	logger := slog.New(slog.NewTextHandler(nil, nil))
	_ = logger

	handler := func(ctx context.Context, req any) (any, error) {
		userID, ok := UserIDFromContext(ctx)
		require.True(t, ok)
		assert.Equal(t, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", userID.String())
		return "ok", nil
	}

	md := metadata.New(map[string]string{"x-user-id": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/GetEmail"}
	resp, err := interceptor(ctx, "req", info, handler)
	require.NoError(t, err)
	assert.Equal(t, "ok", resp)
}

func TestUnaryServerInterceptorMissingMetadata(t *testing.T) {
	interceptor := UnaryServerInterceptor()

	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}

	ctx := context.Background()
	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/GetEmail"}
	_, err := interceptor(ctx, "req", info, handler)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestUnaryServerInterceptorMissingXUserIDKey(t *testing.T) {
	interceptor := UnaryServerInterceptor()

	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}

	md := metadata.New(map[string]string{"x-other-id": "value"})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/GetEmail"}
	_, err := interceptor(ctx, "req", info, handler)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestUnaryServerInterceptorEmptyXUserID(t *testing.T) {
	interceptor := UnaryServerInterceptor()

	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}

	md := metadata.New(map[string]string{"x-user-id": "   "})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/GetEmail"}
	_, err := interceptor(ctx, "req", info, handler)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestUnaryServerInterceptorInvalidUUID(t *testing.T) {
	interceptor := UnaryServerInterceptor()

	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}

	md := metadata.New(map[string]string{"x-user-id": "not-a-uuid"})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/GetEmail"}
	_, err := interceptor(ctx, "req", info, handler)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestUnaryServerInterceptorHealthCheckExempt(t *testing.T) {
	interceptor := UnaryServerInterceptor()

	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}

	ctx := context.Background()
	info := &grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"}
	resp, err := interceptor(ctx, "req", info, handler)
	require.NoError(t, err)
	assert.Equal(t, "ok", resp)
}

func TestUserIDFromContextValid(t *testing.T) {
	userID := uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	ctx := context.WithValue(context.Background(), userIDKey{}, userID)

	id, ok := UserIDFromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, userID, id)
}

func TestUserIDFromContextMissing(t *testing.T) {
	id, ok := UserIDFromContext(context.Background())
	assert.False(t, ok)
	assert.Equal(t, uuid.Nil, id)
}

func TestUserIDFromContextNilUUID(t *testing.T) {
	ctx := context.WithValue(context.Background(), userIDKey{}, uuid.Nil)

	id, ok := UserIDFromContext(ctx)
	assert.False(t, ok)
	assert.Equal(t, uuid.Nil, id)
}
