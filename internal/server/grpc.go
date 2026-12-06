package server

import (
	"context"
	"log/slog"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/auth"
	"github.com/JiffyCRM/email/internal/service"
	emailv1 "github.com/JiffyCRM/email/internal/service/emailv1"
)

// NewGRPCServer creates a gRPC server with the standard JiffyCRM interceptors
// (recovery, logging, and authentication) and registers the gRPC health
// service and the EmailService business RPCs (E54).
//
// The health status is NOT_SERVING until the caller sets it (typically after
// the server starts listening successfully).
func NewGRPCServer(logger *slog.Logger, assertionVerifier *auth.AssertionVerifier, svc *service.Service) (*grpc.Server, *health.Server) {
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)

	interceptors := []grpc.UnaryServerInterceptor{
		recoveryInterceptor(logger),
		loggingInterceptor(logger),
		auth.UnaryServerInterceptor(),
	}
	if assertionVerifier != nil {
		interceptors = append(interceptors, auth.AssertionInterceptor(assertionVerifier))
	}

	grpcServer := grpc.NewServer(
		grpc.ChainUnaryInterceptor(interceptors...),
	)

	healthpb.RegisterHealthServer(grpcServer, healthServer)
	emailv1.RegisterEmailServiceServer(grpcServer, NewEmailServiceServer(svc, logger))
	reflection.Register(grpcServer)

	return grpcServer, healthServer
}

// recoveryInterceptor recovers from panics in gRPC handlers and returns an
// Internal error instead of crashing the server. Raw panic values are never
// logged to avoid exposing sensitive data.
func recoveryInterceptor(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				logger.Error("panic in gRPC handler", "method", info.FullMethod)
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, req)
	}
}

// loggingInterceptor logs each gRPC request with method, status code, and
// duration using structured key-value pairs.
func loggingInterceptor(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		logger.Info("gRPC request",
			"method", info.FullMethod,
			"code", status.Code(err).String(),
			"duration_ms", time.Since(start).Milliseconds(),
		)
		return resp, err
	}
}
