package server

import (
	"context"
	"log/slog"
	"testing"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func TestNewGRPCServerNonNil(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(nil, nil))
	grpcServer, healthServer := NewGRPCServer(logger, nil, nil)
	if grpcServer == nil {
		t.Fatal("expected non-nil gRPC server")
	}
	if healthServer == nil {
		t.Fatal("expected non-nil health server")
	}
}

func TestNewGRPCServerHealthStartsNotServing(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(nil, nil))
	_, healthServer := NewGRPCServer(logger, nil, nil)

	resp, err := healthServer.Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("unexpected health check error: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("expected health status NOT_SERVING, got %v", resp.Status)
	}
}

func TestSetServingStatus(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(nil, nil))
	_, healthServer := NewGRPCServer(logger, nil, nil)

	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	resp, err := healthServer.Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("unexpected health check error: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("expected health status SERVING, got %v", resp.Status)
	}

	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	resp, err = healthServer.Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("unexpected health check error: %v", err)
	}
	if resp.Status != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("expected health status NOT_SERVING, got %v", resp.Status)
	}
}
