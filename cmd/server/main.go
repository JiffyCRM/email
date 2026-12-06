package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/JiffyCRM/email/internal/auth"
	"github.com/JiffyCRM/email/internal/config"
	"github.com/JiffyCRM/email/internal/db"
	"github.com/JiffyCRM/email/internal/logging"
	"github.com/JiffyCRM/email/internal/oauth"
	"github.com/JiffyCRM/email/internal/permission"
	"github.com/JiffyCRM/email/internal/provider"
	"github.com/JiffyCRM/email/internal/server"
	"github.com/JiffyCRM/email/internal/service"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "-version") {
		fmt.Println("email-service v0.1.0")
		return
	}

	if err := run(); err != nil {
		slog.Error("email server failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger := logging.New(cfg.LogLevel)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// GRPC_PORT is required for the server to listen. E03 intentionally leaves
	// it unset by default (Q01 pending); fail clearly here if not provided.
	if cfg.GRPCPort == 0 {
		return fmt.Errorf("GRPC_PORT is required")
	}

	// Register Gmail OAuth provider (E25). RPC registration is handled by E54.
	registry := provider.NewRegistry()
	gmailProvider := provider.NewGmailProvider(cfg.GmailOAuthClientID, cfg.GmailOAuthClientSecret, nil)
	if err := registry.Register("gmail", gmailProvider); err != nil {
		return fmt.Errorf("register gmail provider: %w", err)
	}

	assertionVerifier, err := auth.NewAssertionVerifier(string(cfg.UIAssertionPublicKey), logger)
	if err != nil {
		return fmt.Errorf("create assertion verifier: %w", err)
	}

	// Open database pool (E06/E07).
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close(pool)

	// Membership permission client (E09).
	permClient, err := permission.New(cfg.MembershipAddr)
	if err != nil {
		return fmt.Errorf("create membership client: %w", err)
	}
	defer permClient.Close()

	// OAuth state store (E25).
	oauthStore := oauth.NewOAuthStore(pool)

	// Encrypted token store (E26).
	tokenStore := oauth.NewTokenStore(cfg.EmailEncryptionKey)

	// Mailbox store (E23).
	mailboxStore := service.NewPGXMailboxStore(pool)

	// Email business service (E25/E26/E27).
	svc := service.New(
		permClient,
		mailboxStore,
		oauthStore,
		tokenStore,
		pool.BeginTx,
		cfg.GmailOAuthRedirectURI,
		cfg.GmailOAuthClientID,
		cfg.GmailOAuthClientSecret,
		cfg.GmailOAuthScopes,
		cfg.EmailHMACSecret,
		30*time.Second,
		gmailProvider,
		logger,
	)

	grpcServer, healthServer := server.NewGRPCServer(logger, assertionVerifier, svc)
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.GRPCPort))
	if err != nil {
		return fmt.Errorf("listen on gRPC port %d: %w", cfg.GRPCPort, err)
	}

	// The server is now listening and able to accept connections.
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- grpcServer.Serve(listener)
	}()

	logger.Info("email gRPC server started",
		"port", cfg.GRPCPort,
	)

	select {
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("serve gRPC: %w", err)
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutting down email server")
	}

	stopped := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(stopped)
	}()

	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		grpcServer.Stop()
	}

	return nil
}
