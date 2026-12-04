package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/JiffyCRM/email/internal/config"
	"github.com/JiffyCRM/email/internal/db"
	"github.com/JiffyCRM/email/internal/migrate"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: email-migrate <up|down>")
		os.Exit(2)
	}

	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("create database pool", "error", err)
		os.Exit(1)
	}
	defer db.Close(pool)

	migrationsDir := "migrations"
	if v := os.Getenv("MIGRATIONS_DIR"); v != "" {
		migrationsDir = v
	}

	switch os.Args[1] {
	case "up":
		if err := migrate.Up(ctx, pool, migrationsDir); err != nil {
			slog.Error("migration up failed", "error", err)
			os.Exit(1)
		}
		logger.Info("migrations applied")
	case "down":
		if err := migrate.Down(ctx, pool, migrationsDir); err != nil {
			slog.Error("migration down failed", "error", err)
			os.Exit(1)
		}
		logger.Info("migrations rolled back")
	default:
		fmt.Fprintf(os.Stderr, "unknown migration command: %s (use up or down)\n", os.Args[1])
		os.Exit(2)
	}
}
