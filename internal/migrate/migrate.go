package migrate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	upFilePattern   = regexp.MustCompile(`^(\d+)_.*\.up\.sql$`)
	downFilePattern = regexp.MustCompile(`^(\d+)_.*\.down\.sql$`)
)

type fileSet struct {
	up   map[int64]string
	down map[int64]string
}

// loadMigrationsDir reads migration SQL files from the given directory.
// File names must match NNN_name.up.sql or NNN_name.down.sql. An empty or
// missing directory is not an error; it simply yields no migrations.
func loadMigrationsDir(dir string) (*fileSet, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return &fileSet{
				up:   make(map[int64]string),
				down: make(map[int64]string),
			}, nil
		}
		return nil, fmt.Errorf("read migration directory %q: %w", dir, err)
	}

	files := &fileSet{
		up:   make(map[int64]string),
		down: make(map[int64]string),
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if match := upFilePattern.FindStringSubmatch(name); match != nil {
			version, err := strconv.ParseInt(match[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse migration version %q: %w", name, err)
			}
			files.up[version] = filepath.Join(dir, name)
			continue
		}
		if match := downFilePattern.FindStringSubmatch(name); match != nil {
			version, err := strconv.ParseInt(match[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse migration version %q: %w", name, err)
			}
			files.down[version] = filepath.Join(dir, name)
		}
	}

	return files, nil
}

// orderedMigrations returns migrations sorted by version ascending.
func orderedMigrations(fs *fileSet) []struct {
	version  int64
	upPath   string
	downPath string
} {
	var versions []int64
	for v := range fs.up {
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })

	var result []struct {
		version  int64
		upPath   string
		downPath string
	}
	for _, v := range versions {
		result = append(result, struct {
			version  int64
			upPath   string
			downPath string
		}{version: v, upPath: fs.up[v], downPath: fs.down[v]})
	}
	return result
}

// ensureSchema creates the schema_migrations tracking table if it does not exist.
func ensureSchema(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			id   TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		);
	`)
	if err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}
	return nil
}

// appliedMigrations returns the set of migration IDs already applied.
func appliedMigrations(ctx context.Context, pool *pgxpool.Pool) (map[string]bool, error) {
	rows, err := pool.Query(ctx, "SELECT id FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("query applied migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		applied[id] = true
	}
	return applied, rows.Err()
}

// Up applies all pending migrations in ascending version order. Each migration
// runs inside its own transaction and is recorded in schema_migrations.
func Up(ctx context.Context, pool *pgxpool.Pool, migrationsDir string) error {
	if err := ensureSchema(ctx, pool); err != nil {
		return err
	}

	fs, err := loadMigrationsDir(migrationsDir)
	if err != nil {
		return err
	}

	applied, err := appliedMigrations(ctx, pool)
	if err != nil {
		return err
	}

	for _, m := range orderedMigrations(fs) {
		id := filepath.Base(m.upPath)
		if applied[id] {
			continue
		}

		upSQL, err := os.ReadFile(m.upPath)
		if err != nil {
			return fmt.Errorf("read %s: %w", m.upPath, err)
		}

		tx, err := pool.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", id, err)
		}

		if _, err := tx.Exec(ctx, string(upSQL)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %s: %w", id, err)
		}

		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (id) VALUES ($1)", id); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %s: %w", id, err)
		}

		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", id, err)
		}
	}

	return nil
}

// Down rolls back the most recently applied migration.
func Down(ctx context.Context, pool *pgxpool.Pool, migrationsDir string) error {
	if err := ensureSchema(ctx, pool); err != nil {
		return err
	}

	fs, err := loadMigrationsDir(migrationsDir)
	if err != nil {
		return err
	}

	applied, err := appliedMigrations(ctx, pool)
	if err != nil {
		return err
	}

	ordered := orderedMigrations(fs)
	if len(ordered) == 0 {
		return nil
	}

	var lastID string
	for _, m := range ordered {
		id := filepath.Base(m.upPath)
		if applied[id] {
			lastID = id
		}
	}

	if lastID == "" {
		return nil
	}

	var downPath string
	for _, m := range ordered {
		if filepath.Base(m.upPath) == lastID {
			downPath = m.downPath
			break
		}
	}

	if downPath == "" {
		return fmt.Errorf("missing down migration for version %s", lastID)
	}

	downSQL, err := os.ReadFile(downPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", downPath, err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin rollback: %w", err)
	}

	if _, err := tx.Exec(ctx, string(downSQL)); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("rollback migration %s: %w", lastID, err)
	}

	if _, err := tx.Exec(ctx, "DELETE FROM schema_migrations WHERE id = $1", lastID); err != nil {
		_ = tx.Rollback(ctx)
		return fmt.Errorf("unrecord migration %s: %w", lastID, err)
	}

	return tx.Commit(ctx)
}
