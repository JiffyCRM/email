package migrate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tempMigrationsDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestLoadMigrationsDirEmpty(t *testing.T) {
	dir := t.TempDir()
	fs, err := loadMigrationsDir(dir)
	require.NoError(t, err)
	assert.NotNil(t, fs)
	assert.Empty(t, fs.up)
	assert.Empty(t, fs.down)
}

func TestLoadMigrationsDirMissing(t *testing.T) {
	fs, err := loadMigrationsDir(filepath.Join(t.TempDir(), "does-not-exist"))
	require.NoError(t, err)
	assert.NotNil(t, fs)
	assert.Empty(t, fs.up)
	assert.Empty(t, fs.down)
}

func TestLoadMigrationsDirUpAndDown(t *testing.T) {
	dir := tempMigrationsDir(t, map[string]string{
		"001_init.up.sql":   "CREATE TABLE foo (id INTEGER);",
		"001_init.down.sql": "DROP TABLE foo;",
		"002_seed.up.sql":   "INSERT INTO foo VALUES (1);",
		"002_seed.down.sql": "DELETE FROM foo;",
		"README.txt":        "not a migration",
	})

	fs, err := loadMigrationsDir(dir)
	require.NoError(t, err)
	assert.Len(t, fs.up, 2)
	assert.Len(t, fs.down, 2)
	assert.Contains(t, fs.up, int64(1))
	assert.Contains(t, fs.up, int64(2))
	assert.Contains(t, fs.down, int64(1))
	assert.Contains(t, fs.down, int64(2))
}

func TestOrderedMigrationsSorted(t *testing.T) {
	dir := tempMigrationsDir(t, map[string]string{
		"003_c.up.sql":   "CREATE TABLE c ();",
		"001_a.up.sql":   "CREATE TABLE a ();",
		"002_b.up.sql":   "CREATE TABLE b ();",
		"003_c.down.sql": "DROP TABLE c;",
		"001_a.down.sql": "DROP TABLE a;",
		"002_b.down.sql": "DROP TABLE b;",
	})

	fs, err := loadMigrationsDir(dir)
	require.NoError(t, err)

	ordered := orderedMigrations(fs)
	require.Len(t, ordered, 3)
	assert.Equal(t, int64(1), ordered[0].version)
	assert.Equal(t, "001_a.up.sql", filepath.Base(ordered[0].upPath))
	assert.Equal(t, int64(2), ordered[1].version)
	assert.Equal(t, "002_b.up.sql", filepath.Base(ordered[1].upPath))
	assert.Equal(t, int64(3), ordered[2].version)
	assert.Equal(t, "003_c.up.sql", filepath.Base(ordered[2].upPath))
}
