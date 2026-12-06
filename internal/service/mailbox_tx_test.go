package service

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// registerMockTx captures QueryRow calls for RegisterMailboxTx SQL verification.
type registerMockTx struct {
	lastSQL  string
	lastArgs []any
	scanErr  error
}

func (m *registerMockTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	m.lastSQL = sql
	m.lastArgs = args
	return &registerMockRow{scanErr: m.scanErr}
}

func (m *registerMockTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}
func (m *registerMockTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, nil
}
func (m *registerMockTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	return nil
}
func (m *registerMockTx) Begin(ctx context.Context) (pgx.Tx, error) {
	return m, nil
}
func (m *registerMockTx) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	return m, nil
}
func (m *registerMockTx) Commit(ctx context.Context) error   { return nil }
func (m *registerMockTx) Rollback(ctx context.Context) error { return nil }
func (m *registerMockTx) Ping(ctx context.Context) error     { return nil }
func (m *registerMockTx) Close() error                       { return nil }
func (m *registerMockTx) Conn() *pgx.Conn                    { return nil }
func (m *registerMockTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (m *registerMockTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (m *registerMockTx) LargeObjects() pgx.LargeObjects { return pgx.LargeObjects{} }

type registerMockRow struct {
	scanErr error
}

func (m *registerMockRow) Scan(dest ...any) error {
	if m.scanErr != nil {
		return m.scanErr
	}
	for i := range dest {
		if v, ok := dest[i].(*uuid.UUID); ok {
			*v = uuid.New()
		}
	}
	return nil
}
func (m *registerMockRow) Err() error     { return nil }
func (m *registerMockRow) Rows() pgx.Rows { return nil }

var _ pgx.Tx = (*registerMockTx)(nil)
var _ pgx.Row = (*registerMockRow)(nil)

// TestRegisterMailboxTxSQLMatchesApproved verifies that RegisterMailboxTx uses
// the exact approved conflict-safe SQL: no status column, ON CONFLICT no-op
// update, RETURNING mailbox_id.
func TestRegisterMailboxTxSQLMatchesApproved(t *testing.T) {
	store := &pgxMailboxStore{}
	tx := &registerMockTx{}

	orgID := uuid.New()
	emailHash := []byte("email-hash-32-bytes-long!!!!!!!!!!!!!!!!")

	_, err := store.RegisterMailboxTx(
		context.Background(),
		tx,
		orgID,
		"gmail",
		"google-sub-123",
		emailHash,
	)
	require.NoError(t, err)

	// The SQL must match the approved conflict-safe INSERT exactly.
	require.Contains(t, tx.lastSQL, "INSERT INTO connected_mailboxes")
	require.Contains(t, tx.lastSQL, "organization_id,")
	require.Contains(t, tx.lastSQL, "provider,")
	require.Contains(t, tx.lastSQL, "provider_account_id,")
	require.Contains(t, tx.lastSQL, "email_address_hash")
	// The status column must NOT be in the INSERT column list.
	require.NotContains(t, tx.lastSQL, "status")
	// The ON CONFLICT clause must target the unique constraint.
	require.Contains(t, tx.lastSQL, "ON CONFLICT (organization_id, provider, provider_account_id)")
	// The conflict update must be a no-op assignment on mailbox_id.
	require.Contains(t, tx.lastSQL, "DO UPDATE SET mailbox_id = connected_mailboxes.mailbox_id")
	// RETURNING mailbox_id must be present.
	require.Contains(t, tx.lastSQL, "RETURNING mailbox_id")

	// Args must be exactly 4: organization_id, provider, provider_account_id, email_address_hash
	require.Len(t, tx.lastArgs, 4)
	require.Equal(t, orgID, tx.lastArgs[0])
	require.Equal(t, "gmail", tx.lastArgs[1])
	require.Equal(t, "google-sub-123", tx.lastArgs[2])
	require.Equal(t, emailHash, tx.lastArgs[3])
}

// TestRegisterMailboxTxNoStatusColumn verifies that the status column and
// hardcoded 'connected' value are not present in the SQL.
func TestRegisterMailboxTxNoStatusColumn(t *testing.T) {
	store := &pgxMailboxStore{}
	tx := &registerMockTx{}

	_, err := store.RegisterMailboxTx(
		context.Background(),
		tx,
		uuid.New(),
		"gmail",
		"sub",
		[]byte("hash-32-bytes-long!!!!!!!!!!!!!!!!!!!!"),
	)
	require.NoError(t, err)
	require.NotContains(t, tx.lastSQL, "status")
	require.NotContains(t, tx.lastSQL, "'connected'")
}

// TestRegisterMailboxTxReturnsMailboxID verifies that the mailbox ID from
// RETURNING is populated in the result.
func TestRegisterMailboxTxReturnsMailboxID(t *testing.T) {
	store := &pgxMailboxStore{}
	tx := &registerMockTx{}

	orgID := uuid.New()

	// registerMockRow.Scan already sets *v = uuid.New() for *uuid.UUID dest,
	// so MailboxID will be non-nil.

	mb, err := store.RegisterMailboxTx(
		context.Background(),
		tx,
		orgID,
		"gmail",
		"google-sub-123",
		[]byte("hash-32-bytes-long!!!!!!!!!!!!!!!!!!!!"),
	)
	require.NoError(t, err)
	require.NotNil(t, mb)
	require.NotEqual(t, uuid.Nil, mb.MailboxID)
	require.Equal(t, orgID, mb.OrganizationID)
	require.Equal(t, "gmail", mb.Provider)
	require.Equal(t, "google-sub-123", mb.ProviderAccountID)
}
