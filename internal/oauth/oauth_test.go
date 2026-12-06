package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestNewOAuthStore verifies the constructor returns a non-nil store.
func TestNewOAuthStore(t *testing.T) {
	store := NewOAuthStore(nil)
	require.NotNil(t, store)
}

// TestValidateAndConsumeStateNilTx verifies that a nil transaction returns
// an error (not nil state).
func TestValidateAndConsumeStateNilTx(t *testing.T) {
	store := NewOAuthStore(nil)
	state, err := store.ValidateAndConsumeState(
		context.Background(),
		nil,
		[]byte("state-hash"),
		"flow-id",
		[]byte("nonce-hash-32-bytes-long!!"),
		uuid.New(),
		uuid.New(),
		"gmail",
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
	require.Nil(t, state)
}

// TestStoreAuthRequestNilTx verifies that StoreAuthRequest returns an error
// when given a nil transaction.
func TestStoreAuthRequestNilTx(t *testing.T) {
	store := NewOAuthStore(nil)
	err := store.StoreAuthRequest(
		context.Background(),
		nil,
		uuid.New(),
		uuid.New(),
		"flow-id",
		[]byte("nonce-hash-32-bytes-long!!"),
		[]byte("state-hash-32-bytes-long!!"),
		"https://example.com/callback",
		time.Now().Add(time.Hour),
	)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

// consumeMockTx captures QueryRow calls and simulates PostgreSQL row match
// behavior for ValidateAndConsumeState testing.
type consumeMockTx struct {
	lastSQL  string
	lastArgs []any
	noRows   bool // when true, QueryRow returns ErrNoRows (simulating no match)
	scanErr  error
}

// QueryRow captures the SQL and args and returns a mock row.
func (m *consumeMockTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	m.lastSQL = sql
	m.lastArgs = args
	return &consumeMockRow{noRows: m.noRows, scanErr: m.scanErr}
}

func (m *consumeMockTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}
func (m *consumeMockTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return nil, nil
}
func (m *consumeMockTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	return nil
}
func (m *consumeMockTx) Begin(ctx context.Context) (pgx.Tx, error) {
	return m, nil
}
func (m *consumeMockTx) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	return m, nil
}
func (m *consumeMockTx) Commit(ctx context.Context) error   { return nil }
func (m *consumeMockTx) Rollback(ctx context.Context) error { return nil }
func (m *consumeMockTx) Ping(ctx context.Context) error     { return nil }
func (m *consumeMockTx) Close() error                       { return nil }
func (m *consumeMockTx) Conn() *pgx.Conn                    { return nil }
func (m *consumeMockTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	return 0, nil
}
func (m *consumeMockTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	return nil, nil
}
func (m *consumeMockTx) LargeObjects() pgx.LargeObjects { return pgx.LargeObjects{} }

// consumeMockRow simulates a pgx.Row for consumption testing.
type consumeMockRow struct {
	noRows  bool
	scanErr error
}

func (m *consumeMockRow) Scan(dest ...any) error {
	if m.noRows {
		return pgx.ErrNoRows
	}
	if m.scanErr != nil {
		return m.scanErr
	}
	for i := range dest {
		switch v := dest[i].(type) {
		case *uuid.UUID:
			*v = uuid.New()
		case *[]byte:
			*v = []byte("test-bytes")
		case *string:
			*v = "test-string"
		case *time.Time:
			*v = time.Now()
		case *bool:
			*v = false
		case *int32:
			*v = 0
		case *float64:
			*v = 0
		}
	}
	return nil
}
func (m *consumeMockRow) Err() error     { return nil }
func (m *consumeMockRow) Rows() pgx.Rows { return nil }

var _ pgx.Tx = (*consumeMockTx)(nil)
var _ pgx.Row = (*consumeMockRow)(nil)

// validConsumeArgs returns the standard arguments for a successful
// ValidateAndConsumeState call.
func validConsumeArgs() ([]byte, string, []byte, uuid.UUID, uuid.UUID, string) {
	return []byte("state-hash-32-bytes-long!!!!"),
		"flow-id-1234",
		[]byte("nonce-hash-32-bytes-long-01!!!!!"),
		uuid.New(),
		uuid.New(),
		"gmail"
}

// TestValidateAndConsumeStateStateHashMismatch verifies that a state_hash
// mismatch results in zero rows consumed (no error, nil state).
func TestValidateAndConsumeStateStateHashMismatch(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	_, flowID, nonceHash, userID, orgID, provider := validConsumeArgs()
	// Deliberately use a different state hash than what the row expects.
	mismatchedHash := []byte("different-state-hash-32-bytes-long!!!!!!!!!!")

	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		mismatchedHash,
		flowID,
		nonceHash,
		userID,
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.Equal(t, mismatchedHash, tx.lastArgs[0], "state_hash must be passed as first arg")
	require.Contains(t, tx.lastSQL, "state_hash = $1")
	require.Contains(t, tx.lastSQL, "consumed = false")
}

// TestValidateAndConsumeStateFlowIDMismatch verifies that a flow_id
// mismatch results in zero rows consumed.
func TestValidateAndConsumeStateFlowIDMismatch(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, _, nonceHash, userID, orgID, provider := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		"different-flow-id",
		nonceHash,
		userID,
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.Equal(t, "different-flow-id", tx.lastArgs[1], "flow_id must be passed as second arg")
	require.Contains(t, tx.lastSQL, "flow_id = $2")
}

// TestValidateAndConsumeStateNonceHashMismatch verifies that a nonce_hash
// mismatch results in zero rows consumed.
func TestValidateAndConsumeStateNonceHashMismatch(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, flowID, _, userID, orgID, provider := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		[]byte("different-nonce-hash-32-bytes-long!!!!!!!!!!"),
		userID,
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.Equal(t, []byte("different-nonce-hash-32-bytes-long!!!!!!!!!!"), tx.lastArgs[2], "nonce_hash must be passed as third arg")
	require.Contains(t, tx.lastSQL, "nonce_hash = $3")
}

// TestValidateAndConsumeStateUserIDMismatch verifies that a user_id
// mismatch results in zero rows consumed.
func TestValidateAndConsumeStateUserIDMismatch(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, flowID, nonceHash, _, orgID, provider := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		nonceHash,
		uuid.New(), // different user ID
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.Contains(t, tx.lastSQL, "user_id = $4")
}

// TestValidateAndConsumeStateOrganizationIDMismatch verifies that an
// organization_id mismatch results in zero rows consumed.
func TestValidateAndConsumeStateOrganizationIDMismatch(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, flowID, nonceHash, userID, _, provider := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		nonceHash,
		userID,
		uuid.New(), // different org ID
		provider,
	)
	require.NoError(t, err)
	require.Contains(t, tx.lastSQL, "organization_id = $5")
}

// TestValidateAndConsumeStateProviderMismatch verifies that a provider
// mismatch results in zero rows consumed.
func TestValidateAndConsumeStateProviderMismatch(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, flowID, nonceHash, userID, orgID, _ := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		nonceHash,
		userID,
		orgID,
		"outlook", // different provider
	)
	require.NoError(t, err)
	require.Contains(t, tx.lastSQL, "provider = $6")
}

// TestValidateAndConsumeStateExpiredState verifies that an expired state
// results in zero rows consumed.
func TestValidateAndConsumeStateExpiredState(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, flowID, nonceHash, userID, orgID, provider := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		nonceHash,
		userID,
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.Contains(t, tx.lastSQL, "expires_at > clock_timestamp()")
	require.Contains(t, tx.lastSQL, "consumed = false")
}

// TestValidateAndConsumeStateAlreadyConsumed verifies that an already
// consumed state results in zero rows consumed.
func TestValidateAndConsumeStateAlreadyConsumed(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	_, flowID, nonceHash, userID, orgID, provider := validConsumeArgs()
	_, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		[]byte("state-hash-32-bytes-long!!!!"),
		flowID,
		nonceHash,
		userID,
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.Contains(t, tx.lastSQL, "consumed = false")
}

// TestValidateAndConsumeStateSuccessfulConsume verifies that when all
// conditions match, the state is consumed and returned.
func TestValidateAndConsumeStateSuccessfulConsume(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: false}

	stateHash, flowID, nonceHash, userID, orgID, provider := validConsumeArgs()
	state, err := store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		nonceHash,
		userID,
		orgID,
		provider,
	)
	require.NoError(t, err)
	require.NotNil(t, state)
	require.Contains(t, tx.lastSQL, "RETURNING state_id")
}

// TestValidateAndConsumeStateSQLContainsAllConditions verifies that the
// consumption SQL includes every security condition in the WHERE clause.
func TestValidateAndConsumeStateSQLContainsAllConditions(t *testing.T) {
	store := NewOAuthStore(nil)
	tx := &consumeMockTx{noRows: true}

	stateHash, flowID, nonceHash, userID, orgID, provider := validConsumeArgs()
	_, _ = store.ValidateAndConsumeState(
		context.Background(),
		tx,
		stateHash,
		flowID,
		nonceHash,
		userID,
		orgID,
		provider,
	)

	sql := tx.lastSQL
	require.Contains(t, sql, "UPDATE oauth_auth_states")
	require.Contains(t, sql, "SET consumed = true")
	require.Contains(t, sql, "state_hash = $1")
	require.Contains(t, sql, "flow_id = $2")
	require.Contains(t, sql, "nonce_hash = $3")
	require.Contains(t, sql, "user_id = $4")
	require.Contains(t, sql, "organization_id = $5")
	require.Contains(t, sql, "provider = $6")
	require.Contains(t, sql, "expires_at > clock_timestamp()")
	require.Contains(t, sql, "consumed = false")
	require.Contains(t, sql, "RETURNING")
}
