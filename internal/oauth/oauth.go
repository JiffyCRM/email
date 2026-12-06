// Package oauth implements OAuth state persistence and consumption for the
// E25 Gmail OAuth Authorization Flow. It manages the oauth_auth_states table
// with non-consuming preliminary lookups and atomic single-use state
// consumption.
//
// The oauthStore participates in E25's shared pgx.Tx transaction lifecycle:
// StoreAuthRequest and ValidateAndConsumeState accept a caller-supplied
// pgx.Tx and never commit or roll it back. E25's service layer owns the
// transaction.
//
// LookupState uses the connection pool directly (no transaction, no row lock)
// for the preliminary non-consuming lookup before the transaction begins.
//
// All plaintext state values, nonces, and sensitive material are treated as
// confidential and never logged.
package oauth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// OAuthStateCandidate holds read-only candidate state data returned by
// LookupState for preliminary validation before the consuming transaction.
type OAuthStateCandidate struct {
	StateHash      []byte
	FlowID         string
	NonceHash      []byte
	UserID         uuid.UUID
	OrganizationID uuid.UUID
	Provider       string
	RedirectURI    string
	ExpiresAt      time.Time
	Consumed       bool
}

// OAuthState represents a consumed OAuth state record returned by
// ValidateAndConsumeState after successful atomic consumption.
type OAuthState struct {
	StateID        uuid.UUID
	StateHash      []byte
	FlowID         string
	NonceHash      []byte
	UserID         uuid.UUID
	OrganizationID uuid.UUID
	Provider       string
	RedirectURI    string
	ExpiresAt      time.Time
}

// OAuthStore is the exported interface for OAuth state persistence and
// consumption. It is implemented by *oauthStore in this package and consumed
// by internal/service.
type OAuthStore interface {
	// LookupState performs a non-consuming read of the OAuth state record
	// outside any database transaction. No row lock is acquired. The returned
	// redirect_uri is the trusted stored value, not caller-supplied.
	LookupState(ctx context.Context, stateHash []byte, flowID string) (*OAuthStateCandidate, error)

	// ValidateAndConsumeState atomically validates and consumes an OAuth state
	// record inside the caller-supplied pgx.Tx. It never commits or rolls
	// back the transaction. The atomic UPDATE returns zero rows (and no error)
	// when any validation condition fails, preventing replay and tampering.
	ValidateAndConsumeState(
		ctx context.Context,
		tx pgx.Tx,
		stateHash []byte,
		flowID string,
		nonceHash []byte,
		userID uuid.UUID,
		organizationID uuid.UUID,
		provider string,
	) (*OAuthState, error)

	// StoreAuthRequest persists a new OAuth state record inside the
	// caller-supplied pgx.Tx. It never commits or rolls back the transaction.
	StoreAuthRequest(
		ctx context.Context,
		tx pgx.Tx,
		userID uuid.UUID,
		organizationID uuid.UUID,
		flowID string,
		nonceHash []byte,
		stateHash []byte,
		redirectURI string,
		expiresAt time.Time,
	) error
}

// oauthStore persists and retrieves OAuth authorization states using pgx.
type oauthStore struct {
	pool *pgxpool.Pool
}

// NewOAuthStore creates an oauthStore backed by the given connection pool.
func NewOAuthStore(pool *pgxpool.Pool) *oauthStore {
	return &oauthStore{pool: pool}
}

// LookupState performs a non-consuming read of the OAuth state record using
// the connection pool directly. No transaction and no row lock are acquired.
// The result is used for preliminary validation only; final authoritative
// validation and consumption occur inside ValidateAndConsumeState.
func (s *oauthStore) LookupState(
	ctx context.Context,
	stateHash []byte,
	flowID string,
) (*OAuthStateCandidate, error) {
	var candidate OAuthStateCandidate
	err := s.pool.QueryRow(ctx,
		`SELECT state_hash, flow_id, nonce_hash, user_id, organization_id,
			 provider, redirect_uri, expires_at, consumed
		  FROM oauth_auth_states
		  WHERE state_hash = $1 AND flow_id = $2`,
		stateHash, flowID,
	).Scan(
		&candidate.StateHash,
		&candidate.FlowID,
		&candidate.NonceHash,
		&candidate.UserID,
		&candidate.OrganizationID,
		&candidate.Provider,
		&candidate.RedirectURI,
		&candidate.ExpiresAt,
		&candidate.Consumed,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "oauth state not found")
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("lookup state: %v", err))
	}
	return &candidate, nil
}

// ValidateAndConsumeState atomically locks, validates, and consumes an OAuth
// state record inside the caller-supplied pgx.Tx. The atomic UPDATE returns
// zero rows when any condition fails, preventing replay and tampering without
// consuming state.
//
// Validation conditions:
//   - state_hash matches
//   - flow_id matches
//   - nonce_hash matches (compared as-is, never re-hashed)
//   - user_id matches the authenticated user
//   - organization_id matches
//   - provider matches
//   - expires_at > clock_timestamp()
//   - consumed = false (not already consumed)
//
// On success, the row is marked consumed=true and the canonical record is
// returned. On failure, zero rows are updated and no error is returned from
// the UPDATE itself (the caller checks sql.ErrNoRows).
func (s *oauthStore) ValidateAndConsumeState(
	ctx context.Context,
	tx pgx.Tx,
	stateHash []byte,
	flowID string,
	nonceHash []byte,
	userID uuid.UUID,
	organizationID uuid.UUID,
	provider string,
) (*OAuthState, error) {
	if tx == nil {
		return nil, status.Error(codes.Internal, "transaction is required")
	}

	var state OAuthState
	err := tx.QueryRow(ctx,
		`UPDATE oauth_auth_states
		  SET consumed = true
		  WHERE state_hash = $1
		    AND flow_id = $2
		    AND nonce_hash = $3
		    AND user_id = $4
		    AND organization_id = $5
		    AND provider = $6
		    AND expires_at > clock_timestamp()
		    AND consumed = false
		  RETURNING state_id, state_hash, flow_id, nonce_hash, user_id,
		            organization_id, provider, redirect_uri, expires_at`,
		stateHash, flowID, nonceHash, userID, organizationID, provider,
	).Scan(
		&state.StateID,
		&state.StateHash,
		&state.FlowID,
		&state.NonceHash,
		&state.UserID,
		&state.OrganizationID,
		&state.Provider,
		&state.RedirectURI,
		&state.ExpiresAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil // no rows consumed; not an error
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("consume state: %v", err))
	}
	return &state, nil
}

// StoreAuthRequest persists a new OAuth state record inside the
// caller-supplied pgx.Tx. The caller must ensure the state_hash is unique
// (SHA-256 of raw_state) to avoid unique constraint violations.
func (s *oauthStore) StoreAuthRequest(
	ctx context.Context,
	tx pgx.Tx,
	userID uuid.UUID,
	organizationID uuid.UUID,
	flowID string,
	nonceHash []byte,
	stateHash []byte,
	redirectURI string,
	expiresAt time.Time,
) error {
	if tx == nil {
		return status.Error(codes.Internal, "transaction is required")
	}

	_, err := tx.Exec(ctx,
		`INSERT INTO oauth_auth_states
			 (state_id, state_hash, flow_id, nonce_hash, user_id,
			  organization_id, provider, redirect_uri, expires_at)
		  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		uuid.New(), stateHash, flowID, nonceHash, userID,
		organizationID, "gmail", redirectURI, expiresAt,
	)
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("store auth request: %v", err))
	}
	return nil
}

// Ensure oauthStore implements OAuthStore at compile time.
var _ OAuthStore = (*oauthStore)(nil)

// Ensure sql.ErrNoRows is referenced for clarity in consumption checks.
var _ = sql.ErrNoRows
