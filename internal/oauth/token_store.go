// Package oauth implements encrypted OAuth token persistence for the Email
// service (E26). It provides AES-256-GCM encryption at rest for OAuth access
// and refresh tokens, with authenticated additional data (AAD) binding each
// ciphertext to its organization, mailbox, provider, and token purpose.
//
// The package participates in E25's shared pgx.Tx transaction lifecycle:
// StoreEncryptedTokensTx and RetrieveEncryptedTokensTx accept a caller-supplied
// pgx.Tx and never commit or roll it back. E25 owns the transaction.
//
// All plaintext tokens, keys, nonces, and ciphertexts are treated as sensitive:
// they are never logged or included in error messages.
package oauth

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// formatVersion is the ciphertext header format version (uint8).
	formatVersion = 1

	// keyVersion is the active encryption key version (uint8). E26 uses a
	// single active key; key rotation is future work.
	keyVersion = 1

	// nonceSize is the GCM nonce size in bytes (96 bits).
	nonceSize = 12

	// keySize is the AES-256 key size in bytes.
	keySize = 32

	// headerSize is the fixed prefix of each encrypted blob:
	// format_version(1) + key_version(1) + nonce(12).
	headerSize = 1 + 1 + nonceSize
)

// tokenPurpose values are fixed internal constants, never caller input.
const (
	purposeAccessToken  = "access_token"
	purposeRefreshToken = "refresh_token"
)

// TokenCredential holds decrypted OAuth token credentials retrieved from the
// database. Plaintext tokens exist only in memory during this struct's
// lifetime.
type TokenCredential struct {
	AccessToken   string
	RefreshToken  string
	Expiry        time.Time
	GrantedScopes []string
	TokenType     string
}

// tokenStore persists and retrieves encrypted OAuth token credentials.
type tokenStore struct {
	key []byte // 32-byte AES-256 key (never logged)
}

// NewTokenStore creates a tokenStore with the given 32-byte encryption key.
func NewTokenStore(key []byte) *tokenStore {
	return &tokenStore{key: key}
}

// encrypt seals plaintext with AES-256-GCM using a random nonce and the given
// AAD. The output is prefixed with a fixed header:
//
//	format_version(1) || key_version(1) || nonce(12) || gcm_ciphertext(plaintext + 16-byte tag)
//
// The nonce is random per encryption; the same plaintext never produces the
// same ciphertext twice.
func encrypt(plaintext []byte, aad []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, headerSize+len(ciphertext))
	out = append(out, formatVersion)
	out = append(out, keyVersion)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// decrypt opens an encrypted blob produced by encrypt. It validates the
// format version, key version, and GCM authentication tag. Any tampering,
// wrong key, wrong AAD, or corrupted ciphertext causes an error.
func decrypt(ciphertext []byte, aad []byte, key []byte) ([]byte, error) {
	if len(ciphertext) < headerSize {
		return nil, errors.New("ciphertext too short")
	}
	if ciphertext[0] != formatVersion {
		return nil, errors.New("unsupported format version")
	}
	if ciphertext[1] != keyVersion {
		return nil, errors.New("unsupported key version")
	}

	nonce := ciphertext[2 : 2+nonceSize]
	payload := ciphertext[headerSize:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nonce, payload, aad)
}

// buildAAD constructs the authenticated additional data for binding an
// encrypted token to its context. Both encryption and decryption must
// construct identical AAD; any mismatch causes decryption to fail.
//
// Layout:
//
//	format_version(1) || key_version(1) ||
//	organization_id(16) || mailbox_id(16) ||
//	provider(len-prefixed) || token_purpose(len-prefixed)
func buildAAD(orgID, mailboxID uuid.UUID, provider, tokenPurpose string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte(formatVersion)
	buf.WriteByte(keyVersion)

	orgBytes, err := orgID.MarshalBinary()
	if err != nil {
		return nil, err
	}
	buf.Write(orgBytes)

	mbBytes, err := mailboxID.MarshalBinary()
	if err != nil {
		return nil, err
	}
	buf.Write(mbBytes)

	// provider: 2-byte big-endian length + UTF-8 bytes
	providerBytes := []byte(provider)
	if len(providerBytes) > 65535 {
		return nil, errors.New("provider too long")
	}
	binary.Write(&buf, binary.BigEndian, uint16(len(providerBytes)))
	buf.Write(providerBytes)

	// token_purpose: 2-byte big-endian length + UTF-8 bytes
	purposeBytes := []byte(tokenPurpose)
	binary.Write(&buf, binary.BigEndian, uint16(len(purposeBytes)))
	buf.Write(purposeBytes)

	return buf.Bytes(), nil
}

// StoreEncryptedTokensTx encrypts and persists OAuth token credentials within
// the caller-supplied pgx.Tx. It never commits or rolls back tx.
//
// Refresh token rules:
//   - Non-empty refreshToken: encrypt and replace existing value.
//   - Empty refreshToken, existing encrypted token present: preserve unchanged.
//   - Empty refreshToken, no existing encrypted token: fail (tx rolled back by caller).
//
// The mailbox row is locked with SELECT ... FOR UPDATE. organization_id and
// provider are read from the connected_mailboxes record (trusted DB source,
// never caller-supplied) to construct AAD.
func (s *tokenStore) StoreEncryptedTokensTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	accessToken string,
	refreshToken string,
	expiry time.Time,
	scopes []string,
	tokenType string,
) error {
	if mailboxID == uuid.Nil {
		return status.Error(codes.InvalidArgument, "mailbox_id is required")
	}
	if strings.TrimSpace(accessToken) == "" {
		return status.Error(codes.InvalidArgument, "access_token is required")
	}
	if expiry.IsZero() {
		return status.Error(codes.InvalidArgument, "expiry is required")
	}

	// Lock the canonical mailbox row and retrieve trusted context from DB.
	var orgID uuid.UUID
	var provider string
	err := tx.QueryRow(ctx,
		`SELECT organization_id, provider
		 FROM connected_mailboxes
		 WHERE mailbox_id = $1
		 FOR UPDATE`,
		mailboxID,
	).Scan(&orgID, &provider)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return status.Error(codes.NotFound, "mailbox not found")
		}
		return status.Error(codes.Internal, fmt.Sprintf("failed to load mailbox context: %v", err))
	}

	// Encrypt access token (always replaced).
	accessAAD, err := buildAAD(orgID, mailboxID, provider, purposeAccessToken)
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("failed to build access token AAD: %v", err))
	}
	accessEncrypted, err := encrypt([]byte(accessToken), accessAAD, s.key)
	if err != nil {
		return status.Error(codes.Internal, "failed to encrypt access token")
	}

	// Handle refresh token per replace/preserve/fail rules.
	var refreshEncrypted []byte
	if strings.TrimSpace(refreshToken) != "" {
		refreshAAD, err := buildAAD(orgID, mailboxID, provider, purposeRefreshToken)
		if err != nil {
			return status.Error(codes.Internal, fmt.Sprintf("failed to build refresh token AAD: %v", err))
		}
		refreshEncrypted, err = encrypt([]byte(refreshToken), refreshAAD, s.key)
		if err != nil {
			return status.Error(codes.Internal, "failed to encrypt refresh token")
		}
	} else {
		// No new refresh token: check if one already exists.
		var existingRefresh []byte
		err := tx.QueryRow(ctx,
			`SELECT refresh_token_encrypted
			 FROM oauth_token_credentials
			 WHERE mailbox_id = $1`,
			mailboxID,
		).Scan(&existingRefresh)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return status.Error(codes.Internal, "no refresh token available; connection cannot proceed")
			}
			return status.Error(codes.Internal, fmt.Sprintf("failed to check existing refresh token: %v", err))
		}
		if existingRefresh == nil {
			return status.Error(codes.Internal, "no refresh token available; connection cannot proceed")
		}
		refreshEncrypted = existingRefresh
	}

	scopesStr := strings.Join(scopes, " ")

	// Upsert credential row within the transaction.
	_, err = tx.Exec(ctx,
		`INSERT INTO oauth_token_credentials
			 (mailbox_id, access_token_encrypted, refresh_token_encrypted,
			  token_expiry, granted_scopes, token_type, updated_at)
		  VALUES ($1, $2, $3, $4, $5, $6, now())
		  ON CONFLICT (mailbox_id) DO UPDATE SET
			 access_token_encrypted = EXCLUDED.access_token_encrypted,
			 refresh_token_encrypted = EXCLUDED.refresh_token_encrypted,
			 token_expiry = EXCLUDED.token_expiry,
			 granted_scopes = EXCLUDED.granted_scopes,
			 token_type = EXCLUDED.token_type,
			 updated_at = now()`,
		mailboxID, accessEncrypted, refreshEncrypted, expiry, scopesStr, tokenType,
	)
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("failed to persist token credentials: %v", err))
	}

	return nil
}

// RetrieveEncryptedTokensTx retrieves and decrypts OAuth token credentials
// within the caller-supplied pgx.Tx. It never commits or rolls back tx.
//
// The mailbox row is locked with SELECT ... FOR UPDATE. organization_id and
// provider are read from the connected_mailboxes record (trusted DB source)
// to construct AAD for decryption.
func (s *tokenStore) RetrieveEncryptedTokensTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
) (*TokenCredential, error) {
	if mailboxID == uuid.Nil {
		return nil, status.Error(codes.InvalidArgument, "mailbox_id is required")
	}

	// Lock the canonical mailbox row and retrieve trusted context from DB.
	var orgID uuid.UUID
	var provider string
	err := tx.QueryRow(ctx,
		`SELECT organization_id, provider
		 FROM connected_mailboxes
		 WHERE mailbox_id = $1
		 FOR UPDATE`,
		mailboxID,
	).Scan(&orgID, &provider)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "mailbox not found")
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to load mailbox context: %v", err))
	}

	// Read credential row.
	var accessEncrypted, refreshEncrypted []byte
	var expiry time.Time
	var scopesStr, tokenType string
	err = tx.QueryRow(ctx,
		`SELECT access_token_encrypted, refresh_token_encrypted, token_expiry,
			 granted_scopes, token_type
		  FROM oauth_token_credentials
		  WHERE mailbox_id = $1`,
		mailboxID,
	).Scan(&accessEncrypted, &refreshEncrypted, &expiry, &scopesStr, &tokenType)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "token credentials not found")
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to read token credentials: %v", err))
	}

	// Decrypt access token.
	accessAAD, err := buildAAD(orgID, mailboxID, provider, purposeAccessToken)
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to build access token AAD: %v", err))
	}
	accessPlaintext, err := decrypt(accessEncrypted, accessAAD, s.key)
	if err != nil {
		return nil, status.Error(codes.Internal, "failed to decrypt access token")
	}

	// Decrypt refresh token (if present).
	var refreshPlaintext string
	if refreshEncrypted != nil {
		refreshAAD, err := buildAAD(orgID, mailboxID, provider, purposeRefreshToken)
		if err != nil {
			return nil, status.Error(codes.Internal, fmt.Sprintf("failed to build refresh token AAD: %v", err))
		}
		refreshPlaintextBytes, err := decrypt(refreshEncrypted, refreshAAD, s.key)
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to decrypt refresh token")
		}
		refreshPlaintext = string(refreshPlaintextBytes)
	}

	var scopes []string
	if scopesStr != "" {
		scopes = strings.Split(scopesStr, " ")
	}

	return &TokenCredential{
		AccessToken:   string(accessPlaintext),
		RefreshToken:  refreshPlaintext,
		Expiry:        expiry,
		GrantedScopes: scopes,
		TokenType:     tokenType,
	}, nil
}

// AcquireRefreshLeaseTx atomically acquires a refresh lease on the credential
// row for the given mailbox. It locks connected_mailboxes first (E26 lock
// order), then locks oauth_token_credentials and attempts to set the lease.
//
// Returns the decrypted refresh token and its expiry. Returns codes.NotFound
// if the mailbox or credential row doesn't exist. Returns codes.Aborted if an
// unexpired lease is already held by another worker.
//
// The lease token is a cryptographically random UUID generated by the caller.
// The lease duration is in seconds; expiry is computed by PostgreSQL using
// clock_timestamp().
func (s *tokenStore) AcquireRefreshLeaseTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
	leaseDurationSeconds int,
) (*TokenCredential, error) {
	// Lock connected_mailboxes first (E26 lock order).
	var orgID uuid.UUID
	var provider string
	err := tx.QueryRow(ctx,
		`SELECT organization_id, provider
		 FROM connected_mailboxes
		 WHERE mailbox_id = $1
		 FOR UPDATE`,
		mailboxID,
	).Scan(&orgID, &provider)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "mailbox not found")
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to load mailbox context: %v", err))
	}

	// Lock the credential row and read current state.
	var existingAccess []byte
	var existingRefresh []byte
	var expiry time.Time
	err = tx.QueryRow(ctx,
		`SELECT access_token_encrypted, refresh_token_encrypted, token_expiry
		 FROM oauth_token_credentials
		 WHERE mailbox_id = $1
		 FOR UPDATE`,
		mailboxID,
	).Scan(&existingAccess, &existingRefresh, &expiry)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "token credentials not found")
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to read token credentials: %v", err))
	}

	// Atomically acquire the lease. The WHERE clause ensures we only acquire
	// when no unexpired lease is held. Since we hold FOR UPDATE on the row,
	// no concurrent transaction can modify it between the SELECT and this
	// UPDATE.
	var acquiredMailboxID uuid.UUID
	err = tx.QueryRow(ctx,
		`UPDATE oauth_token_credentials
		 SET refresh_lease_token = $1,
		     refresh_lease_expires_at = clock_timestamp() + ($2 * interval '1 second')
		 WHERE mailbox_id = $3
		   AND (refresh_lease_expires_at IS NULL OR refresh_lease_expires_at <= clock_timestamp())
		 RETURNING mailbox_id`,
		leaseToken, leaseDurationSeconds, mailboxID,
	).Scan(&acquiredMailboxID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, status.Error(codes.Aborted, "refresh lease already held by another worker")
		}
		return nil, status.Error(codes.Internal, fmt.Sprintf("failed to acquire lease: %v", err))
	}

	// Decrypt access token.
	var accessPlaintext string
	if existingAccess != nil {
		accessAAD, err := buildAAD(orgID, mailboxID, provider, purposeAccessToken)
		if err != nil {
			return nil, status.Error(codes.Internal, fmt.Sprintf("failed to build access token AAD: %v", err))
		}
		accessPlaintextBytes, err := decrypt(existingAccess, accessAAD, s.key)
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to decrypt access token")
		}
		accessPlaintext = string(accessPlaintextBytes)
	}

	// Decrypt the refresh token if one exists.
	var refreshPlaintext string
	if existingRefresh != nil {
		refreshAAD, err := buildAAD(orgID, mailboxID, provider, purposeRefreshToken)
		if err != nil {
			return nil, status.Error(codes.Internal, fmt.Sprintf("failed to build refresh token AAD: %v", err))
		}
		refreshPlaintextBytes, err := decrypt(existingRefresh, refreshAAD, s.key)
		if err != nil {
			return nil, status.Error(codes.Internal, "failed to decrypt refresh token")
		}
		refreshPlaintext = string(refreshPlaintextBytes)
	}

	return &TokenCredential{
		AccessToken:  accessPlaintext,
		RefreshToken: refreshPlaintext,
		Expiry:       expiry,
	}, nil
}

// ReleaseRefreshLeaseTx conditionally releases the refresh lease on the
// credential row. The lease is only cleared if the current lease token
// matches, preventing a stale worker from clearing another worker's lease.
// Returns codes.NotFound if no credential row exists.
func (s *tokenStore) ReleaseRefreshLeaseTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
) error {
	result, err := tx.Exec(ctx,
		`UPDATE oauth_token_credentials
		 SET refresh_lease_token = NULL,
		     refresh_lease_expires_at = NULL
		 WHERE mailbox_id = $1
		   AND refresh_lease_token = $2`,
		mailboxID, leaseToken,
	)
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("failed to release lease: %v", err))
	}
	if result.RowsAffected() == 0 {
		return status.Error(codes.NotFound, "token credentials not found")
	}
	return nil
}

// StoreRefreshedTokensTx persists refreshed token credentials within the
// caller-supplied pgx.Tx. It verifies lease ownership and expiration before
// writing, preventing stale workers from overwriting newer credentials.
//
// Refresh token rules (E26):
//   - Non-empty refreshToken: encrypt and replace existing value.
//   - Empty refreshToken, existing encrypted token present: preserve unchanged.
//   - Empty refreshToken, no existing encrypted token: fail with
//     codes.FailedPrecondition (rolled back by caller).
//
// It never commits or rolls back tx.
func (s *tokenStore) StoreRefreshedTokensTx(
	ctx context.Context,
	tx pgx.Tx,
	mailboxID uuid.UUID,
	leaseToken uuid.UUID,
	accessToken string,
	refreshToken string,
	expiry time.Time,
	scopes []string,
	tokenType string,
) error {
	if mailboxID == uuid.Nil {
		return status.Error(codes.InvalidArgument, "mailbox_id is required")
	}
	if strings.TrimSpace(accessToken) == "" {
		return status.Error(codes.InvalidArgument, "access_token is required")
	}
	if expiry.IsZero() {
		return status.Error(codes.InvalidArgument, "expiry is required")
	}

	// Lock the canonical mailbox row and retrieve trusted context from DB.
	var orgID uuid.UUID
	var provider string
	err := tx.QueryRow(ctx,
		`SELECT organization_id, provider
		 FROM connected_mailboxes
		 WHERE mailbox_id = $1
		 FOR UPDATE`,
		mailboxID,
	).Scan(&orgID, &provider)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return status.Error(codes.NotFound, "mailbox not found")
		}
		return status.Error(codes.Internal, fmt.Sprintf("failed to load mailbox context: %v", err))
	}

	// Lock the credential row and verify lease ownership and expiration.
	var existingRefresh []byte
	err = tx.QueryRow(ctx,
		`SELECT refresh_token_encrypted
		 FROM oauth_token_credentials
		 WHERE mailbox_id = $1
		 FOR UPDATE`,
		mailboxID,
	).Scan(&existingRefresh)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return status.Error(codes.NotFound, "token credentials not found")
		}
		return status.Error(codes.Internal, fmt.Sprintf("failed to read token credentials: %v", err))
	}

	// Encrypt access token (always replaced).
	accessAAD, err := buildAAD(orgID, mailboxID, provider, purposeAccessToken)
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("failed to build access token AAD: %v", err))
	}
	accessEncrypted, err := encrypt([]byte(accessToken), accessAAD, s.key)
	if err != nil {
		return status.Error(codes.Internal, "failed to encrypt access token")
	}

	// Handle refresh token per E26 replace/preserve/fail rules.
	var refreshEncrypted []byte
	if strings.TrimSpace(refreshToken) != "" {
		refreshAAD, err := buildAAD(orgID, mailboxID, provider, purposeRefreshToken)
		if err != nil {
			return status.Error(codes.Internal, fmt.Sprintf("failed to build refresh token AAD: %v", err))
		}
		refreshEncrypted, err = encrypt([]byte(refreshToken), refreshAAD, s.key)
		if err != nil {
			return status.Error(codes.Internal, "failed to encrypt refresh token")
		}
	} else if existingRefresh != nil {
		// Preserve existing encrypted refresh token unchanged.
		refreshEncrypted = existingRefresh
	} else {
		// No new refresh token and none exists: fail before any update.
		return status.Error(codes.FailedPrecondition, "no refresh token available")
	}

	scopesStr := strings.Join(scopes, " ")

	// Persist credentials atomically with lease clearing. The conditional
	// UPDATE ensures only the current lease holder can write, and only while
	// the lease is unexpired.
	result, err := tx.Exec(ctx,
		`UPDATE oauth_token_credentials
		 SET access_token_encrypted = $3,
		     refresh_token_encrypted = $4,
		     token_expiry = $5,
		     granted_scopes = $6,
		     token_type = $7,
		     refresh_lease_token = NULL,
		     refresh_lease_expires_at = NULL,
		     updated_at = now()
		 WHERE mailbox_id = $1
		   AND refresh_lease_token = $2
		   AND refresh_lease_expires_at > clock_timestamp()`,
		mailboxID, leaseToken, accessEncrypted, refreshEncrypted, expiry, scopesStr, tokenType,
	)
	if err != nil {
		return status.Error(codes.Internal, fmt.Sprintf("failed to persist token credentials: %v", err))
	}
	if result.RowsAffected() == 0 {
		return status.Error(codes.Aborted, "lease expired or held by another worker")
	}

	return nil
}
