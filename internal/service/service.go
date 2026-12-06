// Package service provides Email business logic with membership-based
// authorization and OAuth orchestration for E25 Gmail mailbox connection.
//
// Service owns the complete pgx.Tx transaction lifecycle for E25's shared
// transaction contract: state consumption, mailbox registration, and token
// persistence commit or roll back together.
//
// OAuth state persistence is handled by internal/oauth (oauthStore).
// Encrypted token persistence is handled by E26 (TokenStore interface).
// Gmail OAuth provider integration is handled by internal/provider.
package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/auth"
	"github.com/JiffyCRM/email/internal/oauth"
	"github.com/JiffyCRM/email/internal/permission"
	"github.com/JiffyCRM/email/internal/provider"
)

// PermissionChecker is the membership authorization interface, injected so the
// service layer is testable without a live membership service. The existing
// email/internal/permission.Client satisfies this interface.
type PermissionChecker interface {
	CheckPermission(ctx context.Context, organizationID, internalID uuid.UUID, code string) (bool, error)
}

// TokenStore is the exported interface for E26's encrypted token persistence.
// E26's *tokenStore satisfies this interface through its exported constructor
// NewTokenStore; the concrete type remains private to internal/oauth.
type TokenStore interface {
	StoreEncryptedTokensTx(
		ctx context.Context,
		tx pgx.Tx,
		mailboxID uuid.UUID,
		accessToken string,
		refreshToken string,
		expiry time.Time,
		scopes []string,
		tokenType string,
	) error
	RetrieveEncryptedTokensTx(
		ctx context.Context,
		tx pgx.Tx,
		mailboxID uuid.UUID,
	) (*oauth.TokenCredential, error)
}

// Service provides Email business logic with membership-based authorization
// and OAuth orchestration.
type Service struct {
	permClient        PermissionChecker
	mailboxStore      MailboxStore
	oauthStore        oauth.OAuthStore
	tokenStore        TokenStore
	beginTx           func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
	logger            *slog.Logger
	redirectURI       string
	gmailClientID     string
	gmailClientSecret string
	scopes            []string
	hmacKey           []byte
	gmailProvider     provider.OAuthProvider
}

// New creates a Service wired to the given dependencies. All store
// implementations are injected so the service layer is testable without a live
// database or external provider. The beginTx function is used to start a
// database transaction; in production this wraps pgxpool.Pool.BeginTx.
func New(
	permClient PermissionChecker,
	mailboxStore MailboxStore,
	oauthStore oauth.OAuthStore,
	tokenStore TokenStore,
	beginTx func(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error),
	redirectURI string,
	gmailClientID string,
	gmailClientSecret string,
	scopes []string,
	hmacKey []byte,
	gmailProvider provider.OAuthProvider,
	logger *slog.Logger,
) *Service {
	return &Service{
		permClient:        permClient,
		mailboxStore:      mailboxStore,
		oauthStore:        oauthStore,
		tokenStore:        tokenStore,
		beginTx:           beginTx,
		logger:            logger,
		redirectURI:       redirectURI,
		gmailClientID:     gmailClientID,
		gmailClientSecret: gmailClientSecret,
		scopes:            scopes,
		hmacKey:           hmacKey,
		gmailProvider:     gmailProvider,
	}
}

// currentUserID extracts the authenticated internal user ID from the context.
// Returns Unauthenticated when no valid x-user-id is present.
func currentUserID(ctx context.Context) (uuid.UUID, error) {
	userID, ok := auth.UserIDFromContext(ctx)
	if !ok {
		return uuid.Nil, status.Error(codes.Unauthenticated, "x-user-id metadata is required")
	}
	return userID, nil
}

// validateOrganizationID ensures the organization ID is a valid, non-zero UUID.
// It is called before any authorization or data access to guarantee that
// every operation is explicitly scoped to a real organization. There is no
// implicit default organization and no global fallback.
func validateOrganizationID(orgID uuid.UUID) error {
	if orgID == uuid.Nil {
		return status.Error(codes.InvalidArgument, "organization_id is required")
	}
	return nil
}

// authorize validates the organization ID, then checks whether the given user
// holds the required permission code within the organization. It fails closed:
// any Membership RPC error or a denied result returns an error, never allowing
// access by default. Organization membership and active status are validated
// by Membership's own authorize (via CheckPermission), so authentication alone
// never proves organization membership.
func (s *Service) authorize(ctx context.Context, organizationID, userID uuid.UUID, code string) error {
	if err := validateOrganizationID(organizationID); err != nil {
		return err
	}
	allowed, err := s.permClient.CheckPermission(ctx, organizationID, userID, code)
	if err != nil {
		return status.Error(codes.Internal, "permission check failed")
	}
	if !allowed {
		return status.Errorf(codes.PermissionDenied, "missing permission %q", code)
	}
	return nil
}

// CreateAuthResult contains the result of CreateAuthRequest.
type CreateAuthResult struct {
	AuthURL   string // Google authorization URL with state appended
	StateHash []byte // SHA-256(raw_state), stored for later validation
	FlowID    string // canonical unpadded Base64URL flow identifier
	ExpiresAt time.Time
}

// CreateAuthRequest initiates a Gmail OAuth authorization flow.
//
// The redirect URI is read from Email Service configuration (GMAIL_OAUTH_REDIRECT_URI),
// not supplied by the caller. The same configured URI is used for both AuthURL
// and ExchangeCode.
//
// Steps:
//  1. Authenticate user via x-user-id context
//  2. Validate organization ID and email.mailbox.manage permission
//  3. Generate cryptographically random flow_id and state entropy
//  4. Construct raw_state = flow_id + "." + base64url(entropy)
//  5. Compute state_hash = SHA-256(raw_state)
//  6. Persist state record via StoreAuthRequest inside a transaction
//  7. Build Google AuthURL with configured redirect URI and scopes
//  8. Append state to auth URL and return
func (s *Service) CreateAuthRequest(
	ctx context.Context,
	organizationID uuid.UUID,
	nonceHash []byte,
) (*CreateAuthResult, error) {
	// 1. Authenticate user
	userID, err := currentUserID(ctx)
	if err != nil {
		return nil, err
	}

	// 2. Validate organization ID
	if err := validateOrganizationID(organizationID); err != nil {
		return nil, err
	}

	// 3. Check email.mailbox.manage permission (outside transaction)
	if err := s.authorize(ctx, organizationID, userID, permission.EmailMailboxManage); err != nil {
		return nil, err
	}

	// 4. Validate nonce_hash is exactly 32 bytes
	if len(nonceHash) != 32 {
		return nil, status.Error(codes.InvalidArgument, "nonce_hash must be exactly 32 bytes")
	}

	// 5. Generate cryptographically random flow_id (≥16 bytes → unpadded Base64URL)
	flowIDBytes := make([]byte, 16)
	if _, err := rand.Read(flowIDBytes); err != nil {
		return nil, status.Error(codes.Internal, "failed to generate flow_id")
	}
	flowID := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(flowIDBytes)

	// 6. Generate cryptographically random state entropy (≥32 bytes → base64url)
	entropyBytes := make([]byte, 32)
	if _, err := rand.Read(entropyBytes); err != nil {
		return nil, status.Error(codes.Internal, "failed to generate state entropy")
	}
	entropy := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(entropyBytes)

	// 7. Construct raw_state = flow_id + "." + base64url(entropy)
	rawState := flowID + "." + entropy

	// 8. Compute state_hash = SHA-256(raw_state)
	stateHash := sha256.Sum256([]byte(rawState))

	// 9. Set expiry (10 minutes from now)
	expiresAt := time.Now().Add(10 * time.Minute)

	// 10. Begin transaction for state persistence
	tx, err := s.beginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("begin transaction: %v", err))
	}
	defer tx.Rollback(ctx) // rollback if not committed

	// 11. Store auth request state inside transaction
	if err := s.oauthStore.StoreAuthRequest(
		ctx,
		tx,
		userID,
		organizationID,
		flowID,
		nonceHash,
		stateHash[:],
		s.redirectURI,
		expiresAt,
	); err != nil {
		return nil, err
	}

	// 12. Build Google AuthURL using configured redirect URI
	authURL, err := s.gmailProvider.AuthURL(s.redirectURI, s.scopes)
	if err != nil {
		return nil, err
	}

	// 13. Append state to auth URL (E25 Option A)
	u, err := addStateParam(authURL, string(stateHash[:]))
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("append state: %v", err))
	}

	// 14. Commit transaction
	if err := tx.Commit(ctx); err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("commit transaction: %v", err))
	}

	return &CreateAuthResult{
		AuthURL:   u,
		StateHash: stateHash[:],
		FlowID:    flowID,
		ExpiresAt: expiresAt,
	}, nil
}

// CompleteAuthResult contains the result of CompleteAuth.
type CompleteAuthResult struct {
	MailboxID         uuid.UUID
	Provider          string
	ProviderAccountID string
	EmailAddressHash  []byte // HMAC-SHA256 digest (32 bytes), never plaintext
	ConnectedAt       time.Time
}

// CompleteAuth orchestrates the OAuth callback completion.
//
// All context is derived from:
//   - ctx: x-user-id metadata (authenticated user ID)
//   - state: contains flow_id and state_hash (persisted, not caller-trusted)
//   - nonceHash: SHA-256 over decoded nonce bytes from per-flow cookie
//   - code/outcomeType: callback parameters
//
// userID comes from x-user-id (authenticated context).
// organizationID and provider come from the OAuth state record (persisted data).
// Neither is accepted as a caller parameter.
//
// Steps for success outcome:
//  1. Authenticate user via x-user-id context (outside transaction)
//  2. Non-consuming LookupState outside transaction (outside transaction)
//  3. Validate preliminary state data (outside transaction)
//  4. Revalidate email.mailbox.manage permission (outside transaction)
//  5. Exchange authorization code with Google (outside transaction)
//  6. Retrieve Google UserInfo (outside transaction)
//  7. Begin pgx transaction
//  8. Lock and validate/consume OAuth state inside transaction
//  9. Register or resolve canonical mailbox ID via RegisterMailboxTx
//  10. Persist encrypted tokens via E26 StoreEncryptedTokensTx
//  11. Commit
//  12. Return success only after commit
//
// Steps for access_denied/error outcomes:
//   - No authorization-code exchange
//   - Consume valid state in a short transaction
//   - Do not create mailbox or token credentials
//   - Commit consumed state
func (s *Service) CompleteAuth(
	ctx context.Context,
	state []byte,
	nonceHash []byte,
	code string,
	outcomeType string,
) (*CompleteAuthResult, error) {
	// 1. Authenticate user via x-user-id context (outside transaction)
	userID, err := currentUserID(ctx)
	if err != nil {
		return nil, err
	}

	// 2. Validate nonce_hash is exactly 32 bytes
	if len(nonceHash) != 32 {
		return nil, status.Error(codes.InvalidArgument, "nonce_hash must be exactly 32 bytes")
	}

	// 3. Parse state to extract flow_id and compute state_hash
	// state = raw_state = flow_id + "." + base64url(entropy)
	rawState := string(state)
	stateHash := sha256.Sum256([]byte(rawState))

	parts := strings.Split(rawState, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, status.Error(codes.InvalidArgument, "invalid state format")
	}
	flowID := parts[0]

	// 4. Non-consuming LookupState outside transaction (no tx, no lock)
	candidate, err := s.oauthStore.LookupState(ctx, stateHash[:], flowID)
	if err != nil {
		return nil, err
	}

	// 5. Validate preliminary state data
	if candidate.Consumed {
		return nil, status.Error(codes.InvalidArgument, "state already consumed")
	}
	if candidate.ExpiresAt.Before(time.Now()) {
		return nil, status.Error(codes.InvalidArgument, "state expired")
	}
	if candidate.UserID != userID {
		return nil, status.Error(codes.PermissionDenied, "state does not belong to authenticated user")
	}
	if candidate.Provider != "gmail" {
		return nil, status.Error(codes.InvalidArgument, "unsupported provider")
	}

	// 6. Revalidate email.mailbox.manage permission outside transaction
	if err := s.authorize(ctx, candidate.OrganizationID, userID, permission.EmailMailboxManage); err != nil {
		return nil, err
	}

	// 7. Classify outcome and handle code exchange outside transaction
	var tokenInfo *provider.TokenInfo
	var userInfo *provider.UserInfo

	switch outcomeType {
	case "success":
		if len(strings.TrimSpace(code)) == 0 {
			return nil, status.Error(codes.InvalidArgument, "success outcome requires non-empty code")
		}
		// 7a. Exchange authorization code with Google (outside transaction)
		tokenInfo, err = s.gmailProvider.ExchangeCode(ctx, code, candidate.RedirectURI)
		if err != nil {
			return nil, err
		}
		// 7b. Retrieve Google UserInfo (outside transaction)
		userInfo, err = s.gmailProvider.UserInfo(ctx, tokenInfo.AccessToken)
		if err != nil {
			return nil, err
		}

	case "access_denied", "error":
		// No code exchange for non-success outcomes
		if len(strings.TrimSpace(code)) != 0 {
			return nil, status.Error(codes.InvalidArgument, "non-success outcome must not include code")
		}

	default:
		return nil, status.Error(codes.InvalidArgument, "invalid outcome_type")
	}

	// 10. Begin transaction inside service layer
	tx, err := s.beginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("begin transaction: %v", err))
	}
	defer tx.Rollback(ctx) // rollback if not committed
	consumedState, err := s.oauthStore.ValidateAndConsumeState(
		ctx,
		tx,
		stateHash[:],
		flowID,
		nonceHash,
		userID,
		candidate.OrganizationID,
		candidate.Provider,
	)
	if err != nil {
		return nil, err
	}
	if consumedState == nil {
		return nil, status.Error(codes.InvalidArgument, "state consumption failed: state not found or already consumed")
	}

	// 10. For success: RegisterMailboxTx + StoreEncryptedTokensTx inside transaction
	var mailboxID uuid.UUID
	if outcomeType == "success" {
		if userInfo == nil {
			return nil, status.Error(codes.Internal, "user info is required for success outcome")
		}
		// Compute email address HMAC-SHA256 hash (32 bytes)
		emailHash := computeEmailHMAC(s.hmacKey, userInfo.Email)

		// 10a. Register or resolve canonical mailbox ID
		mailbox, err := s.mailboxStore.RegisterMailboxTx(
			ctx,
			tx,
			candidate.OrganizationID,
			candidate.Provider,
			userInfo.ProviderAccountID,
			emailHash,
		)
		if err != nil {
			return nil, err
		}
		mailboxID = mailbox.MailboxID

		// 10b. Persist encrypted tokens via E26 StoreEncryptedTokensTx
		if err := s.tokenStore.StoreEncryptedTokensTx(
			ctx,
			tx,
			mailboxID,
			tokenInfo.AccessToken,
			tokenInfo.RefreshToken,
			tokenInfo.Expiry,
			s.scopes,
			tokenInfo.TokenType,
		); err != nil {
			return nil, err
		}
	}

	// 11. Commit transaction
	if err := tx.Commit(ctx); err != nil {
		return nil, status.Error(codes.Internal, fmt.Sprintf("commit transaction: %v", err))
	}

	// 12. Return success only after commit
	var providerAccountID string
	var emailAddressHash []byte
	if outcomeType == "success" && userInfo != nil {
		providerAccountID = userInfo.ProviderAccountID
		emailAddressHash = computeEmailHMAC(s.hmacKey, userInfo.Email)
	}
	return &CompleteAuthResult{
		MailboxID:         mailboxID,
		Provider:          candidate.Provider,
		ProviderAccountID: providerAccountID,
		EmailAddressHash:  emailAddressHash,
		ConnectedAt:       time.Now(),
	}, nil
}

// computeEmailHMAC computes HMAC-SHA256 of the normalized email address using
// the service's HMAC key. Returns exactly 32 bytes.
func computeEmailHMAC(key []byte, email string) []byte {
	normalized := strings.ToLower(strings.TrimSpace(email))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(normalized))
	return mac.Sum(nil)
}

// addStateParam appends the state parameter to an authorization URL using
// proper URL parsing. If the URL already contains a state parameter, an error
// is returned (defensive check against conflicting state).
func addStateParam(authURL, state string) (string, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return "", fmt.Errorf("parse auth URL: %w", err)
	}
	q := u.Query()
	if q.Get("state") != "" {
		return "", fmt.Errorf("auth URL already contains state parameter")
	}
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
