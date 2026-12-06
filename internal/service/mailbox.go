package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/permission"
)

// Mailbox represents a connected email mailbox owned by an organization.
type Mailbox struct {
	MailboxID         uuid.UUID
	OrganizationID    uuid.UUID
	Provider          string
	ProviderAccountID string
	EmailAddressHash  []byte
	Status            string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// MailboxStore persists and retrieves connected mailboxes.
type MailboxStore interface {
	ListMailboxes(ctx context.Context, organizationID uuid.UUID) ([]Mailbox, error)
	RegisterMailbox(ctx context.Context, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*Mailbox, error)
	RegisterMailboxTx(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*Mailbox, error)
	DisconnectMailbox(ctx context.Context, organizationID, mailboxID uuid.UUID) error
	GetMailboxOrganization(ctx context.Context, mailboxID uuid.UUID) (uuid.UUID, error)
	// GetMailboxByIDAndOrg returns a mailbox only when it matches both
	// mailboxID and organizationID. Returns ErrMailboxNotFound when no such
	// mailbox exists. Used for authorization-scoped mailbox access.
	GetMailboxByIDAndOrg(ctx context.Context, mailboxID, organizationID uuid.UUID) (*Mailbox, error)
}

var (
	// ErrMailboxNotFound is returned when a mailbox does not exist or does not
	// belong to the requesting organization.
	ErrMailboxNotFound = errors.New("mailbox not found")
	// ErrMailboxAlreadyExists is returned when a mailbox with the same
	// (organization_id, provider, provider_account_id) is already connected.
	ErrMailboxAlreadyExists = errors.New("mailbox already exists")
)

// pgxMailboxStore implements MailboxStore using pgx.
type pgxMailboxStore struct {
	pool *pgxpool.Pool
}

func newPGXMailboxStore(pool *pgxpool.Pool) *pgxMailboxStore {
	return &pgxMailboxStore{pool: pool}
}

// NewPGXMailboxStore creates a pgxMailboxStore backed by the given connection
// pool. Exported for dependency injection in cmd/server/main.go (E54).
func NewPGXMailboxStore(pool *pgxpool.Pool) MailboxStore {
	return newPGXMailboxStore(pool)
}

const listMailboxesQuery = `
	SELECT mailbox_id, organization_id, provider, provider_account_id,
		email_address_hash, status, created_at, updated_at
	FROM connected_mailboxes
	WHERE organization_id = $1
	ORDER BY created_at DESC, mailbox_id DESC
`

const registerMailboxQuery = `
	INSERT INTO connected_mailboxes (organization_id, provider, provider_account_id, email_address_hash, status)
	VALUES ($1, $2, $3, $4, 'connected')
	RETURNING mailbox_id, created_at, updated_at
`

const disconnectMailboxQuery = `
	UPDATE connected_mailboxes
	SET status = 'disconnected', updated_at = now()
	WHERE mailbox_id = $1 AND organization_id = $2
	RETURNING mailbox_id
`

func (s *pgxMailboxStore) ListMailboxes(ctx context.Context, organizationID uuid.UUID) ([]Mailbox, error) {
	rows, err := s.pool.Query(ctx, listMailboxesQuery, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var mailboxes []Mailbox
	for rows.Next() {
		var m Mailbox
		if err := rows.Scan(
			&m.MailboxID, &m.OrganizationID, &m.Provider, &m.ProviderAccountID,
			&m.EmailAddressHash, &m.Status, &m.CreatedAt, &m.UpdatedAt,
		); err != nil {
			return nil, err
		}
		mailboxes = append(mailboxes, m)
	}
	return mailboxes, rows.Err()
}

func (s *pgxMailboxStore) RegisterMailbox(ctx context.Context, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*Mailbox, error) {
	var m Mailbox
	err := s.pool.QueryRow(ctx, registerMailboxQuery,
		organizationID, provider, providerAccountID, emailAddressHash).
		Scan(&m.MailboxID, &m.CreatedAt, &m.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrMailboxAlreadyExists
		}
		return nil, err
	}
	m.OrganizationID = organizationID
	m.Provider = provider
	m.ProviderAccountID = providerAccountID
	m.EmailAddressHash = emailAddressHash
	m.Status = "connected"
	return &m, nil
}

func (s *pgxMailboxStore) DisconnectMailbox(ctx context.Context, organizationID, mailboxID uuid.UUID) error {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx, disconnectMailboxQuery, mailboxID, organizationID).Scan(&id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMailboxNotFound
		}
		return err
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// getMailboxOrganizationQuery returns the organization_id for a mailbox.
const getMailboxOrganizationQuery = `
	SELECT organization_id
	FROM connected_mailboxes
	WHERE mailbox_id = $1
`

func (s *pgxMailboxStore) GetMailboxOrganization(ctx context.Context, mailboxID uuid.UUID) (uuid.UUID, error) {
	var orgID uuid.UUID
	err := s.pool.QueryRow(ctx, getMailboxOrganizationQuery, mailboxID).Scan(&orgID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, ErrMailboxNotFound
		}
		return uuid.Nil, err
	}
	return orgID, nil
}

const getMailboxByIDAndOrgQuery = `
	SELECT mailbox_id, organization_id, provider, provider_account_id,
		email_address_hash, status, created_at, updated_at
	FROM connected_mailboxes
	WHERE mailbox_id = $1 AND organization_id = $2
`

func (s *pgxMailboxStore) GetMailboxByIDAndOrg(ctx context.Context, mailboxID, organizationID uuid.UUID) (*Mailbox, error) {
	var m Mailbox
	err := s.pool.QueryRow(ctx, getMailboxByIDAndOrgQuery, mailboxID, organizationID).Scan(
		&m.MailboxID, &m.OrganizationID, &m.Provider, &m.ProviderAccountID,
		&m.EmailAddressHash, &m.Status, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrMailboxNotFound
		}
		return nil, err
	}
	return &m, nil
}

// validateRegisterInputs rejects empty or invalid registration inputs.
// email_address_hash must be exactly 32 bytes (HMAC-SHA256 digest); no
// HMAC calculation or secret configuration is performed here (E26/E21 scope).
func validateRegisterInputs(provider, providerAccountID string, emailAddressHash []byte) error {
	if len(strings.TrimSpace(provider)) == 0 {
		return status.Error(codes.InvalidArgument, "provider is required")
	}
	if len(strings.TrimSpace(providerAccountID)) == 0 {
		return status.Error(codes.InvalidArgument, "provider_account_id is required")
	}
	if len(emailAddressHash) != hmacSHA256Size {
		return status.Error(codes.InvalidArgument, "email_address_hash must be a 32-byte HMAC-SHA256 digest")
	}
	return nil
}

// hmacSHA256Size is the byte length of an HMAC-SHA256 digest.
const hmacSHA256Size = 32

// ListMailboxes returns the connected mailboxes for an organization.
// Requires email.mailbox.read.
func (s *Service) ListMailboxes(ctx context.Context, organizationID uuid.UUID) ([]Mailbox, error) {
	userID, err := currentUserID(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, organizationID, userID, permission.EmailMailboxRead); err != nil {
		return nil, err
	}
	mailboxes, err := s.mailboxStore.ListMailboxes(ctx, organizationID)
	if err != nil {
		return nil, err
	}
	for i := range mailboxes {
		mailboxes[i].EmailAddressHash = nil
	}
	return mailboxes, nil
}

// RegisterMailbox registers a connected mailbox for an organization.
// Requires email.mailbox.manage. Only the email address HMAC hash is stored.
func (s *Service) RegisterMailbox(ctx context.Context, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*Mailbox, error) {
	userID, err := currentUserID(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, organizationID, userID, permission.EmailMailboxManage); err != nil {
		return nil, err
	}
	if err := validateRegisterInputs(provider, providerAccountID, emailAddressHash); err != nil {
		return nil, err
	}
	mb, err := s.mailboxStore.RegisterMailbox(ctx, organizationID, provider, providerAccountID, emailAddressHash)
	if err != nil {
		if err == ErrMailboxAlreadyExists {
			return nil, status.Error(codes.AlreadyExists, "mailbox already exists")
		}
		return nil, err
	}
	mb.EmailAddressHash = nil
	return mb, nil
}

// DisconnectMailbox marks a mailbox as disconnected. Only a mailbox matching
// both mailbox_id and organization_id is updated. Requires email.mailbox.manage.
func (s *Service) DisconnectMailbox(ctx context.Context, organizationID, mailboxID uuid.UUID) error {
	userID, err := currentUserID(ctx)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, organizationID, userID, permission.EmailMailboxManage); err != nil {
		return err
	}
	if mailboxID == uuid.Nil {
		return status.Error(codes.InvalidArgument, "mailbox_id is required")
	}
	err = s.mailboxStore.DisconnectMailbox(ctx, organizationID, mailboxID)
	if err != nil {
		if err == ErrMailboxNotFound {
			return status.Error(codes.NotFound, "mailbox not found")
		}
		return err
	}
	return nil
}
