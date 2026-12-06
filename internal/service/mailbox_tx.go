// Package service provides transaction-aware mailbox registration for E25.
// RegisterMailboxTx is a new method on pgxMailboxStore that accepts a caller-
// supplied pgx.Tx, enabling atomic mailbox registration within E25's shared
// transaction lifecycle.
//
// E26's StoreEncryptedTokensTx and E25's ValidateAndConsumeState participate
// in the same transaction. E25's service layer owns commit/rollback; none of
// these methods commit or roll back the transaction themselves.
package service

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// registerMailboxTxQuery is the conflict-safe INSERT executed within a
// caller-supplied pgx.Tx. On conflict on (organization_id, provider,
// provider_account_id), the no-op assignment mailbox_id = mailbox_id resolves
// concurrent flows to the same canonical mailbox_id without changing any
// business column. RETURNING mailbox_id returns the new row's id on insert
// and the existing row's id on conflict.
const registerMailboxTxQuery = `
	INSERT INTO connected_mailboxes (
		organization_id,
		provider,
		provider_account_id,
		email_address_hash
	)
	VALUES ($1, $2, $3, $4)
	ON CONFLICT (organization_id, provider, provider_account_id)
	DO UPDATE SET mailbox_id = connected_mailboxes.mailbox_id
	RETURNING mailbox_id
`

// RegisterMailboxTx inserts a mailbox row within the supplied pgx.Tx. It never
// commits or rolls back the transaction; the caller (E25 service layer) owns
// the transaction lifecycle.
//
// Returns ErrMailboxAlreadyExists on unique constraint violation
// (organization_id, provider, provider_account_id).
func (s *pgxMailboxStore) RegisterMailboxTx(
	ctx context.Context,
	tx pgx.Tx,
	organizationID uuid.UUID,
	provider, providerAccountID string,
	emailAddressHash []byte,
) (*Mailbox, error) {
	var mailboxID uuid.UUID
	err := tx.QueryRow(ctx, registerMailboxTxQuery,
		organizationID, provider, providerAccountID, emailAddressHash).
		Scan(&mailboxID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrMailboxAlreadyExists
		}
		return nil, err
	}
	return &Mailbox{
		MailboxID:         mailboxID,
		OrganizationID:    organizationID,
		Provider:          provider,
		ProviderAccountID: providerAccountID,
		EmailAddressHash:  emailAddressHash,
		Status:            "connected",
	}, nil
}
