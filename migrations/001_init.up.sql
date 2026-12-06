-- Connected mailboxes
-- Owned by organization. Multiple mailboxes per organization allowed.
-- OAuth credentials are NOT stored here (E26 handles encrypted token storage).
-- Sync state is NOT stored here (E22 handles synchronization metadata).
-- Plaintext email addresses are NOT stored (HMAC-SHA256 hash only).
-- Mailbox email address is retrieved from the provider when needed
-- (subject to E25/E27 OAuth scopes and token availability).

CREATE TABLE connected_mailboxes (
    mailbox_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID NOT NULL,
    provider            TEXT NOT NULL,
    provider_account_id TEXT NOT NULL,
    email_address_hash  BYTEA NOT NULL,
    status              TEXT NOT NULL DEFAULT 'connected'
                        CHECK (status IN ('connected', 'disconnected', 'suspended', 'error')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (organization_id, provider, provider_account_id)
);

-- Standalone organization_id index is NOT created: the UNIQUE constraint
-- (organization_id, provider, provider_account_id) and the
-- (organization_id, status) index both start with organization_id, so
-- org-scoped lookups are already covered. A separate single-column index
-- would be redundant.
CREATE INDEX connected_mailboxes_org_status_idx
    ON connected_mailboxes (organization_id, status);

COMMENT ON TABLE connected_mailboxes IS 'Connected email mailboxes owned by an organization. One row per connected provider account.';

COMMENT ON COLUMN connected_mailboxes.mailbox_id IS 'Primary key, UUID.';
COMMENT ON COLUMN connected_mailboxes.organization_id IS 'Owning organization. Application-layer scoping only (no cross-DB FK to membership).';
COMMENT ON COLUMN connected_mailboxes.provider IS 'Email provider name (e.g., "gmail", "outlook").';
COMMENT ON COLUMN connected_mailboxes.provider_account_id IS 'Provider opaque account identifier (e.g., Google sub claim).';
COMMENT ON COLUMN connected_mailboxes.email_address_hash IS 'HMAC-SHA256 hash of the mailbox email address. Never plaintext.';
COMMENT ON COLUMN connected_mailboxes.status IS 'Connection lifecycle status: connected, disconnected, suspended, error.';
COMMENT ON COLUMN connected_mailboxes.created_at IS 'Row creation timestamp.';
COMMENT ON COLUMN connected_mailboxes.updated_at IS 'Row last-update timestamp.';
