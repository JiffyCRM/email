-- OAuth token credentials (encrypted at rest)
-- Owned by organization via mailbox_id FK to connected_mailboxes.
-- OAuth credentials are stored here: access_token and refresh_token encrypted
-- with AES-256-GCM (E26). Plaintext tokens are NEVER stored.
-- Mailbox email address HMAC hash remains in connected_mailboxes (E23).
-- No refresh token here means none was ever returned by the provider (E26 rules).

CREATE TABLE oauth_token_credentials (
    credential_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mailbox_id               UUID NOT NULL REFERENCES connected_mailboxes(mailbox_id) ON DELETE CASCADE,
    access_token_encrypted   BYTEA NOT NULL,
    refresh_token_encrypted  BYTEA,  -- NULL when no refresh token has been returned
    token_expiry             TIMESTAMPTZ NOT NULL,
    granted_scopes           TEXT NOT NULL,
    token_type               TEXT NOT NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (mailbox_id)
);

-- Standalone mailbox_id index is NOT created: the UNIQUE constraint already
-- provides a unique index on mailbox_id. Additional single-column index would
-- be redundant.

COMMENT ON TABLE oauth_token_credentials IS 'Encrypted OAuth token credentials for connected mailboxes. Access and refresh tokens are encrypted at rest with AES-256-GCM. Plaintext tokens are never stored.';

COMMENT ON COLUMN oauth_token_credentials.credential_id IS 'Primary key, UUID.';
COMMENT ON COLUMN oauth_token_credentials.mailbox_id IS 'FK to connected_mailboxes(mailbox_id). One credential row per mailbox.';
COMMENT ON COLUMN oauth_token_credentials.access_token_encrypted IS 'AES-256-GCM encrypted access token. Never plaintext.';
COMMENT ON COLUMN oauth_token_credentials.refresh_token_encrypted IS 'AES-256-GCM encrypted refresh token. NULL when provider did not return a refresh token.';
COMMENT ON COLUMN oauth_token_credentials.token_expiry IS 'Access token expiry timestamp.';
COMMENT ON COLUMN oauth_token_credentials.granted_scopes IS 'Space-separated OAuth scope list granted by the provider.';
COMMENT ON COLUMN oauth_token_credentials.token_type IS 'Token type (e.g., "Bearer").';
COMMENT ON COLUMN oauth_token_credentials.created_at IS 'Row creation timestamp.';
COMMENT ON COLUMN oauth_token_credentials.updated_at IS 'Row last-update timestamp.';
