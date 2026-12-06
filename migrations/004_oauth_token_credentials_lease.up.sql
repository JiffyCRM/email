-- OAuth token credentials refresh lease (E27)
-- Adds lease columns to oauth_token_credentials for serialized token refresh.
-- Both lease columns are always NULL together or non-NULL together, enforced
-- by a named CHECK constraint.

ALTER TABLE oauth_token_credentials
    ADD COLUMN refresh_lease_token UUID,
    ADD COLUMN refresh_lease_expires_at TIMESTAMPTZ;

ALTER TABLE oauth_token_credentials
    ADD CONSTRAINT oauth_token_credentials_lease_consistency
    CHECK (
        (refresh_lease_token IS NULL AND refresh_lease_expires_at IS NULL)
        OR
        (refresh_lease_token IS NOT NULL AND refresh_lease_expires_at IS NOT NULL)
    );

COMMENT ON COLUMN oauth_token_credentials.refresh_lease_token IS 'UUID lease token held by the worker currently refreshing tokens for this mailbox. NULL when no refresh is in progress.';
COMMENT ON COLUMN oauth_token_credentials.refresh_lease_expires_at IS 'Lease expiration timestamp. NULL when no refresh is in progress.';
