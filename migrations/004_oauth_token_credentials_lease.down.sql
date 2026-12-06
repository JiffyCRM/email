-- Rollback E27 refresh lease columns

ALTER TABLE oauth_token_credentials
    DROP CONSTRAINT oauth_token_credentials_lease_consistency;

ALTER TABLE oauth_token_credentials
    DROP COLUMN refresh_lease_expires_at,
    DROP COLUMN refresh_lease_token;
