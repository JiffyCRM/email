-- OAuth authorization states for E25 Gmail OAuth flow
-- Non-consuming state storage with single-use atomic consumption
-- No raw state values stored; only SHA-256(raw_state) is persisted
-- Nonce hash is SHA-256 over decoded nonce bytes from per-flow cookie

CREATE TABLE oauth_auth_states (
    state_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    state_hash        BYTEA NOT NULL UNIQUE,
    flow_id           TEXT NOT NULL,
    nonce_hash        BYTEA NOT NULL,
    user_id           UUID NOT NULL,
    organization_id   UUID NOT NULL,
    provider          TEXT NOT NULL,
    redirect_uri      TEXT NOT NULL,
    consumed          BOOLEAN NOT NULL DEFAULT false,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    CONSTRAINT oauth_auth_states_state_hash_len CHECK (octet_length(state_hash) = 32),
    CONSTRAINT oauth_auth_states_nonce_hash_len CHECK (octet_length(nonce_hash) = 32)
);

CREATE INDEX oauth_auth_states_state_hash_idx ON oauth_auth_states(state_hash);
CREATE INDEX oauth_auth_states_flow_id_idx ON oauth_auth_states(flow_id);
CREATE INDEX oauth_auth_states_org_consumed_expires_idx
    ON oauth_auth_states(organization_id, consumed, expires_at);

COMMENT ON TABLE oauth_auth_states IS 'OAuth authorization states for Gmail mailbox connection flow. Single-use, non-consuming lookup with atomic consumption.';
COMMENT ON COLUMN oauth_auth_states.state_hash IS 'SHA-256 of raw state value. Never raw state.';
COMMENT ON COLUMN oauth_auth_states.flow_id IS 'Public random identifier for per-flow correlation. Not authorization proof.';
COMMENT ON COLUMN oauth_auth_states.nonce_hash IS 'SHA-256 over decoded nonce bytes from per-flow cookie. 32 bytes.';
COMMENT ON COLUMN oauth_auth_states.user_id IS 'Authenticated internal user ID from x-user-id context.';
COMMENT ON COLUMN oauth_auth_states.organization_id IS 'Owning organization for email.mailbox.manage permission scoping.';
COMMENT ON COLUMN oauth_auth_states.provider IS 'Email provider name (e.g., "gmail").';
COMMENT ON COLUMN oauth_auth_states.redirect_uri IS 'Configured Gmail OAuth redirect URI. Used for both AuthURL and ExchangeCode.';
COMMENT ON COLUMN oauth_auth_states.consumed IS 'Single-use flag. Set to true atomically during callback processing.';
COMMENT ON COLUMN oauth_auth_states.created_at IS 'Row creation timestamp.';
COMMENT ON COLUMN oauth_auth_states.expires_at IS 'State expiry timestamp. Expired states are rejected during consumption.';
