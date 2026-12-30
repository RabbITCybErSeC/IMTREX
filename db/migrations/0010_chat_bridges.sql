-- 0010_chat_bridges: inbound Telegram chat bridges and one-time approval buttons.
CREATE TABLE IF NOT EXISTS chat_bridges (
    id               BIGSERIAL PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind IN ('telegram')),
    name             TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT false,
    bot_token_enc    TEXT NOT NULL,
    allowed_chat_ids TEXT[] NOT NULL DEFAULT '{}',
    allowed_user_ids TEXT[] NOT NULL DEFAULT '{}',
    share_text       BOOLEAN NOT NULL DEFAULT false,
    config_version   BIGINT NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_chat_bridges_upd ON chat_bridges;
CREATE TRIGGER trg_chat_bridges_upd BEFORE UPDATE ON chat_bridges
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS chat_bridge_approvals (
    id             BIGSERIAL PRIMARY KEY,
    bridge_id      BIGINT NOT NULL REFERENCES chat_bridges(id) ON DELETE CASCADE,
    approval_id    BIGINT NOT NULL,
    nonce_sha256   TEXT NOT NULL UNIQUE,
    config_version BIGINT NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_chat_bridge_approvals_bridge
    ON chat_bridge_approvals(bridge_id, approval_id);
