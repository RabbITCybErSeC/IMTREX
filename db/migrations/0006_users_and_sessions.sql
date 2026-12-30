-- 0006_users_and_sessions: multi-user foundation with revocable JWT sessions.
CREATE TABLE IF NOT EXISTS users (
    id               BIGSERIAL PRIMARY KEY,
    username         TEXT NOT NULL,
    email            TEXT,
    password_hash    TEXT,
    source           TEXT NOT NULL DEFAULT 'local',
    break_glass      BOOLEAN NOT NULL DEFAULT false,
    disabled_at      TIMESTAMPTZ,
    password_version BIGINT NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username_lower ON users (LOWER(username));
DROP TRIGGER IF EXISTS trg_users_upd ON users;
CREATE TRIGGER trg_users_upd BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS user_identities (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider   TEXT NOT NULL,
    subject    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, subject)
);
CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities(user_id);

CREATE TABLE IF NOT EXISTS user_sessions (
    id          UUID PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    auth_method TEXT NOT NULL,
    issued_at   TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_active ON user_sessions(user_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at) WHERE revoked_at IS NULL;

-- Seed the legacy break-glass administrator with version 1; existing
-- auth.password_hash and auth.token_version settings are migrated below so
-- tokens issued before the upgrade remain valid until the next password change.
INSERT INTO users (username, source, break_glass, password_version)
SELECT 'IMTREX', 'local', true, 1
WHERE NOT EXISTS (SELECT 1 FROM users WHERE LOWER(username) = LOWER('IMTREX'));

UPDATE users
SET password_hash = (SELECT NULLIF(BTRIM(value), '') FROM settings WHERE key = 'auth.password_hash')
WHERE LOWER(username) = LOWER('IMTREX')
  AND password_hash IS NULL
  AND EXISTS (SELECT 1 FROM settings WHERE key = 'auth.password_hash' AND BTRIM(value) <> '');

UPDATE users
SET password_version = 1 + CASE
    WHEN (SELECT BTRIM(value) FROM settings WHERE key = 'auth.token_version') ~ '^[0-9]+$'
    THEN (SELECT BTRIM(value) FROM settings WHERE key = 'auth.token_version')::BIGINT
    ELSE 0
END
WHERE LOWER(username) = LOWER('IMTREX');
