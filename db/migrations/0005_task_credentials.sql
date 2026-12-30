-- 0005_task_credentials: encrypted per-task credential vault.
CREATE TABLE IF NOT EXISTS task_credentials (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    label        TEXT NOT NULL,
    username     TEXT NOT NULL,
    password_enc TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT '',
    notes        TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT 'operator'
                 CHECK (source IN ('operator','agent')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_credentials_task ON task_credentials(task_id, id);
DROP TRIGGER IF EXISTS trg_task_credentials_upd ON task_credentials;
CREATE TRIGGER trg_task_credentials_upd BEFORE UPDATE ON task_credentials
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
