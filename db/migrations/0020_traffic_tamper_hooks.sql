-- 0020_traffic_tamper_hooks: encrypted, versioned constrained Go tampering hooks.
CREATE TABLE IF NOT EXISTS traffic_tamper_hooks (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    phase           TEXT NOT NULL CHECK (phase IN ('request','response')),
    enabled         BOOLEAN NOT NULL DEFAULT false,
    source_enc      TEXT NOT NULL,
    current_version INT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_traffic_tamper_hooks_order
    ON traffic_tamper_hooks (enabled, phase, id);
DROP TRIGGER IF EXISTS trg_traffic_tamper_hooks_upd ON traffic_tamper_hooks;
CREATE TRIGGER trg_traffic_tamper_hooks_upd BEFORE UPDATE ON traffic_tamper_hooks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS traffic_tamper_hook_versions (
    id         BIGSERIAL PRIMARY KEY,
    hook_id    BIGINT NOT NULL REFERENCES traffic_tamper_hooks(id) ON DELETE CASCADE,
    version    INT NOT NULL,
    source_enc TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_traffic_tamper_hook_versions UNIQUE (hook_id, version)
);
CREATE INDEX IF NOT EXISTS idx_traffic_tamper_hook_versions_hook
    ON traffic_tamper_hook_versions (hook_id, version DESC);
