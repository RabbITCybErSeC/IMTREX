-- 0018_traffic_rewrite_rules: encrypted declarative capture-proxy rewrite rules.
CREATE TABLE IF NOT EXISTS traffic_rewrite_rules (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT false,
    priority     INT NOT NULL DEFAULT 0,
    phase        TEXT NOT NULL CHECK (phase IN ('request','response')),
    matchers_enc TEXT NOT NULL,
    actions_enc  TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_traffic_rewrite_rules_order
    ON traffic_rewrite_rules (enabled, phase, priority DESC, id);
DROP TRIGGER IF EXISTS trg_traffic_rewrite_rules_upd ON traffic_rewrite_rules;
CREATE TRIGGER trg_traffic_rewrite_rules_upd BEFORE UPDATE ON traffic_rewrite_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
