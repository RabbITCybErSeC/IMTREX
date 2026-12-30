-- 0017_proxy_pool: encrypted proxy candidates with HMAC uniqueness and one active row.
CREATE TABLE IF NOT EXISTS proxy_pool (
    id             BIGSERIAL PRIMARY KEY,
    label          TEXT NOT NULL,
    address_enc    TEXT NOT NULL,
    address_hmac   TEXT NOT NULL UNIQUE,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    active         BOOLEAN NOT NULL DEFAULT false,
    egress_ip      TEXT,
    last_check_at  TIMESTAMPTZ,
    last_check_ok  BOOLEAN,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (NOT active OR enabled)
);
CREATE UNIQUE INDEX IF NOT EXISTS proxy_pool_single_active_idx ON proxy_pool (active) WHERE active = true;
DROP TRIGGER IF EXISTS trg_proxy_pool_upd ON proxy_pool;
CREATE TRIGGER trg_proxy_pool_upd BEFORE UPDATE ON proxy_pool
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
