-- 0011_llm_pricing_and_context_telemetry: per-profile four-tier prices and
-- opt-in zero-content LLM context size telemetry.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS input_price_per_1m DOUBLE PRECISION;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS output_price_per_1m DOUBLE PRECISION;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS cache_read_price_per_1m DOUBLE PRECISION;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS cache_write_price_per_1m DOUBLE PRECISION;

CREATE TABLE IF NOT EXISTS llm_context (
    id                   BIGSERIAL PRIMARY KEY,
    task_id              BIGINT,
    role                 TEXT,
    model                TEXT,
    system_static_bytes  INTEGER NOT NULL DEFAULT 0,
    system_dynamic_bytes INTEGER NOT NULL DEFAULT 0,
    tools_bytes          INTEGER NOT NULL DEFAULT 0,
    messages_bytes       INTEGER NOT NULL DEFAULT 0,
    tool_result_bytes    INTEGER NOT NULL DEFAULT 0,
    last_message_bytes   INTEGER NOT NULL DEFAULT 0,
    tool_count           INTEGER NOT NULL DEFAULT 0,
    message_count        INTEGER NOT NULL DEFAULT 0,
    input_tokens         INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens    INTEGER NOT NULL DEFAULT 0,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_llm_context_created_at ON llm_context(created_at);
CREATE INDEX IF NOT EXISTS idx_llm_context_task_id ON llm_context(task_id);
