-- 0003_budgets_and_intent_leases: durable task/intent budgets, pause-aware clocks,
-- and fenced intent claim leases (15s heartbeat / 90s TTL).
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS claim_owner TEXT;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS claim_expires_at TIMESTAMPTZ;

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS paused_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS paused_total_seconds BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS quiet_mode BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS token_budget BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS turn_budget INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS intent_token_budget BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS intent_turn_budget INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS wrapup_reserve_tokens BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS wrapup_reserve_turns INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_expnodes_lease_expiry
    ON exploration_nodes(claim_expires_at)
    WHERE kind='intent' AND state='running';
