-- 0016_coverage_ledger_and_frontier: systematic Coverage Ledger records and
-- Active SLAM / Coverage Mode frontier matrix gating task completion.
ALTER TABLE tasks
  ADD COLUMN IF NOT EXISTS task_mode TEXT NOT NULL DEFAULT 'goal'
    CHECK (task_mode IN ('goal','coverage'));

CREATE TABLE IF NOT EXISTS task_coverage (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id   BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    surface    TEXT NOT NULL,
    risk_class TEXT NOT NULL,
    status     TEXT NOT NULL
               CHECK (status IN ('examined','ruled_out','open','vulnerable','waived','out_of_scope')),
    notes      TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_task_coverage_task ON task_coverage(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_coverage_asset ON task_coverage(asset_id)
    WHERE asset_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS coverage_frontier (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id   BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    surface    TEXT NOT NULL,
    risk_area  TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT 'unauthenticated',
    status     TEXT NOT NULL DEFAULT 'open'
               CHECK (status IN ('open','in_progress','verified','vulnerable','out_of_scope','waived')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_coverage_frontier_cell
    ON coverage_frontier(task_id, asset_id, risk_area, actor);
CREATE INDEX IF NOT EXISTS idx_coverage_frontier_asset
    ON coverage_frontier(asset_id, task_id);
CREATE INDEX IF NOT EXISTS idx_coverage_frontier_task_status
    ON coverage_frontier(task_id, status);

CREATE INDEX IF NOT EXISTS idx_task_scope_icp
    ON task_scope(value)
    WHERE kind = 'icp';
