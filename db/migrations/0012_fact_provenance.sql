-- 0012_fact_provenance: facts become facts-only with a closed source enum,
-- server-set origin, anti-echo verification against recorded tool results, and
-- an explanatory verification note. Existing rows default to inferred/unverified.
ALTER TABLE exploration_nodes
  ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'inference'
    CHECK (source IN ('tool_output','traffic','inference','operator')),
  ADD COLUMN IF NOT EXISTS provenance_tool_result_id TEXT,
  ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS verification_note TEXT;

-- origin predates this migration (nullable, no default). Backfill and make the
-- server-set origin authoritative for future nodes.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS origin TEXT;
UPDATE exploration_nodes SET origin = 'worker' WHERE origin IS NULL;
ALTER TABLE exploration_nodes ALTER COLUMN origin SET DEFAULT 'worker';
ALTER TABLE exploration_nodes ALTER COLUMN origin SET NOT NULL;
