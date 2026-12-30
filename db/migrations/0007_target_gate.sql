-- 0007_target_gate: network target gate pins, per-task/conversation gate flags,
-- and target_gate inheritance for tasks spawned by gated callers.

CREATE TABLE IF NOT EXISTS target_pins (
    id                 BIGSERIAL PRIMARY KEY,
    scope_type         TEXT NOT NULL,
    scope_id           TEXT NOT NULL DEFAULT '',
    target_key         TEXT NOT NULL,
    host               TEXT NOT NULL,
    port               INTEGER NOT NULL DEFAULT 0,
    pinned_ips         TEXT[] NOT NULL DEFAULT '{}',
    name_only_effective BOOLEAN NOT NULL DEFAULT false,
    created_by         TEXT NOT NULL DEFAULT '',
    revoked_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_target_pins_active
    ON target_pins(scope_type, scope_id, target_key)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_target_pins_scope_host
    ON target_pins(scope_type, scope_id, host)
    WHERE revoked_at IS NULL;

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS target_gate BOOLEAN;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS target_gate_opt_out BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS target_gate BOOLEAN NOT NULL DEFAULT false;

-- Child tasks spawned from a gated parent inherit target_gate=true. Pins are
-- never copied: the child must still obtain its own operator approvals.
CREATE OR REPLACE FUNCTION inherit_task_target_gate() RETURNS trigger AS $$
BEGIN
    IF NEW.parent_ref IS NOT NULL AND NEW.parent_ref <> '' THEN
        IF EXISTS (
            SELECT 1 FROM tasks parent
            WHERE parent.id::text = NEW.parent_ref
              AND parent.deleted_at IS NULL
              AND (
                  parent.target_gate = true
                  OR (
                      parent.target_gate IS NULL
                      AND NOT parent.target_gate_opt_out
                      AND EXISTS (SELECT 1 FROM task_scope scope WHERE scope.task_id = parent.id)
                  )
              )
        ) THEN
            NEW.target_gate := true;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_tasks_inherit_target_gate ON tasks;
CREATE TRIGGER trg_tasks_inherit_target_gate
    BEFORE INSERT OR UPDATE OF parent_ref ON tasks
    FOR EACH ROW EXECUTE FUNCTION inherit_task_target_gate();
