-- 0009_operator_approved_scope: operator-owned egress approvals and frozen
-- company egress snapshots.
ALTER TABLE task_scope
    ADD COLUMN IF NOT EXISTS approved_by_operator BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE task_scope
    ADD COLUMN IF NOT EXISTS expanded BOOLEAN NOT NULL DEFAULT false;
UPDATE task_scope SET approved_by_operator = true WHERE source = 'manual';

ALTER TABLE company_scope
    ADD COLUMN IF NOT EXISTS approved_by_operator BOOLEAN NOT NULL DEFAULT false;
UPDATE company_scope SET approved_by_operator = true;

CREATE TABLE IF NOT EXISTS task_scope_egress (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_scope_egress_task ON task_scope_egress(task_id);

-- Every source='manual' task scope write is operator-authored, including links
-- created from db/tasks.go and db/task_assets.go.
CREATE OR REPLACE FUNCTION mark_manual_task_scope_approved() RETURNS trigger AS $$
BEGIN
    IF NEW.source = 'manual' THEN
        NEW.approved_by_operator := true;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_task_scope_manual_approval ON task_scope;
CREATE TRIGGER trg_task_scope_manual_approval
    BEFORE INSERT ON task_scope
    FOR EACH ROW EXECUTE FUNCTION mark_manual_task_scope_approved();

-- Freeze the company's operator-approved domain/IP/CIDR rules into the task
-- snapshot whenever an operator links or re-approves that company. Removing the
-- link drops the company's snapshot rows.
CREATE OR REPLACE FUNCTION sync_task_scope_company_egress() RETURNS trigger AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        IF OLD.kind = 'company' AND OLD.company_id IS NOT NULL THEN
            DELETE FROM task_scope_egress
            WHERE task_id = OLD.task_id AND company_id = OLD.company_id;
        END IF;
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        IF NEW.kind = 'company' AND NEW.company_id IS NOT NULL AND NEW.approved_by_operator THEN
            DELETE FROM task_scope_egress
            WHERE task_id = NEW.task_id AND company_id = NEW.company_id;
            INSERT INTO task_scope_egress(task_id, company_id, kind, value)
            SELECT NEW.task_id, NEW.company_id, cs.kind,
                   CASE WHEN cs.kind = 'domain' THEN cs.domain ELSE cs.net::text END
            FROM company_scope cs
            WHERE cs.company_id = NEW.company_id
              AND cs.approved_by_operator = true
              AND cs.kind IN ('domain', 'ip', 'cidr')
              AND ((cs.kind = 'domain' AND cs.domain IS NOT NULL)
                   OR (cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL))
            ORDER BY cs.id;
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_task_scope_company_egress ON task_scope;
CREATE TRIGGER trg_task_scope_company_egress
    AFTER INSERT OR UPDATE OR DELETE ON task_scope
    FOR EACH ROW EXECUTE FUNCTION sync_task_scope_company_egress();

INSERT INTO task_scope_egress(task_id, company_id, kind, value)
SELECT ts.task_id, ts.company_id, cs.kind,
       CASE WHEN cs.kind = 'domain' THEN cs.domain ELSE cs.net::text END
FROM task_scope ts
JOIN company_scope cs ON cs.company_id = ts.company_id
WHERE ts.kind = 'company'
  AND ts.company_id IS NOT NULL
  AND ts.approved_by_operator = true
  AND cs.approved_by_operator = true
  AND cs.kind IN ('domain', 'ip', 'cidr')
  AND ((cs.kind = 'domain' AND cs.domain IS NOT NULL)
       OR (cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL))
  AND NOT EXISTS (
      SELECT 1 FROM task_scope_egress existing
      WHERE existing.task_id = ts.task_id
        AND existing.company_id = ts.company_id
        AND existing.kind = cs.kind
        AND existing.value = CASE WHEN cs.kind = 'domain' THEN cs.domain ELSE cs.net::text END
  )
ORDER BY ts.id, cs.id;

-- Tasks spawned by another task inherit only fully operator-approved company
-- links from a parent that holds an operator-approved company link. Direct
-- chat/API task creation has no parent_ref and inherits nothing.
CREATE OR REPLACE FUNCTION inherit_task_approved_company_links() RETURNS trigger AS $$
BEGIN
    IF NEW.parent_ref IS NULL OR NEW.parent_ref = '' THEN
        RETURN NEW;
    END IF;
    INSERT INTO task_scope(task_id, kind, company_id, source, reason, approved_by_operator)
    SELECT NEW.id, 'company', parent_scope.company_id, 'manual',
           'inherited from parent task ' || NEW.parent_ref, true
    FROM tasks parent
    JOIN task_scope parent_scope
      ON parent_scope.task_id = parent.id
     AND parent_scope.kind = 'company'
     AND parent_scope.company_id IS NOT NULL
     AND parent_scope.approved_by_operator = true
    WHERE parent.id::text = NEW.parent_ref
      AND parent.deleted_at IS NULL
      AND EXISTS (
          SELECT 1 FROM company_scope cs
          WHERE cs.company_id = parent_scope.company_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM company_scope cs
          WHERE cs.company_id = parent_scope.company_id
            AND NOT cs.approved_by_operator
      )
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_tasks_inherit_approved_companies ON tasks;
CREATE TRIGGER trg_tasks_inherit_approved_companies
    AFTER INSERT OR UPDATE OF parent_ref ON tasks
    FOR EACH ROW EXECUTE FUNCTION inherit_task_approved_company_links();
