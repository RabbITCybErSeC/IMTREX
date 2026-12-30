-- 0015_task_turbo_mode: per-task Turbo Mode switch for automatic routine
-- approval decisions with operator auditing and preserved hard brakes.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS turbo BOOLEAN NOT NULL DEFAULT false;
