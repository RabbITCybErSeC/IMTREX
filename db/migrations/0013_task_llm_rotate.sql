-- 0013_task_llm_rotate: per-task toggle for concurrent multi-LLM worker rotation.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS llm_rotate BOOLEAN NOT NULL DEFAULT false;
