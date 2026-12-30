-- 0019_rsi_and_tool_rag: opt-in RSI shadow lessons and Dreamer consolidation.
-- Lessons are shadow memory: stored unpromoted/untrusted and withdrawn when the
-- supporting finding disposition is reversed.
CREATE TABLE IF NOT EXISTS lessons (
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    cue        TEXT NOT NULL DEFAULT '',
    summary    TEXT NOT NULL,
    promoted   BOOLEAN NOT NULL DEFAULT false,
    untrusted  BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_lessons_company ON lessons(company_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_lessons_task ON lessons(task_id);
CREATE INDEX IF NOT EXISTS idx_lessons_finding ON lessons(finding_id) WHERE finding_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS lesson_evidence (
    id               BIGSERIAL PRIMARY KEY,
    lesson_id        BIGINT NOT NULL REFERENCES lessons(id) ON DELETE CASCADE,
    finding_id       BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    withdrawn_at     TIMESTAMPTZ,
    withdrawn_reason TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (lesson_id, finding_id)
);

CREATE INDEX IF NOT EXISTS idx_lesson_evidence_finding
    ON lesson_evidence(finding_id) WHERE withdrawn_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_lesson_evidence_lesson
    ON lesson_evidence(lesson_id) WHERE withdrawn_at IS NULL;

DROP TRIGGER IF EXISTS trg_lessons_upd ON lessons;
CREATE TRIGGER trg_lessons_upd BEFORE UPDATE ON lessons
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Dreamer stays strictly off per task unless explicitly enabled. revision is an
-- optimistic concurrency token; daily caps bound background work per UTC day.
CREATE TABLE IF NOT EXISTS task_dreamer_settings (
    task_id           BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    enabled           BOOLEAN NOT NULL DEFAULT false,
    revision          BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    daily_attempt_cap INT NOT NULL DEFAULT 12 CHECK (daily_attempt_cap >= 0),
    daily_token_cap   BIGINT NOT NULL DEFAULT 100000 CHECK (daily_token_cap >= 0),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS task_dreamer_batches (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    status          TEXT NOT NULL DEFAULT 'completed',
    attempts        INT NOT NULL DEFAULT 1 CHECK (attempts >= 0),
    tokens_used     BIGINT NOT NULL DEFAULT 0 CHECK (tokens_used >= 0),
    examined        INT NOT NULL DEFAULT 0 CHECK (examined >= 0),
    candidate_count INT NOT NULL DEFAULT 0 CHECK (candidate_count >= 0),
    details         JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_task_dreamer_batches_task_created
    ON task_dreamer_batches(task_id, created_at DESC);

DROP TRIGGER IF EXISTS trg_task_dreamer_settings_upd ON task_dreamer_settings;
CREATE TRIGGER trg_task_dreamer_settings_upd BEFORE UPDATE ON task_dreamer_settings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
