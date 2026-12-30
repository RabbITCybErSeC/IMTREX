package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxShadowLessonCueRunes       = 500
	maxShadowLessonSummaryRunes   = 2000
	DreamerDefaultDailyAttemptCap = 12
	DreamerDefaultDailyTokenCap   = 100000
	lessonColumns                 = `l.id, COALESCE(l.company_id,0), l.task_id, COALESCE(l.finding_id,0),
       l.cue, l.summary, l.promoted, l.untrusted, l.created_at, l.updated_at`
)

// Lesson is one stored RSI shadow lesson. It stays unpromoted and untrusted
// until an operator explicitly promotes it.
type Lesson struct {
	ID        int64     `json:"id"`
	CompanyID int64     `json:"company_id,omitempty"`
	TaskID    int64     `json:"task_id"`
	FindingID int64     `json:"finding_id,omitempty"`
	Cue       string    `json:"cue"`
	Summary   string    `json:"summary"`
	Promoted  bool      `json:"promoted"`
	Untrusted bool      `json:"untrusted"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LessonEvidence ties a lesson to the finding that produced it. WithdrawnAt is
// stamped when the finding's disposition is reversed so the lesson stops surfacing.
type LessonEvidence struct {
	ID              int64      `json:"id"`
	LessonID        int64      `json:"lesson_id"`
	FindingID       int64      `json:"finding_id"`
	WithdrawnAt     *time.Time `json:"withdrawn_at,omitempty"`
	WithdrawnReason string     `json:"withdrawn_reason,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

// ShadowLessonInput is one finding-derived shadow lesson write.
type ShadowLessonInput struct {
	TaskID    int64
	FindingID int64
	CompanyID int64
	Cue       string
	Summary   string
}

// DreamerSettings is the per-task Dreamer toggle plus optimistic revision and
// daily background caps. Revision 0 and Enabled false are the defaults.
type DreamerSettings struct {
	TaskID          int64
	Enabled         bool
	Revision        int64
	DailyAttemptCap int
	DailyTokenCap   int64
}

// DreamerSettingsUpdate carries a desired Dreamer state and the revision the
// caller read before writing.
type DreamerSettingsUpdate struct {
	Enabled          bool
	DailyAttemptCap  int
	DailyTokenCap    int64
	ExpectedRevision int64
}

// DreamerBatch is one completed background consolidation record.
type DreamerBatch struct {
	ID             int64      `json:"id"`
	TaskID         int64      `json:"task_id"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	TokensUsed     int64      `json:"tokens_used"`
	Examined       int        `json:"examined"`
	CandidateCount int        `json:"candidate_count"`
	CreatedAt      time.Time  `json:"created_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
}

// DreamerBatchInput is one background consolidation batch write.
type DreamerBatchInput struct {
	TaskID         int64
	Status         string
	Attempts       int
	TokensUsed     int64
	Examined       int
	CandidateCount int
	Details        json.RawMessage
}

var (
	ErrDreamerRevisionConflict = errors.New("dreamer settings revision conflict")
	ErrDreamerSettingsInvalid  = errors.New("invalid dreamer settings")
	ErrDreamerTaskNotFound     = errors.New("dreamer task not found")
)

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func scanLesson(row interface{ Scan(...any) error }) (*Lesson, error) {
	lesson := &Lesson{}
	if err := row.Scan(
		&lesson.ID,
		&lesson.CompanyID,
		&lesson.TaskID,
		&lesson.FindingID,
		&lesson.Cue,
		&lesson.Summary,
		&lesson.Promoted,
		&lesson.Untrusted,
		&lesson.CreatedAt,
		&lesson.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return lesson, nil
}

// StoreShadowLesson persists a finding-derived shadow lesson with one evidence
// row, always unpromoted and untrusted. Extracting the same finding twice returns
// the original lesson.
func (d *DB) StoreShadowLesson(ctx context.Context, input ShadowLessonInput) (*Lesson, error) {
	if input.TaskID <= 0 {
		return nil, fmt.Errorf("shadow lesson task id must be positive")
	}
	if input.FindingID <= 0 {
		return nil, fmt.Errorf("shadow lesson finding id must be positive")
	}
	summary := strings.TrimSpace(input.Summary)
	if summary == "" {
		return nil, fmt.Errorf("shadow lesson summary must not be empty")
	}
	cue := truncateRunes(strings.TrimSpace(input.Cue), maxShadowLessonCueRunes)
	summary = truncateRunes(summary, maxShadowLessonSummaryRunes)

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	existing, err := scanLesson(tx.QueryRowContext(ctx, `
SELECT `+lessonColumns+`
FROM lesson_evidence e
JOIN lessons l ON l.id=e.lesson_id
WHERE e.finding_id=$1
ORDER BY l.id
LIMIT 1`, input.FindingID))
	if err == nil {
		if commitErr := tx.Commit(); commitErr != nil {
			return nil, commitErr
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	var companyID sql.NullInt64
	if input.CompanyID > 0 {
		companyID = sql.NullInt64{Int64: input.CompanyID, Valid: true}
	}
	var lessonID int64
	err = tx.QueryRowContext(ctx, `
INSERT INTO lessons(company_id, task_id, finding_id, cue, summary)
VALUES ($1, $2, $3, $4, $5)
RETURNING id`, companyID, input.TaskID, input.FindingID, cue, summary).Scan(&lessonID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO lesson_evidence(lesson_id, finding_id) VALUES ($1,$2)`,
		lessonID, input.FindingID); err != nil {
		return nil, err
	}
	lesson, err := scanLesson(tx.QueryRowContext(ctx,
		`SELECT `+lessonColumns+` FROM lessons l WHERE l.id=$1`, lessonID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return lesson, nil
}

// WithdrawLessonEvidenceForFinding stamps withdrawn_at on active evidence for a
// finding so retracted lessons stop surfacing.
func (d *DB) WithdrawLessonEvidenceForFinding(ctx context.Context, findingID int64, reason string) (int64, error) {
	if findingID <= 0 {
		return 0, nil
	}
	result, err := d.ExecContext(ctx, `
UPDATE lesson_evidence
SET withdrawn_at=now(), withdrawn_reason=$2
WHERE finding_id=$1 AND withdrawn_at IS NULL`, findingID, strings.TrimSpace(reason))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// ListShadowLessonsForTask returns active (not withdrawn) lessons visible to the
// task's company scope. A single-company task sees that company's lessons; a
// company-less task sees only company-less lessons; a multi-company task sees
// none.
func (d *DB) ListShadowLessonsForTask(ctx context.Context, taskID int64, limit int) ([]Lesson, error) {
	if taskID <= 0 {
		return []Lesson{}, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	var exists bool
	err := d.QueryRowContext(ctx, `SELECT true FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return []Lesson{}, nil
	}
	if err != nil {
		return nil, err
	}

	companyRows, err := d.QueryContext(ctx, `
SELECT DISTINCT company_id
FROM task_scope
WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL
ORDER BY company_id
LIMIT 2`, taskID)
	if err != nil {
		return nil, err
	}
	var companyIDs []int64
	for companyRows.Next() {
		var companyID int64
		if err := companyRows.Scan(&companyID); err != nil {
			companyRows.Close()
			return nil, err
		}
		companyIDs = append(companyIDs, companyID)
	}
	if err := companyRows.Err(); err != nil {
		companyRows.Close()
		return nil, err
	}
	companyRows.Close()
	if len(companyIDs) > 1 {
		return []Lesson{}, nil
	}

	query := `
SELECT ` + lessonColumns + `
FROM lessons l
WHERE l.company_id IS NULL
  AND EXISTS (SELECT 1 FROM lesson_evidence e WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL)
ORDER BY l.id DESC
LIMIT $1`
	args := []any{limit}
	if len(companyIDs) == 1 {
		query = `
SELECT ` + lessonColumns + `
FROM lessons l
WHERE l.company_id = $1
  AND EXISTS (SELECT 1 FROM lesson_evidence e WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL)
ORDER BY l.id DESC
LIMIT $2`
		args = []any{companyIDs[0], limit}
	}
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Lesson, 0)
	for rows.Next() {
		lesson, err := scanLesson(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *lesson)
	}
	return out, rows.Err()
}

// PromoteLesson marks a shadow lesson as operator-promoted. Promotion is the
// only path that clears untrusted; no automatic code path calls it.
func (d *DB) PromoteLesson(ctx context.Context, lessonID int64) (int64, error) {
	if lessonID <= 0 {
		return 0, nil
	}
	result, err := d.ExecContext(ctx,
		`UPDATE lessons SET promoted=true, untrusted=false WHERE id=$1`, lessonID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// GetDreamerSettings returns the task's Dreamer settings or the off-by-default
// baseline (enabled false, revision 0, default caps) when no row exists.
func (d *DB) GetDreamerSettings(ctx context.Context, taskID int64) (DreamerSettings, error) {
	if taskID <= 0 {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	settings := DreamerSettings{TaskID: taskID}
	err := d.QueryRowContext(ctx, `
SELECT COALESCE(ds.enabled,false),
       COALESCE(ds.revision,0),
       COALESCE(ds.daily_attempt_cap,$2::int),
       COALESCE(ds.daily_token_cap,$3::bigint)
FROM tasks t
LEFT JOIN task_dreamer_settings ds ON ds.task_id=t.id
WHERE t.id=$1 AND t.deleted_at IS NULL`,
		taskID, DreamerDefaultDailyAttemptCap, DreamerDefaultDailyTokenCap).Scan(
		&settings.Enabled,
		&settings.Revision,
		&settings.DailyAttemptCap,
		&settings.DailyTokenCap,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	if err != nil {
		return DreamerSettings{}, err
	}
	return settings, nil
}

// PutDreamerSettings updates the task's Dreamer settings under optimistic
// revision control. Writing the state already stored is idempotent and does not
// bump the revision even when the supplied revision is stale; any real change
// with a mismatched revision fails with ErrDreamerRevisionConflict.
func (d *DB) PutDreamerSettings(ctx context.Context, taskID int64, update DreamerSettingsUpdate) (DreamerSettings, error) {
	if taskID <= 0 {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	if update.DailyAttemptCap < 0 || update.DailyTokenCap < 0 || update.ExpectedRevision < 0 {
		return DreamerSettings{}, fmt.Errorf("%w: caps and revision must be non-negative", ErrDreamerSettingsInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return DreamerSettings{}, err
	}
	defer tx.Rollback()

	var exists bool
	err = tx.QueryRowContext(ctx,
		`SELECT true FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return DreamerSettings{}, ErrDreamerTaskNotFound
	}
	if err != nil {
		return DreamerSettings{}, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_dreamer_settings(task_id) VALUES ($1)
ON CONFLICT (task_id) DO NOTHING`, taskID); err != nil {
		return DreamerSettings{}, err
	}

	settings := DreamerSettings{TaskID: taskID}
	err = tx.QueryRowContext(ctx, `
SELECT enabled, revision, daily_attempt_cap, daily_token_cap
FROM task_dreamer_settings
WHERE task_id=$1
FOR UPDATE`, taskID).Scan(
		&settings.Enabled,
		&settings.Revision,
		&settings.DailyAttemptCap,
		&settings.DailyTokenCap,
	)
	if err != nil {
		return DreamerSettings{}, err
	}
	sameState := settings.Enabled == update.Enabled &&
		settings.DailyAttemptCap == update.DailyAttemptCap &&
		settings.DailyTokenCap == update.DailyTokenCap
	if sameState {
		if err := tx.Commit(); err != nil {
			return DreamerSettings{}, err
		}
		return settings, nil
	}
	if update.ExpectedRevision != settings.Revision {
		return DreamerSettings{}, fmt.Errorf("%w: current revision is %d", ErrDreamerRevisionConflict, settings.Revision)
	}
	err = tx.QueryRowContext(ctx, `
UPDATE task_dreamer_settings
SET enabled=$2, revision=revision+1, daily_attempt_cap=$3, daily_token_cap=$4
WHERE task_id=$1
RETURNING enabled, revision, daily_attempt_cap, daily_token_cap`,
		taskID, update.Enabled, update.DailyAttemptCap, update.DailyTokenCap).Scan(
		&settings.Enabled,
		&settings.Revision,
		&settings.DailyAttemptCap,
		&settings.DailyTokenCap,
	)
	if err != nil {
		return DreamerSettings{}, err
	}
	if err := tx.Commit(); err != nil {
		return DreamerSettings{}, err
	}
	return settings, nil
}

// DreamerUsageToday returns today's (UTC) attempt count and tokens used from
// recorded Dreamer batches.
func (d *DB) DreamerUsageToday(ctx context.Context, taskID int64) (int, int64, error) {
	if taskID <= 0 {
		return 0, 0, nil
	}
	var attempts int64
	var tokens int64
	err := d.QueryRowContext(ctx, `
SELECT COALESCE(SUM(attempts),0), COALESCE(SUM(tokens_used),0)
FROM task_dreamer_batches
WHERE task_id=$1
  AND created_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')`,
		taskID).Scan(&attempts, &tokens)
	if err != nil {
		return 0, 0, err
	}
	return int(attempts), tokens, nil
}

// RecordDreamerBatch writes one background consolidation batch record.
func (d *DB) RecordDreamerBatch(ctx context.Context, input DreamerBatchInput) (*DreamerBatch, error) {
	if input.TaskID <= 0 {
		return nil, fmt.Errorf("dreamer batch task id must be positive")
	}
	if input.Attempts < 0 || input.TokensUsed < 0 || input.Examined < 0 || input.CandidateCount < 0 {
		return nil, fmt.Errorf("dreamer batch counters must be non-negative")
	}
	status := strings.TrimSpace(input.Status)
	if status == "" {
		status = "completed"
	}
	details := input.Details
	if len(details) == 0 {
		details = json.RawMessage("{}")
	}
	if !json.Valid(details) {
		return nil, fmt.Errorf("dreamer batch details must be valid JSON")
	}
	batch := &DreamerBatch{}
	var completedAt sql.NullTime
	err := d.QueryRowContext(ctx, `
INSERT INTO task_dreamer_batches(task_id, status, attempts, tokens_used, examined, candidate_count, details, completed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $2='completed' THEN now() ELSE NULL END)
RETURNING id, task_id, status, attempts, tokens_used, examined, candidate_count, created_at, completed_at`,
		input.TaskID, status, input.Attempts, input.TokensUsed, input.Examined,
		input.CandidateCount, string(details)).Scan(
		&batch.ID,
		&batch.TaskID,
		&batch.Status,
		&batch.Attempts,
		&batch.TokensUsed,
		&batch.Examined,
		&batch.CandidateCount,
		&batch.CreatedAt,
		&completedAt,
	)
	if err != nil {
		return nil, err
	}
	if completedAt.Valid {
		timestamp := completedAt.Time
		batch.CompletedAt = &timestamp
	}
	return batch, nil
}

// ExistingDreamerCandidateKeys returns the dreamer_key values already stored as
// Dreamer candidates in one exploration, so background runs stay idempotent.
func (d *DB) ExistingDreamerCandidateKeys(ctx context.Context, explorationID int64) (map[string]bool, error) {
	keys := map[string]bool{}
	if explorationID <= 0 {
		return keys, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(payload->>'dreamer_key','')
FROM exploration_nodes
WHERE exploration_id=$1
  AND payload->>'dreamer_candidate' = 'true'`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		if strings.TrimSpace(key) != "" {
			keys[key] = true
		}
	}
	return keys, rows.Err()
}
