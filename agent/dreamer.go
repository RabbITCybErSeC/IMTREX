package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

const (
	DreamerEnv                       = "IMTREX_DREAMER"
	DefaultDreamerMaxBatchSize       = 50
	DefaultDreamerMaxCandidates      = 5
	DreamerMaxBatchSizeLimit         = 500
	DreamerMaxCandidateLimit         = 50
	DefaultDreamerBackgroundInterval = time.Hour
)

// DreamerSettingsRequest is the optimistic-revision settings write payload.
// Revision is a decimal string on the wire.
type DreamerSettingsRequest struct {
	Enabled         bool   `json:"enabled"`
	DailyAttemptCap int    `json:"daily_attempt_cap"`
	DailyTokenCap   int64  `json:"daily_token_cap"`
	Revision        string `json:"revision"`
}

// DreamerSettingsResponse is the settings read/write payload. Revision is a
// decimal string on the wire.
type DreamerSettingsResponse struct {
	TaskID          string `json:"task_id"`
	Enabled         bool   `json:"enabled"`
	DailyAttemptCap int    `json:"daily_attempt_cap"`
	DailyTokenCap   int64  `json:"daily_token_cap"`
	Revision        string `json:"revision"`
}

// DreamerRunResult reports one bounded consolidation cycle.
type DreamerRunResult struct {
	TaskID          string `json:"task_id"`
	Skipped         bool   `json:"skipped"`
	Reason          string `json:"reason,omitempty"`
	BatchID         string `json:"batch_id,omitempty"`
	Examined        int    `json:"examined"`
	FactsExamined   int    `json:"facts_examined"`
	LessonsExamined int    `json:"lessons_examined"`
	Candidates      int    `json:"candidates"`
	TokensUsed      int64  `json:"tokens_used"`
}

// Dreamer is the deterministic background consolidation worker. It is disabled
// unless IMTREX_DREAMER=1 and the task's own settings row is enabled.
type Dreamer struct {
	database      *db.DB
	maxBatchSize  int
	maxCandidates int
}

// dreamerCandidate is one deterministic repeated-records consolidation target.
type dreamerCandidate struct {
	key         string
	kind        string
	summary     string
	occurrences int
}

// DreamerEnabled reports whether opt-in Dreamer background consolidation is
// explicitly turned on globally.
func DreamerEnabled() bool {
	return strings.TrimSpace(os.Getenv(DreamerEnv)) == "1"
}

// NewDreamer constructs the Dreamer with bounded default batch limits.
func NewDreamer(database *db.DB) *Dreamer {
	return NewDreamerWithLimits(database, DefaultDreamerMaxBatchSize, DefaultDreamerMaxCandidates)
}

// NewDreamerWithLimits constructs the Dreamer with caller-supplied bounded
// batch and candidate limits.
func NewDreamerWithLimits(database *db.DB, maxBatchSize, maxCandidates int) *Dreamer {
	if maxBatchSize <= 0 {
		maxBatchSize = DefaultDreamerMaxBatchSize
	}
	if maxBatchSize > DreamerMaxBatchSizeLimit {
		maxBatchSize = DreamerMaxBatchSizeLimit
	}
	if maxCandidates <= 0 {
		maxCandidates = DefaultDreamerMaxCandidates
	}
	if maxCandidates > DreamerMaxCandidateLimit {
		maxCandidates = DreamerMaxCandidateLimit
	}
	return &Dreamer{database: database, maxBatchSize: maxBatchSize, maxCandidates: maxCandidates}
}

// GetDreamerSettings returns the task's settings with revision as a decimal
// string and strict off-by-default values when no row exists.
func GetDreamerSettings(ctx context.Context, database *db.DB, taskID string) (DreamerSettingsResponse, error) {
	if database == nil {
		return DreamerSettingsResponse{}, fmt.Errorf("dreamer settings require a database")
	}
	settings, err := database.GetDreamerSettings(ctx, taskID)
	if err != nil {
		return DreamerSettingsResponse{}, err
	}
	return dreamerSettingsResponse(settings), nil
}

// PutDreamerSettings applies a revision-controlled settings update. A stale
// revision returns db.ErrDreamerRevisionConflict (HTTP 409 in the API layer);
// writing the state already stored is idempotent.
func PutDreamerSettings(ctx context.Context, database *db.DB, taskID string, request DreamerSettingsRequest) (DreamerSettingsResponse, error) {
	if database == nil {
		return DreamerSettingsResponse{}, fmt.Errorf("dreamer settings require a database")
	}
	revisionText := strings.TrimSpace(request.Revision)
	if revisionText == "" {
		return DreamerSettingsResponse{}, fmt.Errorf("%w: revision is required as a decimal string", db.ErrDreamerSettingsInvalid)
	}
	revision, err := strconv.ParseInt(revisionText, 10, 64)
	if err != nil || revision < 0 {
		return DreamerSettingsResponse{}, fmt.Errorf("%w: revision must be a non-negative decimal string", db.ErrDreamerSettingsInvalid)
	}
	settings, err := database.PutDreamerSettings(ctx, taskID, db.DreamerSettingsUpdate{
		Enabled:          request.Enabled,
		DailyAttemptCap:  request.DailyAttemptCap,
		DailyTokenCap:    request.DailyTokenCap,
		ExpectedRevision: revision,
	})
	if err != nil {
		return DreamerSettingsResponse{}, err
	}
	return dreamerSettingsResponse(settings), nil
}

func dreamerSettingsResponse(settings db.DreamerSettings) DreamerSettingsResponse {
	return DreamerSettingsResponse{
		TaskID:          settings.TaskID,
		Enabled:         settings.Enabled,
		DailyAttemptCap: settings.DailyAttemptCap,
		DailyTokenCap:   settings.DailyTokenCap,
		Revision:        strconv.FormatInt(settings.Revision, 10),
	}
}

// RunOnce performs one bounded consolidation cycle for a task. It is a no-op
// unless the global opt-in and per-task enabled switch are both on, and it
// honors daily attempt/token caps plus context cancellation before any write.
func (d *Dreamer) RunOnce(ctx context.Context, taskID string) (DreamerRunResult, error) {
	result := DreamerRunResult{TaskID: taskID}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !DreamerEnabled() {
		result.Skipped = true
		result.Reason = "IMTREX_DREAMER is not enabled"
		return result, nil
	}
	if d == nil || d.database == nil {
		result.Skipped = true
		result.Reason = "dreamer is not configured"
		return result, nil
	}
	if taskID == "" {
		result.Skipped = true
		result.Reason = "task id is required"
		return result, nil
	}
	settings, err := d.database.GetDreamerSettings(ctx, taskID)
	if err != nil {
		return result, err
	}
	if !settings.Enabled {
		result.Skipped = true
		result.Reason = "dreamer is disabled for this task"
		return result, nil
	}
	attemptsToday, tokensToday, err := d.database.DreamerUsageToday(ctx, taskID)
	if err != nil {
		return result, err
	}
	if settings.DailyAttemptCap > 0 && attemptsToday >= settings.DailyAttemptCap {
		result.Skipped = true
		result.Reason = "daily attempt cap reached"
		return result, nil
	}
	if settings.DailyTokenCap > 0 && tokensToday >= settings.DailyTokenCap {
		result.Skipped = true
		result.Reason = "daily token cap reached"
		return result, nil
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	task, err := d.database.GetTask(taskID)
	if err != nil {
		return result, err
	}
	if task == nil {
		result.Skipped = true
		result.Reason = "task not found"
		return result, nil
	}
	store := d.database.Exploration(task.ExplorationID)
	factNodes, err := store.ListByKind(db.KindFact, d.maxBatchSize)
	if err != nil {
		return result, err
	}
	lessons, err := d.database.ListShadowLessonsForTask(ctx, taskID, d.maxBatchSize)
	if err != nil {
		return result, err
	}
	existingKeys, err := d.database.ExistingDreamerCandidateKeys(ctx, task.ExplorationID)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}

	factGroups := make(map[string]int)
	lessonGroups := make(map[string]int)
	estimatedRunes := 0
	factsExamined := 0
	lessonsExamined := 0
	for _, node := range factNodes {
		if node == nil || node.Kind != db.KindFact || node.State == db.StateOrigin {
			continue
		}
		summary, isCandidate := dreamerNodeSummary(node.Payload)
		if isCandidate {
			continue
		}
		normalized := normalizeDreamerKey(summary)
		if normalized == "" {
			continue
		}
		factsExamined++
		factGroups[normalized]++
		estimatedRunes += utf8.RuneCountInString(summary)
	}
	for _, lesson := range lessons {
		keySource := strings.TrimSpace(lesson.Cue)
		if keySource == "" {
			keySource = lesson.Summary
		}
		normalized := normalizeDreamerKey(keySource)
		if normalized == "" {
			continue
		}
		lessonsExamined++
		lessonGroups[normalized]++
		estimatedRunes += utf8.RuneCountInString(lesson.Cue) + utf8.RuneCountInString(lesson.Summary)
	}

	candidates := make([]dreamerCandidate, 0, len(factGroups)+len(lessonGroups))
	for key, count := range factGroups {
		if count < 2 {
			continue
		}
		candidateKey := "fact:" + key
		if existingKeys[candidateKey] {
			continue
		}
		candidates = append(candidates, dreamerCandidate{
			key: candidateKey, kind: "fact", summary: key, occurrences: count,
		})
	}
	for key, count := range lessonGroups {
		if count < 2 {
			continue
		}
		candidateKey := "lesson:" + key
		if existingKeys[candidateKey] {
			continue
		}
		candidates = append(candidates, dreamerCandidate{
			key: candidateKey, kind: "intent", summary: key, occurrences: count,
		})
	}
	sort.SliceStable(candidates, func(left, right int) bool {
		if candidates[left].occurrences != candidates[right].occurrences {
			return candidates[left].occurrences > candidates[right].occurrences
		}
		return candidates[left].key < candidates[right].key
	})
	if len(candidates) > d.maxCandidates {
		candidates = candidates[:d.maxCandidates]
	}
	for _, candidate := range candidates {
		estimatedRunes += utf8.RuneCountInString(dreamerCandidateTitle(candidate)) + 120
	}
	tokensUsed := int64((estimatedRunes + 3) / 4)
	if settings.DailyTokenCap > 0 && tokensToday+tokensUsed > settings.DailyTokenCap {
		result.Skipped = true
		result.Reason = "daily token cap would be exceeded"
		return result, nil
	}

	createdFacts := 0
	createdIntents := 0
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		title := dreamerCandidateTitle(candidate)
		if candidate.kind == "fact" {
			payload := map[string]any{
				"summary":           title,
				"detail":            fmt.Sprintf("Deterministic consolidation of %d repeated facts on task %s. Unverified Dreamer candidate; requires operator review and independent evidence.", candidate.occurrences, taskID),
				"confidence":        "inference",
				"evidence":          "",
				"origin":            "dreamer",
				"dreamer_candidate": true,
				"unverified":        true,
				"dreamer_key":       candidate.key,
				"occurrences":       candidate.occurrences,
			}
			if _, err := store.AddFactNode(payload, 0, "confirmed", nil, db.FactProvenance{
				Source:           string(FactSourceInference),
				Origin:           "dreamer",
				Verified:         false,
				VerificationNote: "Dreamer candidate: unverified consolidation; cannot prove a goal",
			}); err != nil {
				return result, err
			}
			createdFacts++
			continue
		}
		payload := map[string]any{
			"summary":           title,
			"detail":            fmt.Sprintf("Deterministic consolidation of %d recurring lessons on task %s. Unverified Dreamer candidate; requires operator review.", candidate.occurrences, taskID),
			"origin":            "dreamer",
			"dreamer_candidate": true,
			"unverified":        true,
			"dreamer_key":       candidate.key,
			"occurrences":       candidate.occurrences,
		}
		if _, err := store.AddNode(db.KindIntent, payload, 0, "open", "dreamer", nil); err != nil {
			return result, err
		}
		createdIntents++
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	details, err := json.Marshal(map[string]any{
		"facts_examined":    factsExamined,
		"lessons_examined":  lessonsExamined,
		"fact_candidates":   createdFacts,
		"intent_candidates": createdIntents,
	})
	if err != nil {
		return result, err
	}
	batch, err := d.database.RecordDreamerBatch(ctx, db.DreamerBatchInput{
		TaskID:         taskID,
		Status:         "completed",
		Attempts:       1,
		TokensUsed:     tokensUsed,
		Examined:       factsExamined + lessonsExamined,
		CandidateCount: createdFacts + createdIntents,
		Details:        details,
	})
	if err != nil {
		return result, err
	}
	result.BatchID = batch.ID
	result.Examined = factsExamined + lessonsExamined
	result.FactsExamined = factsExamined
	result.LessonsExamined = lessonsExamined
	result.Candidates = createdFacts + createdIntents
	result.TokensUsed = tokensUsed
	return result, nil
}

// RunBackground runs consolidation immediately and then on every interval
// until ctx is cancelled. Context cancellation returns cleanly with nil.
func (d *Dreamer) RunBackground(ctx context.Context, interval time.Duration, taskIDs func(context.Context) ([]string, error)) error {
	if d == nil || !DreamerEnabled() {
		return nil
	}
	if interval <= 0 {
		interval = DefaultDreamerBackgroundInterval
	}
	runPass := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if taskIDs == nil {
			return nil
		}
		ids, err := taskIDs(ctx)
		if err != nil {
			return err
		}
		for _, taskID := range ids {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := d.RunOnce(ctx, taskID); err != nil {
				return err
			}
		}
		return nil
	}
	if err := runPass(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := runPass(); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
		}
	}
}

func dreamerNodeSummary(payload json.RawMessage) (string, bool) {
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return "", false
	}
	summary, _ := decoded["summary"].(string)
	if candidate, ok := decoded["dreamer_candidate"].(bool); ok && candidate {
		return summary, true
	}
	if origin, ok := decoded["origin"].(string); ok && strings.EqualFold(strings.TrimSpace(origin), "dreamer") {
		return summary, true
	}
	return summary, false
}

func dreamerCandidateTitle(candidate dreamerCandidate) string {
	label := "Dreamer candidate: repeated fact - "
	if candidate.kind == "intent" {
		label = "Dreamer candidate: recurring lesson - "
	}
	return label + truncateAgentText(candidate.summary, 300)
}

func normalizeDreamerKey(value string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(value))), " ")
}
