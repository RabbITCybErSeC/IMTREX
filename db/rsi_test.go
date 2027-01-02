package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestRSIShadowLessonExtractionWithdrawalAndPromotion(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("rsi", "shadow lesson lifecycle")
	if err != nil {
		t.Fatal(err)
	}
	taskID := createTestTask(t, store, "rsi shadow", expID)
	findingID, err := store.Exploration(expID).AddStandaloneFinding(
		taskID, "", "sqli", "SQL injection in login",
		"high", "Boolean-based SQL injection on the login endpoint.", "evidence for SQL injection in login", "worker", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lesson, err := store.StoreShadowLesson(ctx, ShadowLessonInput{
		TaskID:    taskID,
		FindingID: findingID,
		Cue:       "SQLi login",
		Summary:   "Boolean-based SQL injection on the login endpoint.",
	})
	if err != nil || lesson == nil {
		t.Fatalf("StoreShadowLesson: lesson=%+v err=%v", lesson, err)
	}
	if len(lesson.ID) != 15 || lesson.Promoted || !lesson.Untrusted {
		t.Fatalf("shadow lesson flags: %+v", lesson)
	}
	if lesson.Cue == "" || !strings.Contains(lesson.Summary, "SQL injection") {
		t.Fatalf("lesson cue/summary missing: %+v", lesson)
	}
	again, err := store.StoreShadowLesson(ctx, ShadowLessonInput{
		TaskID: taskID, FindingID: findingID, Cue: "other", Summary: "other summary",
	})
	if err != nil || again == nil || again.ID != lesson.ID {
		t.Fatalf("shadow lesson not idempotent: first=%+v again=%+v err=%v", lesson, again, err)
	}
	visible, err := store.ListShadowLessonsForTask(ctx, taskID, 10)
	if err != nil || len(visible) != 1 || visible[0].ID != lesson.ID {
		t.Fatalf("ListShadowLessonsForTask = %+v err=%v", visible, err)
	}
	promoted, err := store.PromoteLesson(ctx, lesson.ID)
	if err != nil || promoted != 1 {
		t.Fatalf("PromoteLesson = %d err=%v", promoted, err)
	}
	visible, err = store.ListShadowLessonsForTask(ctx, taskID, 10)
	if err != nil || len(visible) != 1 || !visible[0].Promoted || visible[0].Untrusted {
		t.Fatalf("promoted lesson = %+v err=%v", visible, err)
	}
	withdrawn, err := store.WithdrawLessonEvidenceForFinding(ctx, findingID, "false_positive")
	if err != nil || withdrawn != 1 {
		t.Fatalf("WithdrawLessonEvidenceForFinding = %d err=%v", withdrawn, err)
	}
	if again, err := store.WithdrawLessonEvidenceForFinding(ctx, findingID, "false_positive"); err != nil || again != 0 {
		t.Fatalf("second withdraw = %d err=%v", again, err)
	}
	visible, err = store.ListShadowLessonsForTask(ctx, taskID, 10)
	if err != nil || len(visible) != 0 {
		t.Fatalf("withdrawn lesson still visible: %+v err=%v", visible, err)
	}
	var withdrawnReason string
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT withdrawn_reason FROM lesson_evidence WHERE finding_id = {:finding}`,
	).Bind(map[string]any{"finding": findingID}).Row(&withdrawnReason); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(withdrawnReason, "false_positive") {
		t.Fatalf("withdrawn reason = %q", withdrawnReason)
	}
	if promoted, err := store.PromoteLesson(ctx, "missinglesson01"); err != nil || promoted != 0 {
		t.Fatalf("promote missing = %d err=%v", promoted, err)
	}
}

func TestRSIDreamerSettingsAndBatches(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("dreamer", "dreamer settings")
	if err != nil {
		t.Fatal(err)
	}
	taskID := createTestTask(t, store, "dreamer task", expID)
	ctx := context.Background()
	defaults, err := store.GetDreamerSettings(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Enabled || defaults.Revision != 0 ||
		defaults.DailyAttemptCap != DreamerDefaultDailyAttemptCap ||
		defaults.DailyTokenCap != DreamerDefaultDailyTokenCap {
		t.Fatalf("default dreamer settings = %+v", defaults)
	}
	if _, err := store.GetDreamerSettings(ctx, "missingtask01"); !errors.Is(err, ErrDreamerTaskNotFound) {
		t.Fatalf("missing task error = %v", err)
	}
	updated, err := store.PutDreamerSettings(ctx, taskID, DreamerSettingsUpdate{
		Enabled: true, DailyAttemptCap: 5, DailyTokenCap: 1000, ExpectedRevision: 0,
	})
	if err != nil || !updated.Enabled || updated.Revision != 1 || updated.DailyAttemptCap != 5 || updated.DailyTokenCap != 1000 {
		t.Fatalf("PutDreamerSettings = %+v err=%v", updated, err)
	}
	same, err := store.PutDreamerSettings(ctx, taskID, DreamerSettingsUpdate{
		Enabled: true, DailyAttemptCap: 5, DailyTokenCap: 1000, ExpectedRevision: 0,
	})
	if err != nil || same.Revision != 1 {
		t.Fatalf("same-state write = %+v err=%v", same, err)
	}
	if _, err := store.PutDreamerSettings(ctx, taskID, DreamerSettingsUpdate{
		Enabled: true, DailyAttemptCap: 6, DailyTokenCap: 1000, ExpectedRevision: 0,
	}); !errors.Is(err, ErrDreamerRevisionConflict) {
		t.Fatalf("stale revision error = %v", err)
	}
	if _, err := store.PutDreamerSettings(ctx, taskID, DreamerSettingsUpdate{
		Enabled: true, DailyAttemptCap: -1, DailyTokenCap: 1000, ExpectedRevision: 1,
	}); !errors.Is(err, ErrDreamerSettingsInvalid) {
		t.Fatalf("negative cap error = %v", err)
	}
	second, err := store.PutDreamerSettings(ctx, taskID, DreamerSettingsUpdate{
		Enabled: false, DailyAttemptCap: 6, DailyTokenCap: 2000, ExpectedRevision: 1,
	})
	if err != nil || second.Revision != 2 || second.Enabled || second.DailyAttemptCap != 6 || second.DailyTokenCap != 2000 {
		t.Fatalf("second PutDreamerSettings = %+v err=%v", second, err)
	}
	batch, err := store.RecordDreamerBatch(ctx, DreamerBatchInput{
		TaskID: taskID, Status: "completed", Attempts: 2, TokensUsed: 500,
		Examined: 3, CandidateCount: 1, Details: json.RawMessage(`{"note":"ok"}`),
	})
	if err != nil || batch == nil || batch.Status != "completed" || batch.CompletedAt == nil {
		t.Fatalf("RecordDreamerBatch = %+v err=%v", batch, err)
	}
	running, err := store.RecordDreamerBatch(ctx, DreamerBatchInput{
		TaskID: taskID, Status: "running", Attempts: 1, TokensUsed: 100,
	})
	if err != nil || running.CompletedAt != nil {
		t.Fatalf("running batch = %+v err=%v", running, err)
	}
	attempts, tokens, err := store.DreamerUsageToday(ctx, taskID)
	if err != nil || attempts != 3 || tokens != 600 {
		t.Fatalf("DreamerUsageToday = attempts %d tokens %d err=%v", attempts, tokens, err)
	}
	exploration := store.Exploration(expID)
	if _, err := exploration.AddNode(KindFact, map[string]any{"dreamer_candidate": true, "dreamer_key": "candidate-one"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := exploration.AddNode(KindFact, map[string]any{"dreamer_candidate": false, "dreamer_key": "candidate-two"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	keys, err := store.ExistingDreamerCandidateKeys(ctx, expID)
	if err != nil || !keys["candidate-one"] || keys["candidate-two"] || len(keys) != 1 {
		t.Fatalf("ExistingDreamerCandidateKeys = %+v err=%v", keys, err)
	}
}
