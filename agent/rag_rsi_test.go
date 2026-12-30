package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

func ragTestTool(name, description string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: description})
}

func ragToolNames(tools []actool.CoreTool) []string {
	names := make([]string, len(tools))
	for index, tool := range tools {
		names[index] = tool.Name()
	}
	return names
}

func containsRagTool(tools []actool.CoreTool, name string) bool {
	for _, tool := range tools {
		if tool.Name() == name {
			return true
		}
	}
	return false
}

func newRAGTestTask(t *testing.T, d *db.DB, label string, companyIDs []int64) *db.Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions(
		fmt.Sprintf("%s-%d", label, time.Now().UnixNano()),
		"verify "+label,
		db.TaskCreateOptions{CompanyIDs: companyIDs},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteTaskCascade(task.ID, false, true)
	})
	return task
}

func newRAGTestFinding(t *testing.T, d *db.DB, task *db.Task, vulnClass, name, summary string) int64 {
	t.Helper()
	store := d.Exploration(task.ExplorationID)
	nodeID, err := store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": vulnClass,
		"name":      name,
		"summary":   summary,
		"evidence":  "evidence for " + name,
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, nodeID, vulnClass, name, db.SeverityHigh, summary, "evidence for "+name, "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(findingID)
	})
	return findingID
}

func TestToolRAGDisabledAndSmallCatalogUnchanged(t *testing.T) {
	tools := make([]actool.CoreTool, 0, 30)
	tools = append(tools,
		ragTestTool("Bash", "run shell commands"),
		ragTestTool("record_fact", "write an exploration fact"),
	)
	for index := 0; index < 28; index++ {
		tools = append(tools, ragTestTool(fmt.Sprintf("extra_tool_%02d", index), fmt.Sprintf("plugin capability %d", index)))
	}

	t.Setenv(ToolRAGEnv, "")
	disabled := ApplyToolRAG("scan a web application for injection", tools)
	if len(disabled) != len(tools) {
		t.Fatalf("disabled Tool RAG changed tool count: got %d want %d", len(disabled), len(tools))
	}
	for index := range tools {
		if disabled[index].Name() != tools[index].Name() {
			t.Fatalf("disabled Tool RAG changed order at %d: %s vs %s", index, disabled[index].Name(), tools[index].Name())
		}
	}

	t.Setenv(ToolRAGEnv, "1")
	small := tools[:ToolRAGThreshold]
	projectedSmall := ApplyToolRAG("scan a web application for injection", small)
	if len(projectedSmall) != len(small) {
		t.Fatalf("small catalog should stay unchanged: got %d want %d", len(projectedSmall), len(small))
	}
}

func TestToolRAGEnabledRanksRelevantAndPinsCore(t *testing.T) {
	t.Setenv(ToolRAGEnv, "1")
	tools := make([]actool.CoreTool, 0, 32)
	tools = append(tools,
		ragTestTool("Bash", "run shell commands"),
		ragTestTool("Read", "read a file from disk"),
		ragTestTool("record_fact", "write an exploration fact to the graph"),
		ragTestTool("report_finding", "report a confirmed vulnerability finding"),
		ragTestTool("prove_goal", "mark a goal met using verified evidence"),
		ragTestTool("nuclei_scan", "run nuclei templates for web vulnerability scanning and injection checks"),
		ragTestTool("nmap_ports", "discover open TCP ports and service versions"),
	)
	for index := 0; index < 25; index++ {
		tools = append(tools, ragTestTool(fmt.Sprintf("unrelated_plugin_%02d", index), "synchronize calendar notes and team reminders"))
	}

	projected := ApplyToolRAG("run nuclei templates to scan the web target for injection", tools)
	if len(projected) >= len(tools) {
		t.Fatalf("enabled Tool RAG must return a strict subset: got %d of %d", len(projected), len(tools))
	}
	for _, pinned := range []string{"Bash", "Read", "record_fact", "report_finding", "prove_goal"} {
		if !containsRagTool(projected, pinned) {
			t.Errorf("pinned core tool %q was dropped", pinned)
		}
	}
	if !containsRagTool(projected, "nuclei_scan") {
		t.Errorf("relevant tool nuclei_scan was not selected: %v", ragToolNames(projected))
	}
	if containsRagTool(projected, "unrelated_plugin_24") && len(projected) > ToolRAGTopK+5 {
		t.Errorf("unexpectedly large projection (%d tools): %v", len(projected), ragToolNames(projected))
	}
}

func TestRSIShadowLessonExtractionWithdrawalAndEnvelope(t *testing.T) {
	t.Setenv(RSIEnv, "")
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task := newRAGTestTask(t, d, "rsi-shadow", nil)
	findingID := newRAGTestFinding(t, d, task, "sqli", "SQL injection in login", "Boolean-based SQL injection on the login endpoint.")

	t.Setenv(RSIEnv, "")
	disabledLesson, err := ExtractShadowLesson(context.Background(), d, task.ID, findingID)
	if err != nil || disabledLesson != nil {
		t.Fatalf("RSI should be off by default: lesson=%+v err=%v", disabledLesson, err)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM lessons WHERE task_id=$1`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("disabled RSI stored %d lessons", count)
	}

	t.Setenv(RSIEnv, "1")
	lesson, err := ExtractShadowLesson(context.Background(), d, task.ID, findingID)
	if err != nil || lesson == nil {
		t.Fatalf("extract shadow lesson: lesson=%+v err=%v", lesson, err)
	}
	if lesson.Promoted || !lesson.Untrusted {
		t.Fatalf("shadow lesson must be unpromoted/untrusted: %+v", lesson)
	}
	if lesson.Cue == "" || !strings.Contains(lesson.Summary, "SQL injection in login") {
		t.Fatalf("lesson missing cue/summary: %+v", lesson)
	}
	again, err := ExtractShadowLesson(context.Background(), d, task.ID, findingID)
	if err != nil || again == nil || again.ID != lesson.ID {
		t.Fatalf("extraction should be idempotent: first=%+v again=%+v err=%v", lesson, again, err)
	}

	block, err := RenderShadowLessonBlock(context.Background(), d, task.ID, "sql injection login", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(block, "<IMTREX_DATA") || !strings.Contains(block, `label="rsi-shadow-lessons"`) {
		t.Fatalf("shadow lesson block must use an IMTREX_DATA envelope:\n%s", block)
	}
	if !strings.Contains(block, "SQL injection in login") || !strings.Contains(block, "unpromoted") {
		t.Fatalf("shadow lesson block missing lesson or unpromoted marker:\n%s", block)
	}
	systemPrompt := plannerSystem("goal", "/data", "/work") + workerSystem("127.0.0.1:8080", "", "/data", "/work")
	if strings.Contains(systemPrompt, "SQL injection in login") {
		t.Fatal("shadow lessons must never be auto-injected into system prompts")
	}

	promoted, err := d.PromoteLesson(context.Background(), lesson.ID)
	if err != nil || promoted != 1 {
		t.Fatalf("promote lesson: promoted=%d err=%v", promoted, err)
	}
	visible, err := d.ListShadowLessonsForTask(context.Background(), task.ID, 10)
	if err != nil || len(visible) != 1 || !visible[0].Promoted || visible[0].Untrusted {
		t.Fatalf("promoted lesson not updated: %+v err=%v", visible, err)
	}

	if _, err := d.SetFindingStatus(findingID, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := OnFindingDispositionChanged(context.Background(), d, findingID, db.FindingFalsePositive)
	if err != nil || withdrawn != 1 {
		t.Fatalf("withdraw evidence: withdrawn=%d err=%v", withdrawn, err)
	}
	var hasWithdrawnAt bool
	var reason string
	if err := d.QueryRow(`SELECT withdrawn_at IS NOT NULL, withdrawn_reason FROM lesson_evidence WHERE finding_id=$1`, findingID).Scan(&hasWithdrawnAt, &reason); err != nil {
		t.Fatal(err)
	}
	if !hasWithdrawnAt || !strings.Contains(reason, "false_positive") {
		t.Fatalf("evidence not withdrawn properly: withdrawn=%v reason=%q", hasWithdrawnAt, reason)
	}
	withdrawnBlock, err := RenderShadowLessonBlock(context.Background(), d, task.ID, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if withdrawnBlock != "" {
		t.Fatalf("withdrawn lesson must stop surfacing, got:\n%s", withdrawnBlock)
	}
	retracted, err := ExtractShadowLesson(context.Background(), d, task.ID, findingID)
	if err != nil || retracted != nil {
		t.Fatalf("retracted finding should not create a fresh lesson: %+v err=%v", retracted, err)
	}
	blockAfter, err := RenderShadowLessonBlock(context.Background(), d, task.ID, "", 1000)
	if err != nil || blockAfter != "" {
		t.Fatalf("re-extracting a retracted finding must not resurface it: %q err=%v", blockAfter, err)
	}
}

func TestRSIShadowLessonCompanyScopeAndMultiCompanySkip(t *testing.T) {
	t.Setenv(RSIEnv, "1")
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	companies := d.Companies()
	suffix := time.Now().UnixNano()
	companyA, _, err := companies.UpsertCompany(fmt.Sprintf("RSI Corp A %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = companies.DeleteCompany(companyA) })
	companyB, _, err := companies.UpsertCompany(fmt.Sprintf("RSI Corp B %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = companies.DeleteCompany(companyB) })

	taskA := newRAGTestTask(t, d, "rsi-company-a", []int64{companyA})
	taskB := newRAGTestTask(t, d, "rsi-company-b", []int64{companyB})
	taskNone := newRAGTestTask(t, d, "rsi-company-none", nil)
	taskMulti := newRAGTestTask(t, d, "rsi-company-multi", []int64{companyA, companyB})
	taskAOther := newRAGTestTask(t, d, "rsi-company-a-other", []int64{companyA})

	findingA := newRAGTestFinding(t, d, taskA, "xss", "Alpha XSS marker", "Alpha reflected cross-site scripting in search.")
	lessonA, err := ExtractShadowLesson(context.Background(), d, taskA.ID, findingA)
	if err != nil || lessonA == nil || lessonA.CompanyID != companyA {
		t.Fatalf("company A lesson: lesson=%+v err=%v", lessonA, err)
	}
	findingB := newRAGTestFinding(t, d, taskB, "ssrf", "Beta SSRF marker", "Beta server-side request forgery through redirect.")
	lessonB, err := ExtractShadowLesson(context.Background(), d, taskB.ID, findingB)
	if err != nil || lessonB == nil || lessonB.CompanyID != companyB {
		t.Fatalf("company B lesson: lesson=%+v err=%v", lessonB, err)
	}
	findingNone := newRAGTestFinding(t, d, taskNone, "csrf", "Gamma CSRF marker", "Gamma missing anti-CSRF token on profile update.")
	lessonNone, err := ExtractShadowLesson(context.Background(), d, taskNone.ID, findingNone)
	if err != nil || lessonNone == nil || lessonNone.CompanyID != 0 {
		t.Fatalf("company-less lesson: lesson=%+v err=%v", lessonNone, err)
	}
	findingMulti := newRAGTestFinding(t, d, taskMulti, "rce", "Multi Corp Marker", "Multi company task must skip lesson extraction.")
	lessonMulti, err := ExtractShadowLesson(context.Background(), d, taskMulti.ID, findingMulti)
	if err != nil || lessonMulti != nil {
		t.Fatalf("multi-company task must skip extraction: lesson=%+v err=%v", lessonMulti, err)
	}

	blockA, err := RenderShadowLessonBlock(context.Background(), d, taskA.ID, "", 2000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(blockA, "Alpha XSS marker") || strings.Contains(blockA, "Beta SSRF") || strings.Contains(blockA, "Gamma CSRF") {
		t.Fatalf("company A lesson scope leaked: %s", blockA)
	}
	blockAOther, err := RenderShadowLessonBlock(context.Background(), d, taskAOther.ID, "", 2000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(blockAOther, "Alpha XSS marker") {
		t.Fatalf("same-company task should see cross-task lesson: %s", blockAOther)
	}
	blockB, err := RenderShadowLessonBlock(context.Background(), d, taskB.ID, "", 2000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(blockB, "Beta SSRF marker") || strings.Contains(blockB, "Alpha XSS") {
		t.Fatalf("company B lesson scope leaked: %s", blockB)
	}
	blockNone, err := RenderShadowLessonBlock(context.Background(), d, taskNone.ID, "", 2000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(blockNone, "Gamma CSRF marker") || strings.Contains(blockNone, "Alpha XSS") {
		t.Fatalf("company-less task must see only company-less lessons: %s", blockNone)
	}
	blockMulti, err := RenderShadowLessonBlock(context.Background(), d, taskMulti.ID, "", 2000)
	if err != nil || blockMulti != "" {
		t.Fatalf("multi-company task should recall nothing: %q err=%v", blockMulti, err)
	}
}

func TestRSIShadowLessonRenderedBlockCapsInRunes(t *testing.T) {
	t.Setenv(RSIEnv, "1")
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task := newRAGTestTask(t, d, "rsi-runes", nil)
	longSummary := strings.Repeat("\u00e9", 400)
	findingID := newRAGTestFinding(t, d, task, "unicode", "Unicode lesson marker", longSummary)
	lesson, err := ExtractShadowLesson(context.Background(), d, task.ID, findingID)
	if err != nil || lesson == nil {
		t.Fatalf("extract lesson: lesson=%+v err=%v", lesson, err)
	}

	const limit = 96
	block, err := RenderShadowLessonBlock(context.Background(), d, task.ID, "", limit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(block, "<IMTREX_DATA") || !strings.Contains(block, `label="rsi-shadow-lessons"`) {
		t.Fatalf("block missing envelope:\n%s", block)
	}
	contentStart := strings.Index(block, ">\n")
	contentEnd := strings.LastIndex(block, "\n</IMTREX_DATA")
	if contentStart < 0 || contentEnd < 0 || contentEnd < contentStart {
		t.Fatalf("could not locate envelope content:\n%s", block)
	}
	content := block[contentStart+2 : contentEnd]
	if !utf8.ValidString(content) {
		t.Fatal("truncated lesson content is not valid UTF-8")
	}
	if utf8.RuneCountInString(content) > limit {
		t.Fatalf("rendered content has %d runes, want <= %d", utf8.RuneCountInString(content), limit)
	}
	if len(content) <= utf8.RuneCountInString(content) {
		t.Fatal("test fixture should include multi-byte runes to prove rune-based truncation")
	}
}

func TestDreamerDisabledByDefaultRevisionConflictsAndIdempotency(t *testing.T) {
	t.Setenv(DreamerEnv, "")
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task := newRAGTestTask(t, d, "dreamer-settings", nil)

	initial, err := GetDreamerSettings(context.Background(), d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Enabled || initial.Revision != "0" || initial.DailyAttemptCap != db.DreamerDefaultDailyAttemptCap || initial.DailyTokenCap != db.DreamerDefaultDailyTokenCap {
		t.Fatalf("unexpected default dreamer settings: %+v", initial)
	}
	raw, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"revision":"0"`) {
		t.Fatalf("revision must serialize as decimal string: %s", raw)
	}

	updated, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: true, DailyAttemptCap: 3, DailyTokenCap: 500, Revision: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Enabled || updated.Revision != "1" {
		t.Fatalf("settings update mismatch: %+v", updated)
	}
	// Same desired state with a stale revision is idempotent and does not bump.
	replayed, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: true, DailyAttemptCap: 3, DailyTokenCap: 500, Revision: "0",
	})
	if err != nil || replayed.Revision != "1" || !replayed.Enabled {
		t.Fatalf("idempotent replay failed: %+v err=%v", replayed, err)
	}
	// A real state change with a stale revision is a conflict.
	_, err = PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: false, DailyAttemptCap: 3, DailyTokenCap: 500, Revision: "0",
	})
	if !errors.Is(err, db.ErrDreamerRevisionConflict) {
		t.Fatalf("stale revision change error = %v, want ErrDreamerRevisionConflict", err)
	}
	changed, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: false, DailyAttemptCap: 4, DailyTokenCap: 900, Revision: "1",
	})
	if err != nil || changed.Revision != "2" || changed.Enabled || changed.DailyAttemptCap != 4 || changed.DailyTokenCap != 900 {
		t.Fatalf("matching revision update failed: %+v err=%v", changed, err)
	}
	if _, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: true, Revision: "",
	}); !errors.Is(err, db.ErrDreamerSettingsInvalid) {
		t.Fatalf("missing revision error = %v, want ErrDreamerSettingsInvalid", err)
	}

	// Global env off keeps the background job skipped even for an enabled task.
	if _, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: true, DailyAttemptCap: 3, DailyTokenCap: 500, Revision: "2",
	}); err != nil {
		t.Fatal(err)
	}
	run, err := NewDreamer(d).RunOnce(context.Background(), task.ID)
	if err != nil || !run.Skipped || !strings.Contains(run.Reason, "IMTREX_DREAMER") {
		t.Fatalf("dreamer should be env-gated off: %+v err=%v", run, err)
	}
	var batches int
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_batches WHERE task_id=$1`, task.ID).Scan(&batches); err != nil {
		t.Fatal(err)
	}
	if batches != 0 {
		t.Fatalf("disabled dreamer wrote %d batches", batches)
	}

	t.Setenv(DreamerEnv, "1")
	freshTask := newRAGTestTask(t, d, "dreamer-task-disabled", nil)
	run, err = NewDreamer(d).RunOnce(context.Background(), freshTask.ID)
	if err != nil || !run.Skipped || !strings.Contains(run.Reason, "disabled for this task") {
		t.Fatalf("per-task dreamer default should be disabled: %+v err=%v", run, err)
	}
}

func TestDreamerConsolidatesCandidatesUnverifiedAndProveGoalRejects(t *testing.T) {
	t.Setenv(DreamerEnv, "1")
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task := newRAGTestTask(t, d, "dreamer-consolidate", nil)
	store := d.Exploration(task.ExplorationID)

	for _, summary := range []string{
		"Target exposes nginx status endpoint",
		"  target exposes NGINX status endpoint  ",
		"A unique fact that should not repeat",
	} {
		if _, err := store.AddNode(db.KindFact, map[string]any{"summary": summary, "detail": "observed " + summary}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	findingOne := newRAGTestFinding(t, d, task, "sqli", "Login SQLi one", "Repeated login SQL injection evidence.")
	findingTwo := newRAGTestFinding(t, d, task, "sqli", "Login SQLi two", "Another repeated login SQL injection evidence.")
	if _, err := d.StoreShadowLesson(context.Background(), db.ShadowLessonInput{
		TaskID: task.ID, FindingID: findingOne, Cue: "sqli login cookie", Summary: "Lesson one about sqli login cookie bypass.",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StoreShadowLesson(context.Background(), db.ShadowLessonInput{
		TaskID: task.ID, FindingID: findingTwo, Cue: "sqli login cookie", Summary: "Lesson two about sqli login cookie bypass.",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: true, DailyAttemptCap: 5, DailyTokenCap: 100000, Revision: "0",
	}); err != nil {
		t.Fatal(err)
	}

	result, err := NewDreamer(d).RunOnce(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if result.Skipped || result.BatchID <= 0 || result.Examined < 5 || result.Candidates < 2 || result.TokensUsed <= 0 {
		t.Fatalf("unexpected dreamer run result: %+v", result)
	}
	attempts, tokens, err := d.DreamerUsageToday(context.Background(), task.ID)
	if err != nil || attempts != 1 || tokens != result.TokensUsed {
		t.Fatalf("usage today = attempts %d tokens %d err=%v, want 1/%d", attempts, tokens, err, result.TokensUsed)
	}

	nodes, err := store.Nodes(200)
	if err != nil {
		t.Fatal(err)
	}
	var candidateFactID, candidateIntentID int64
	var candidateFact *db.Node
	for _, node := range nodes {
		var payload map[string]any
		if json.Unmarshal(node.Payload, &payload) != nil {
			continue
		}
		candidate, _ := payload["dreamer_candidate"].(bool)
		if !candidate {
			continue
		}
		if unverified, _ := payload["unverified"].(bool); !unverified {
			t.Fatalf("dreamer candidate missing unverified tag: %+v", payload)
		}
		if origin, _ := payload["origin"].(string); origin != "dreamer" {
			t.Fatalf("dreamer candidate origin = %q", origin)
		}
		switch node.Kind {
		case db.KindFact:
			candidateFactID = node.ID
			candidateFact = node
		case db.KindIntent:
			candidateIntentID = node.ID
		}
	}
	if candidateFactID == 0 || candidateIntentID == 0 {
		t.Fatalf("expected both dreamer candidate fact and intent, got fact=%d intent=%d", candidateFactID, candidateIntentID)
	}
	if candidateFact.Verified || candidateFact.ProvenanceToolResultID != "" {
		t.Fatalf("dreamer candidate fact must not be verified: %+v", candidateFact)
	}

	goalID, err := store.AddGoal(map[string]any{"text": "prove the dreamer candidate"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	toolSet := NewToolSet(store, "planner")
	toolSet.SetTaskID(task.ID)
	proved, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(
		fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"dreamer says so"}`, goalID, candidateFactID),
	), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !proved.IsError {
		t.Fatalf("prove_goal must reject an unverified Dreamer candidate: %s", proved.Flatten())
	}
	goal, err := store.GetNode(goalID)
	if err != nil || goal == nil || goal.State != "open" {
		t.Fatalf("rejected prove_goal changed goal state: %+v err=%v", goal, err)
	}

	second, err := NewDreamer(d).RunOnce(context.Background(), task.ID)
	if err != nil || second.Skipped {
		t.Fatalf("second dreamer run: %+v err=%v", second, err)
	}
	if second.Candidates != 0 {
		t.Fatalf("second run duplicated candidates: %+v", second)
	}
}

func TestDreamerDailyCapsBoundedBatchAndContextCancellation(t *testing.T) {
	t.Setenv(DreamerEnv, "1")
	d := testDB(t)
	t.Cleanup(func() { d.Close() })

	task := newRAGTestTask(t, d, "dreamer-caps", nil)
	store := d.Exploration(task.ExplorationID)
	for index := 0; index < 5; index++ {
		if _, err := store.AddNode(db.KindFact, map[string]any{
			"summary": "Repeated bounded batch fact",
			"detail":  fmt.Sprintf("copy %d", index),
		}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := PutDreamerSettings(context.Background(), d, task.ID, DreamerSettingsRequest{
		Enabled: true, DailyAttemptCap: 1, DailyTokenCap: 100000, Revision: "0",
	}); err != nil {
		t.Fatal(err)
	}
	bounded := NewDreamerWithLimits(d, 3, 1)
	first, err := bounded.RunOnce(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first.Examined > 3 || first.Candidates > 1 || first.Examined == 0 {
		t.Fatalf("dreamer batch was not bounded: %+v", first)
	}
	second, err := bounded.RunOnce(context.Background(), task.ID)
	if err != nil || !second.Skipped || !strings.Contains(second.Reason, "attempt cap") {
		t.Fatalf("daily attempt cap not enforced: %+v err=%v", second, err)
	}
	var batchCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_batches WHERE task_id=$1`, task.ID).Scan(&batchCount); err != nil {
		t.Fatal(err)
	}
	if batchCount != 1 {
		t.Fatalf("attempt-capped dreamer wrote %d batches, want 1", batchCount)
	}

	tokenTask := newRAGTestTask(t, d, "dreamer-token-cap", nil)
	tokenStore := d.Exploration(tokenTask.ExplorationID)
	for index := 0; index < 2; index++ {
		if _, err := tokenStore.AddNode(db.KindFact, map[string]any{
			"summary": "Repeated token capped fact with enough text to exceed one token",
		}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := PutDreamerSettings(context.Background(), d, tokenTask.ID, DreamerSettingsRequest{
		Enabled: true, DailyAttemptCap: 5, DailyTokenCap: 1, Revision: "0",
	}); err != nil {
		t.Fatal(err)
	}
	tokenRun, err := NewDreamer(d).RunOnce(context.Background(), tokenTask.ID)
	if err != nil || !tokenRun.Skipped || !strings.Contains(tokenRun.Reason, "token cap") {
		t.Fatalf("daily token cap not enforced: %+v err=%v", tokenRun, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_batches WHERE task_id=$1`, tokenTask.ID).Scan(&batchCount); err != nil {
		t.Fatal(err)
	}
	if batchCount != 0 {
		t.Fatalf("token-capped dreamer wrote %d batches, want 0", batchCount)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewDreamer(d).RunOnce(canceledCtx, task.ID); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled RunOnce error = %v, want context.Canceled", err)
	}

	loopCtx, stopLoop := context.WithCancel(context.Background())
	started := make(chan struct{})
	loopDone := make(chan error, 1)
	go func() {
		loopDone <- NewDreamer(d).RunBackground(loopCtx, time.Hour, func(ctx context.Context) ([]int64, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
	}()
	<-started
	stopLoop()
	select {
	case err := <-loopDone:
		if err != nil {
			t.Fatalf("RunBackground should return cleanly on cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunBackground did not stop after context cancellation")
	}
}
