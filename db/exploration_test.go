package db

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func mustExplorationIntent(t *testing.T, exploration *ExplorationStore, summary string) string {
	t.Helper()
	id, err := exploration.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustExplorationNode(t *testing.T, exploration *ExplorationStore, kind, summary string) string {
	t.Helper()
	id, err := exploration.AddNode(kind, map[string]any{"summary": summary}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustExplorationLink(t *testing.T, exploration *ExplorationStore, from, rel, to string) {
	t.Helper()
	if err := exploration.Link(from, rel, to); err != nil {
		t.Fatal(err)
	}
}

func setActivityCreatedAt(t *testing.T, store *Store, id string, at time.Time) {
	t.Helper()
	err := store.withTransaction("test set activity created", func(txApp core.App) error {
		record, err := txApp.FindRecordById("activity", id)
		if err != nil {
			return err
		}
		record.SetRaw("created", formatPBTime(at))
		return txApp.Save(record)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestExplorationFlow(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("test", "take over the test target")
	if err != nil {
		t.Fatal(err)
	}
	if len(expID) != 15 {
		t.Fatalf("exploration id length = %d, want 15", len(expID))
	}
	exploration := store.Exploration(expID)

	goal, err := exploration.AddGoal(map[string]any{"text": "getadmin", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exploration.AddIntent(map[string]any{"summary": "enumerate endpoints"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	secondIntent, err := exploration.AddIntent(map[string]any{"summary": "test idor"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	frontier, err := exploration.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(frontier) != 2 || frontier[0].ID != secondIntent {
		t.Fatalf("frontier order wrong: %+v", frontier)
	}

	claimed, err := exploration.ClaimIntent(secondIntent, "worker-1")
	if err != nil || !claimed {
		t.Fatalf("claim second intent: claimed=%v err=%v", claimed, err)
	}
	doubleClaim, err := exploration.ClaimIntent(secondIntent, "worker-2")
	if err != nil || doubleClaim {
		t.Fatalf("double-claim: claimed=%v err=%v", doubleClaim, err)
	}

	finding, err := exploration.AddNode(KindFinding, map[string]any{"vulnclass": "idor", "severity": "high"}, 9, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	mustExplorationLink(t, exploration, secondIntent, RelYields, finding)
	mustExplorationLink(t, exploration, finding, RelProves, goal)
	if err := exploration.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}

	lineageNodes, lineageEdges, err := exploration.FindingLineage(finding)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, node := range lineageNodes {
		seen[node.ID] = true
	}
	if len(lineageNodes) != 2 || !seen[finding] || !seen[secondIntent] || seen[goal] {
		t.Fatalf("lineage nodes: want intent+finding, got %+v", lineageNodes)
	}
	if len(lineageEdges) != 1 || lineageEdges[0].From != secondIntent || lineageEdges[0].To != finding || lineageEdges[0].Rel != RelYields {
		t.Fatalf("lineage edges: %+v", lineageEdges)
	}

	activityID, err := exploration.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_use", Tool: "Bash", Summary: "ran curl", Detail: "full output"})
	if err != nil {
		t.Fatal(err)
	}
	items, cursor, err := exploration.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || cursor != items[0].Seq || items[0].ID != activityID {
		t.Fatalf("activity list: items=%d cursor=%d id=%s", len(items), cursor, activityID)
	}
	detail, err := exploration.ActivityDetail(activityID)
	if err != nil || detail != "full output" {
		t.Fatalf("activity detail: %q err=%v", detail, err)
	}
	nextItems, _, err := exploration.ActivityList(nil, cursor, 100)
	if err != nil || len(nextItems) != 0 {
		t.Fatalf("incremental activity poll: %d err=%v", len(nextItems), err)
	}
	stats, err := exploration.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats[KindIntent] != 2 || stats[KindGoal] != 1 || stats[KindFinding] != 1 {
		t.Fatalf("stats: %+v", stats)
	}
	if err := exploration.UpdateGoalPayload(goal, "updated goal", "authz"); err != nil {
		t.Fatal(err)
	}
	updatedGoal, err := exploration.GetNode(goal)
	if err != nil || updatedGoal == nil || !strings.Contains(string(updatedGoal.Payload), "updated goal") {
		t.Fatalf("updated goal = %+v err=%v", updatedGoal, err)
	}
	firstSession, err := exploration.NewMainSession()
	if err != nil || firstSession.Seq != 1 {
		t.Fatalf("first main session = %+v err=%v", firstSession, err)
	}
	secondSession, err := exploration.NewMainSession()
	if err != nil || secondSession.Seq != 2 {
		t.Fatalf("second main session = %+v err=%v", secondSession, err)
	}
	if current, err := exploration.CurrentMainSeg(); err != nil || current != 2 {
		t.Fatalf("CurrentMainSeg = %d err=%v", current, err)
	}
	sessions, err := exploration.ListMainSessions()
	if err != nil || len(sessions) != 3 || sessions[0].Seq != 2 || sessions[1].Seq != 1 || sessions[2].Seq != 0 {
		t.Fatalf("ListMainSessions = %+v err=%v", sessions, err)
	}
	if err := exploration.DeleteGoal(goal); err != nil {
		t.Fatal(err)
	}
	if node, err := exploration.GetNode(goal); err != nil || node != nil {
		t.Fatalf("deleted goal still present: %+v err=%v", node, err)
	}
	if err := exploration.DeleteGoal(goal); err == nil {
		t.Fatal("deleting missing goal succeeded")
	}
	if err := exploration.UpdateGoalPayload("missinggoal0001", "text", ""); err == nil {
		t.Fatal("updating missing goal succeeded")
	}
}

func TestExplorationIntentPauseResumeAndCancelCleanup(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("test", "worker control cleanup")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	otherIntent := mustExplorationIntent(t, exploration, "keep intent")
	intentID := mustExplorationIntent(t, exploration, "cancel intent")
	claimed, err := exploration.ClaimIntent(intentID, "worker-control-test")
	if err != nil || !claimed {
		t.Fatalf("initial claim: claimed=%v err=%v", claimed, err)
	}
	if err := exploration.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
	frontier, err := exploration.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("paused intent %s entered frontier", intentID)
		}
	}
	if claimed, err := exploration.ClaimIntent(intentID, "worker-while-paused"); err != nil || claimed {
		t.Fatalf("paused claim: claimed=%v err=%v", claimed, err)
	}
	if err := exploration.SetIntentState(intentID, "open"); err != nil {
		t.Fatal(err)
	}
	if claimed, err := exploration.ClaimIntent(intentID, "worker-after-resume"); err != nil || !claimed {
		t.Fatalf("resumed claim: claimed=%v err=%v", claimed, err)
	}
	if err := exploration.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
	directFact := mustExplorationNode(t, exploration, KindFact, "remove fact")
	directFinding := mustExplorationNode(t, exploration, KindFinding, "remove finding")
	keptFact := mustExplorationNode(t, exploration, KindFact, "keep fact")
	mustExplorationLink(t, exploration, intentID, RelYields, directFact)
	mustExplorationLink(t, exploration, intentID, RelYields, directFinding)
	findingID, err := exploration.AddStandaloneFinding("", directFinding, "test", "cancelled finding", "high", "summary", "evidence", "worker", []string{})
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := exploration.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "result", Summary: "remove activity"})
	if err != nil {
		t.Fatal(err)
	}
	keptActivityID, err := exploration.AppendActivity(Activity{NodeID: &otherIntent, Worker: "other-worker", Kind: "result", Summary: "keep activity"})
	if err != nil {
		t.Fatal(err)
	}
	cleanup, err := exploration.CancelIntent(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 || cleanup.Findings != 1 || cleanup.Activities != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	for _, nodeID := range []string{intentID, directFact, directFinding} {
		node, err := exploration.GetNode(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if node != nil {
			t.Fatalf("node %s survived cancellation", nodeID)
		}
	}
	for _, nodeID := range []string{otherIntent, keptFact} {
		node, err := exploration.GetNode(nodeID)
		if err != nil || node == nil {
			t.Fatalf("unrelated node %s removed: node=%v err=%v", nodeID, node, err)
		}
	}
	assertCount := func(query string, want int, params dbx.Params) {
		t.Helper()
		var got int
		if err := store.NonconcurrentDB().NewQuery(query).Bind(params).Row(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("query count=%d, want %d: %s", got, want, query)
		}
	}
	assertCount(`SELECT COUNT(*) FROM findings WHERE id = {:id}`, 0, dbx.Params{"id": findingID})
	assertCount(`SELECT COUNT(*) FROM activity WHERE id = {:id}`, 0, dbx.Params{"id": activityID})
	assertCount(`SELECT COUNT(*) FROM activity WHERE id = {:id}`, 1, dbx.Params{"id": keptActivityID})
	assertCount(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id = {:exp} AND (src_id = {:id} OR dst_id = {:id})`, 0,
		dbx.Params{"exp": expID, "id": intentID})
	if _, err := exploration.CancelIntent(intentID); err == nil {
		t.Fatal("second cancellation unexpectedly succeeded")
	}
	softIntent := mustExplorationIntent(t, exploration, "soft delete intent")
	if err := exploration.SetIntentState(softIntent, "paused"); err != nil {
		t.Fatal(err)
	}
	summary, err := exploration.SoftDeleteIntent(softIntent, "wrong direction")
	if err != nil || summary != "soft delete intent" {
		t.Fatalf("SoftDeleteIntent = %q err=%v", summary, err)
	}
	softNode, err := exploration.GetNode(softIntent)
	if err != nil || softNode == nil || softNode.State != StateIntentDeleted || softNode.DeleteReason != "wrong direction" {
		t.Fatalf("soft-deleted node = %+v err=%v", softNode, err)
	}
	if _, err := exploration.SoftDeleteIntent(softIntent, "again"); err == nil {
		t.Fatal("second soft delete succeeded")
	}
	blockedIntent := mustExplorationIntent(t, exploration, "blocked intent")
	if err := exploration.SetIntentState(blockedIntent, "blocked"); err != nil {
		t.Fatal(err)
	}
	if reopened, err := exploration.ReopenBlockedIntents(); err != nil || reopened != 1 {
		t.Fatalf("ReopenBlockedIntents = %d err=%v", reopened, err)
	}
	if reopened, err := exploration.ReopenIntent(blockedIntent); err != nil || reopened {
		t.Fatalf("ReopenIntent on open = %v err=%v", reopened, err)
	}
	if err := exploration.SetIntentState(blockedIntent, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if reopened, err := exploration.ReopenIntent(blockedIntent); err != nil || !reopened {
		t.Fatalf("ReopenIntent on exhausted = %v err=%v", reopened, err)
	}
}

func TestExplorationNodesPageSearch(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("test", "id search")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	target, err := exploration.AddNode(KindFact, map[string]any{"summary": "needle-alpha"}, 0, "confirmed", "worker-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := exploration.AddNode(KindFact, map[string]any{"summary": "unrelated-beta"}, 0, "confirmed", "worker-b", nil)
	if err != nil {
		t.Fatal(err)
	}
	onlyTarget := func(label, query string) {
		t.Helper()
		nodes, total, err := exploration.NodesPage(NodeFilter{Query: query}, 1, 50)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if total != 1 || len(nodes) != 1 || nodes[0].ID != target {
			t.Fatalf("%s: query=%q total=%d nodes=%+v, want single node %s", label, query, total, nodes, target)
		}
	}
	onlyTarget("bare id", target)
	onlyTarget("hash id", "#"+target)
	onlyTarget("payload", "needle-alpha")
	if nodes, total, err := exploration.NodesPage(NodeFilter{Query: other + "none"}, 1, 50); err != nil || total != 0 || len(nodes) != 0 {
		t.Fatalf("missing id: total=%d nodes=%+v err=%v", total, nodes, err)
	}
}

func TestExplorationActivityPageSessions(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("test", "activity pagination")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentA := mustExplorationIntent(t, exploration, "intent A")
	intentB := mustExplorationIntent(t, exploration, "intent B")
	for range 12 {
		for _, activity := range []Activity{
			{Worker: "mainagent", Kind: "text", Summary: "m"},
			{Worker: "planner", Kind: "text", Summary: "p"},
			{NodeID: &intentA, Worker: "work#1", Kind: "text", Summary: "a"},
		} {
			if _, err := exploration.AppendActivity(activity); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 14 {
		if _, err := exploration.AppendActivity(Activity{NodeID: &intentA, Worker: "work#1", Kind: "text", Summary: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		if _, err := exploration.AppendActivity(Activity{NodeID: &intentB, Worker: "work#2", Kind: "text", Summary: "b"}); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := exploration.ActivityMaxID()
	if err != nil {
		t.Fatal(err)
	}
	collect := func(filter ActivitySessionFilter, pageSize int) []Activity {
		t.Helper()
		var all []Activity
		before := int64(0)
		seen := map[string]bool{}
		for {
			items, hasMore, err := exploration.ActivityPage(filter, before, pageSize)
			if err != nil {
				t.Fatal(err)
			}
			for index := 1; index < len(items); index++ {
				if items[index-1].Seq >= items[index].Seq {
					t.Fatalf("page not ascending: %d >= %d", items[index-1].Seq, items[index].Seq)
				}
			}
			for _, item := range items {
				if seen[item.ID] {
					t.Fatalf("duplicate activity %s across pages", item.ID)
				}
				seen[item.ID] = true
			}
			all = append(append([]Activity{}, items...), all...)
			if !hasMore || len(items) == 0 {
				break
			}
			before = items[0].Seq
		}
		return all
	}
	if got := len(collect(ActivitySessionFilter{Worker: "mainagent"}, 5)); got != 12 {
		t.Fatalf("main count = %d, want 12", got)
	}
	if got := len(collect(ActivitySessionFilter{Worker: "planner"}, 4)); got != 12 {
		t.Fatalf("plan count = %d, want 12", got)
	}
	workerA := collect(ActivitySessionFilter{NodeID: &intentA}, 6)
	if len(workerA) != 26 {
		t.Fatalf("workerA count = %d, want 26", len(workerA))
	}
	if got := len(collect(ActivitySessionFilter{NodeID: &intentB}, 2)); got != 4 {
		t.Fatalf("workerB count = %d, want 4", got)
	}
	if snapshot < workerA[len(workerA)-1].Seq {
		t.Fatalf("snapshot %d < workerA max %d", snapshot, workerA[len(workerA)-1].Seq)
	}
}

func TestExplorationTokenStatsBySession(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("token sessions", "aggregate complete session history")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "worker session")
	factID := mustExplorationNode(t, exploration, KindFact, "not a worker")
	otherExpID, err := store.CreateExploration("other token sessions", "foreign intent must not match")
	if err != nil {
		t.Fatal(err)
	}
	foreignIntentID := mustExplorationIntent(t, store.Exploration(otherExpID), "foreign worker")

	appendResult := func(nodeID *string, worker string, input, output, read, write int) {
		t.Helper()
		if _, err := exploration.AppendActivity(Activity{
			NodeID: nodeID, Worker: worker, Kind: "result",
			InputTokens: &input, OutputTokens: &output, CacheReadTokens: &read, CacheWriteTokens: &write,
		}); err != nil {
			t.Fatal(err)
		}
	}
	appendResult(nil, "mainagent", 11, 12, 13, 14)
	appendResult(nil, "planner", 21, 22, 23, 24)
	const completedRuns = 25
	for index := 0; index < completedRuns; index++ {
		appendResult(&intentID, fmt.Sprintf("work#%d", index%3+1), 1, 2, 3, 4)
	}
	appendResult(&factID, "work#fact", 31, 32, 33, 34)
	appendResult(nil, "work#missing-node", 41, 42, 43, 44)
	appendResult(&foreignIntentID, "work#foreign", 51, 52, 53, 54)
	ignoredInput := 1000
	if _, err := exploration.AppendActivity(Activity{NodeID: &intentID, Worker: "work#1", Kind: "usage", InputTokens: &ignoredInput}); err != nil {
		t.Fatal(err)
	}
	sessions, err := exploration.TokenStatsBySession()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]SessionTokenUsage{}
	for _, usage := range sessions {
		got[usage.Session] = usage
	}
	if len(got) != 3 {
		t.Fatalf("sessions = %+v, want main/plan/local intent", sessions)
	}
	assertSessionTokens(t, got["main:0"], "main:0", 11, 12, 13, 14)
	assertSessionTokens(t, got["plan"], "plan", 21, 22, 23, 24)
	assertSessionTokens(t, got["intent:"+intentID], "intent:"+intentID,
		completedRuns, completedRuns*2, completedRuns*3, completedRuns*4)
	workers, err := exploration.TokenStatsByWorker()
	if err != nil || len(workers) != 8 {
		t.Fatalf("workers = %d %+v err=%v", len(workers), workers, err)
	}
	total, err := exploration.TokenTotal()
	if err != nil {
		t.Fatal(err)
	}
	assertTokenUsage(t, total,
		11+21+completedRuns+31+41+51,
		12+22+completedRuns*2+32+42+52,
		13+23+completedRuns*3+33+43+53,
		14+24+completedRuns*4+34+44+54)
}

func assertSessionTokens(t *testing.T, got SessionTokenUsage, session string, input, output, read, write int) {
	t.Helper()
	if got.Session != session || got.InputTokens != input || got.OutputTokens != output ||
		got.CacheReadTokens != read || got.CacheWriteTokens != write {
		t.Fatalf("session %q = %+v, want %d/%d/%d/%d", session, got, input, output, read, write)
	}
}

func assertTokenUsage(t *testing.T, got TokenUsage, input, output, read, write int) {
	t.Helper()
	if got.InputTokens != input || got.OutputTokens != output ||
		got.CacheReadTokens != read || got.CacheWriteTokens != write {
		t.Fatalf("token total = %+v, want %d/%d/%d/%d", got, input, output, read, write)
	}
}

func TestExplorationInheritedActivityBoundary(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("source activity boundary", "source activity boundary")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "source work")
	appendStep := func(kind, summary string) string {
		t.Helper()
		id, err := exploration.AppendActivity(Activity{
			NodeID: &intentID, Worker: "worker", Kind: kind, Summary: summary, Detail: summary + " detail",
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	textID := appendStep("text", "shared text")
	thinkingID := appendStep("thinking", "private reasoning")
	usageID := appendStep("usage", "private accounting")
	resultID := appendStep("result", "shared result")
	if err := exploration.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	page, more, err := exploration.ActivityPageForTerminalIntent(intentID, 0, 10)
	if err != nil || more || len(page) != 2 || page[0].ID != textID || page[1].ID != resultID {
		t.Fatalf("terminal page: page=%+v more=%v err=%v", page, more, err)
	}
	list, cursor, err := exploration.ActivityListForTerminalIntent(intentID, 0, 10)
	if err != nil || len(list) != 2 || cursor != list[1].Seq {
		t.Fatalf("terminal list: list=%+v cursor=%d err=%v", list, cursor, err)
	}
	trace, err := exploration.ActivityTraceForTerminalIntent(intentID, 10)
	if err != nil || len(trace) != 2 {
		t.Fatalf("terminal trace: trace=%+v err=%v", trace, err)
	}
	hits, err := exploration.ActivityTraceSearchForTerminalIntent(intentID, "shared", 10)
	if err != nil || len(hits) != 2 {
		t.Fatalf("terminal search: hits=%+v err=%v", hits, err)
	}
	details, err := exploration.ActivityByIDsForTerminalIntents([]string{textID, thinkingID, usageID, resultID})
	if err != nil || len(details) != 2 || details[0].ID != textID || details[1].ID != resultID {
		t.Fatalf("terminal detail: details=%+v err=%v", details, err)
	}
	if err := exploration.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	if page, _, err := exploration.ActivityPageForTerminalIntent(intentID, 0, 10); err != nil || len(page) != 0 {
		t.Fatalf("reopened page leaked: %+v err=%v", page, err)
	}
	if list, _, err := exploration.ActivityListForTerminalIntent(intentID, 0, 10); err != nil || len(list) != 0 {
		t.Fatalf("reopened list leaked: %+v err=%v", list, err)
	}
	if details, err := exploration.ActivityByIDsForTerminalIntents([]string{textID, resultID}); err != nil || len(details) != 0 {
		t.Fatalf("reopened details leaked: %+v err=%v", details, err)
	}
}

func TestExplorationDirectSourceReadView(t *testing.T) {
	store := OpenTest(t)
	grandExploration, err := store.CreateExploration("grand", "grand goal")
	if err != nil {
		t.Fatal(err)
	}
	sourceExploration, err := store.CreateExploration("source", "source goal")
	if err != nil {
		t.Fatal(err)
	}
	currentExploration, err := store.CreateExploration("current", "current goal")
	if err != nil {
		t.Fatal(err)
	}
	grandTask := createTestTask(t, store, "grand source", grandExploration)
	sourceTask := createTestTask(t, store, "direct source", sourceExploration)
	currentTask := createTestTask(t, store, "current", currentExploration)
	for _, relation := range [][2]string{{currentTask, sourceTask}, {sourceTask, grandTask}} {
		if _, err := store.NonconcurrentDB().Insert("task_relations", dbx.Params{
			"id":             core.GenerateDefaultRandomId(),
			"task_id":        relation[0],
			"source_task_id": relation[1],
			"created":        pbNow(),
		}).Execute(); err != nil {
			t.Fatal(err)
		}
	}
	grandStore := store.Exploration(grandExploration)
	sourceStore := store.Exploration(sourceExploration)
	currentStore := store.Exploration(currentExploration)
	grandFact := mustExplorationNode(t, grandStore, KindFact, "grand-only fact")
	sourceFact := mustExplorationNode(t, sourceStore, KindFact, "direct source fact")
	sourceFinding := mustExplorationNode(t, sourceStore, KindFinding, "direct source finding")
	sourceIntent := mustExplorationIntent(t, sourceStore, "source work")
	mustExplorationLink(t, sourceStore, sourceIntent, RelYields, sourceFinding)
	currentIntent := mustExplorationIntent(t, currentStore, "current work")
	currentFact := mustExplorationNode(t, currentStore, KindFact, "current fact")

	sources, err := currentStore.DirectSourceStores()
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 || sources[0].Task.TaskID != sourceTask {
		t.Fatalf("want only direct source %s, got %+v", sourceTask, sources)
	}
	frontier, err := currentStore.Frontier(20)
	if err != nil || len(frontier) != 1 || frontier[0].ID != currentIntent {
		t.Fatalf("local frontier: %+v err=%v", frontier, err)
	}
	if claimed, err := currentStore.ClaimIntent(sourceIntent, "wrong"); err != nil || claimed {
		t.Fatalf("source intent claimable: claimed=%v err=%v", claimed, err)
	}
	if got, err := currentStore.GetNodeWithSources(sourceIntent); err != nil || got != nil {
		t.Fatalf("live source intent readable: %+v err=%v", got, err)
	}
	if got, err := currentStore.ListByKindWithSources(KindIntent, 100); err != nil || len(got) != 1 || got[0].ID != currentIntent {
		t.Fatalf("live source intent leaked: %+v err=%v", got, err)
	}
	if got, err := currentStore.FindingIntentsWithSources(); err != nil || got[sourceFinding] != "" {
		t.Fatalf("live source finding lineage leaked: %+v err=%v", got, err)
	}
	facts, err := currentStore.ListByKindWithSources(KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	seenCurrent, seenSource, seenGrand := false, false, false
	for _, fact := range facts {
		switch fact.ID {
		case currentFact:
			seenCurrent = !fact.Inherited && fact.SourceTaskID == ""
		case sourceFact:
			seenSource = fact.Inherited && fact.SourceTaskID == sourceTask
		case grandFact:
			seenGrand = true
		}
	}
	if !seenCurrent || !seenSource || seenGrand {
		t.Fatalf("direct source fact view: current=%v source=%v grand=%v", seenCurrent, seenSource, seenGrand)
	}
	gotSource, err := currentStore.GetNodeWithSources(sourceFact)
	if err != nil || gotSource == nil || !gotSource.Inherited || gotSource.SourceTaskID != sourceTask {
		t.Fatalf("source node lookup: %+v err=%v", gotSource, err)
	}
	if gotGrand, err := currentStore.GetNodeWithSources(grandFact); err != nil || gotGrand != nil {
		t.Fatalf("indirect source visible: %+v err=%v", gotGrand, err)
	}
	if err := currentStore.SetNodeState(sourceFact, "dismissed"); err != nil {
		t.Fatal(err)
	}
	unchanged, err := sourceStore.GetNode(sourceFact)
	if err != nil || unchanged == nil || unchanged.State != "confirmed" {
		t.Fatalf("inherited fact mutated: %+v err=%v", unchanged, err)
	}
	if err := sourceStore.SetIntentState(sourceIntent, "done"); err != nil {
		t.Fatal(err)
	}
	if got, err := currentStore.GetNodeWithSources(sourceIntent); err != nil || got == nil || !got.Inherited {
		t.Fatalf("terminal source intent not visible: %+v err=%v", got, err)
	}
	if got, err := currentStore.FindingIntentsWithSources(); err != nil || got[sourceFinding] != sourceIntent {
		t.Fatalf("terminal source finding lineage missing: %+v err=%v", got, err)
	}
}

func TestExplorationCancelIntentTokenRollup(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("cancel token rollup", "preserve consumed tokens")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "cancelled")
	claimed, err := exploration.ClaimIntent(intentID, "work#1")
	if err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	baselineDaily, err := store.TokenDailyAll(30)
	if err != nil {
		t.Fatal(err)
	}
	baseline := map[string]DailyTokenBucket{}
	for _, bucket := range baselineDaily {
		baseline[bucket.Day] = bucket
	}
	now := time.Now().UTC()
	atUTCNoon := func(daysAgo int) time.Time {
		at := now.AddDate(0, 0, -daysAgo)
		return time.Date(at.Year(), at.Month(), at.Day(), 12, 0, 0, 0, time.UTC)
	}
	appendUsage := func(kind string, at time.Time, input, output, read, write *int) {
		t.Helper()
		activityID, err := exploration.AppendActivity(Activity{
			NodeID: &intentID, Worker: "work#1", Kind: kind,
			InputTokens: input, OutputTokens: output, CacheReadTokens: read, CacheWriteTokens: write,
		})
		if err != nil {
			t.Fatal(err)
		}
		setActivityCreatedAt(t, store, activityID, at)
	}
	values := func(input, output, read, write int) (*int, *int, *int, *int) {
		return &input, &output, &read, &write
	}
	authoritativeDay := atUTCNoon(6)
	fallbackDay := atUTCNoon(4)
	trailingDay := atUTCNoon(2)
	input, output, read, write := values(100, 100, 100, 100)
	appendUsage("usage", atUTCNoon(7), input, output, read, write)
	input, output, read, write = values(10, 11, 12, 13)
	appendUsage("result", authoritativeDay, input, output, read, write)
	input, output, read, write = values(20, 21, 22, 23)
	appendUsage("usage", atUTCNoon(5), input, output, read, write)
	appendUsage("result", fallbackDay, nil, nil, nil, nil)
	input, output, read, write = values(30, 31, 32, 33)
	appendUsage("usage", trailingDay, input, output, read, write)

	beforeDaily, err := store.TokenDailyAll(30)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]DailyTokenBucket{}
	for _, bucket := range beforeDaily {
		before[bucket.Day] = bucket
	}
	assertDaily := func(source map[string]DailyTokenBucket, at time.Time, input, output, read int) {
		t.Helper()
		day := at.Format(time.DateOnly)
		actual, initial := source[day], baseline[day]
		if actual.InputTokens-initial.InputTokens != input ||
			actual.OutputTokens-initial.OutputTokens != output ||
			actual.CacheReadTokens-initial.CacheReadTokens != read {
			t.Fatalf("token delta for %s = %d/%d/%d, want %d/%d/%d", day,
				actual.InputTokens-initial.InputTokens,
				actual.OutputTokens-initial.OutputTokens,
				actual.CacheReadTokens-initial.CacheReadTokens,
				input, output, read)
		}
	}
	assertDaily(before, authoritativeDay, 10, 11, 12)
	assertDaily(before, fallbackDay, 0, 0, 0)
	assertDaily(before, trailingDay, 0, 0, 0)
	if err := exploration.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}
	cleanup, err := exploration.CancelIntent(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Activities != 5 {
		t.Fatalf("deleted activities=%d, want 5", cleanup.Activities)
	}
	total, err := exploration.TokenTotal()
	if err != nil {
		t.Fatal(err)
	}
	assertTokenUsage(t, total, 60, 63, 66, 69)
	sessions, err := exploration.TokenStatsBySession()
	if err != nil || len(sessions) != 0 {
		t.Fatalf("cancelled intent leaked into sessions: %+v err=%v", sessions, err)
	}
	afterDaily, err := store.TokenDailyAll(30)
	if err != nil {
		t.Fatal(err)
	}
	after := map[string]DailyTokenBucket{}
	for _, bucket := range afterDaily {
		after[bucket.Day] = bucket
	}
	assertDaily(after, authoritativeDay, 10, 11, 12)
	assertDaily(after, fallbackDay, 20, 21, 22)
	assertDaily(after, trailingDay, 30, 31, 32)
	var rollups, datedRollups int
	if err := store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*), COALESCE(SUM(CASE WHEN json_extract(metadata, '$.token_day') = substr(created, 1, 10) THEN 1 ELSE 0 END), 0)
FROM activity
WHERE exploration_id = {:exp} AND worker = 'token-ledger' AND kind = 'result'
  AND json_extract(metadata, '$.cancelled_intent_id') = {:intent}`).Bind(dbx.Params{
		"exp": expID, "intent": intentID,
	}).Row(&rollups, &datedRollups); err != nil {
		t.Fatal(err)
	}
	if rollups != 3 || datedRollups != 3 {
		t.Fatalf("rollups=%d dated=%d, want 3/3", rollups, datedRollups)
	}
}

func TestExplorationCancelIntentPreservesSharedOutputs(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("shared intent output", "preserve shared facts and findings")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	first := mustExplorationIntent(t, exploration, "first")
	second := mustExplorationIntent(t, exploration, "second")
	fact := mustExplorationNode(t, exploration, KindFact, "shared fact")
	finding := mustExplorationNode(t, exploration, KindFinding, "shared finding")
	for _, intentID := range []string{first, second} {
		mustExplorationLink(t, exploration, intentID, RelYields, fact)
		mustExplorationLink(t, exploration, intentID, RelYields, finding)
	}
	if claimed, err := exploration.ClaimIntent(first, "work#1"); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	if err := exploration.SetIntentState(first, "paused"); err != nil {
		t.Fatal(err)
	}
	cleanup, err := exploration.CancelIntent(first)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 0 || cleanup.Findings != 0 {
		t.Fatalf("cleanup=%+v, want only cancelled intent", cleanup)
	}
	for _, nodeID := range []string{fact, finding} {
		node, err := exploration.GetNode(nodeID)
		if err != nil || node == nil {
			t.Fatalf("shared node %s removed: %+v err=%v", nodeID, node, err)
		}
	}
}

func TestExplorationGraphValidationAndSequence(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("validation", "validate graph invariants")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	if _, err := exploration.AddNode(KindFact, map[string]any{"summary": "bad"}, 0, "done", "worker", nil); err == nil {
		t.Fatal("invalid fact state accepted")
	}
	if _, err := exploration.AddNode("bogus", map[string]any{"summary": "bad"}, 0, "open", "worker", nil); err == nil {
		t.Fatal("invalid node kind accepted")
	}
	node, err := exploration.AddNode(KindFact, map[string]any{"summary": "valid"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := exploration.AddFactNode(map[string]any{"summary": "provenant"}, 2, "confirmed", nil, FactProvenance{
		Source: "tool_output", Origin: "worker", ToolResultID: "tool-result-1", Verified: true, VerificationNote: "checked",
	})
	if err != nil {
		t.Fatal(err)
	}
	factNode, err := exploration.GetNode(factID)
	if err != nil || factNode == nil || factNode.Source != "tool_output" || factNode.ProvenanceToolResultID != "tool-result-1" || !factNode.Verified {
		t.Fatalf("fact provenance node = %+v err=%v", factNode, err)
	}
	if err := exploration.Link(node, RelYields, node); err == nil {
		t.Fatal("self-loop edge accepted")
	}
	if err := exploration.Link(node, "bogus", "other"); err == nil {
		t.Fatal("invalid relation accepted")
	}
	firstID, err := exploration.AppendActivity(Activity{Worker: "worker", Kind: "text", Summary: "first"})
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := exploration.AppendActivity(Activity{Worker: "worker", Kind: "text", Summary: "second"})
	if err != nil {
		t.Fatal(err)
	}
	seqByID := func(id string) int64 {
		t.Helper()
		var seq int64
		if err := store.NonconcurrentDB().NewQuery(`SELECT seq FROM activity WHERE id = {:id}`).Bind(dbx.Params{"id": id}).Row(&seq); err != nil {
			t.Fatal(err)
		}
		return seq
	}
	firstSeq, secondSeq := seqByID(firstID), seqByID(secondID)
	if secondSeq <= firstSeq {
		t.Fatalf("activity seq did not increase: %d <= %d", secondSeq, firstSeq)
	}
	if err := store.RunInTransaction(func(txApp core.App) error {
		record, err := txApp.FindRecordById("activity", secondID)
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	}); err != nil {
		t.Fatal(err)
	}
	thirdID, err := exploration.AppendActivity(Activity{Worker: "worker", Kind: "text", Summary: "third"})
	if err != nil {
		t.Fatal(err)
	}
	if thirdSeq := seqByID(thirdID); thirdSeq <= secondSeq {
		t.Fatalf("activity seq reused after delete: %d <= %d", thirdSeq, secondSeq)
	}
}

func TestExplorationConstraints(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("constraints", "constraints")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	if _, err := exploration.AddConstraint("bogus", "x", ""); err == nil {
		t.Fatal("invalid constraint kind accepted")
	}
	denyID, err := exploration.AddConstraint("deny", "no destructive writes", "human")
	if err != nil {
		t.Fatal(err)
	}
	allowID, err := exploration.AddConstraint("allow", "read only endpoints", "")
	if err != nil {
		t.Fatal(err)
	}
	constraints, err := exploration.ListConstraints()
	if err != nil || len(constraints) != 2 || constraints[0].ID != allowID || constraints[1].ID != denyID {
		t.Fatalf("constraint order: %+v err=%v", constraints, err)
	}
	if constraints[1].Origin != "human" || constraints[0].Origin != "system" {
		t.Fatalf("constraint origins: %+v", constraints)
	}
	if err := exploration.UpdateConstraint(allowID, "deny", "updated text"); err != nil {
		t.Fatal(err)
	}
	if err := exploration.UpdateConstraint("missing", "allow", "text"); err == nil {
		t.Fatal("missing constraint update accepted")
	}
	if err := exploration.DeleteConstraint(allowID); err != nil {
		t.Fatal(err)
	}
	if err := exploration.DeleteConstraint(allowID); err == nil {
		t.Fatal("missing constraint delete accepted")
	}
}
