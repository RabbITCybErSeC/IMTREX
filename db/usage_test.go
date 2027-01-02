package db

import "testing"

func TestSkillUsageLedger(t *testing.T) {
	store := OpenTest(t)
	const (
		skillA  = "zz-test-skill-a"
		missing = "zz-test-skill-missing"
	)
	rows := []*SkillUsage{
		{Skill: skillA, AgentKey: "worker", TaskID: "task-991", ExplorationID: "exp-5", IntentID: "intent-7", ArgsLen: 12, Found: true},
		{Skill: skillA, AgentKey: "worker", TaskID: "task-991", ExplorationID: "exp-5", Found: true},
		{Skill: skillA, AgentKey: "planner", TaskID: "task-992", ExplorationID: "exp-6", Found: true},
		{Skill: skillA, AgentKey: "chatbot", SessionID: "conv-1", Found: true},
		{Skill: missing, AgentKey: "worker", TaskID: "task-991", Found: false},
		{Skill: missing, AgentKey: "worker", TaskID: "task-991", Found: false},
	}
	for _, row := range rows {
		if err := store.InsertSkillUsage(row); err != nil {
			t.Fatalf("insert %s: %v", row.Skill, err)
		}
	}
	stats, err := store.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	var got *SkillStat
	for index := range stats {
		if stats[index].Skill == skillA {
			got = &stats[index]
		}
		if stats[index].Skill == missing {
			t.Fatalf("misses must not appear in SkillStats: %+v", stats[index])
		}
	}
	if got == nil {
		t.Fatalf("skill %s absent from SkillStats", skillA)
	}
	if got.Calls != 4 || got.Tasks != 2 || len(got.Agents) != 3 || got.LastUsed == nil {
		t.Fatalf("skill stats = %+v", got)
	}
	misses, err := store.MissingSkillStats(10)
	if err != nil {
		t.Fatal(err)
	}
	missCalls := 0
	for _, miss := range misses {
		if miss.Skill == missing {
			missCalls = miss.Calls
		}
	}
	if missCalls != 2 {
		t.Fatalf("missing calls = %d, want 2", missCalls)
	}
	calls, err := store.RecentSkillCalls(skillA, 10)
	if err != nil || len(calls) != 4 {
		t.Fatalf("recent calls = %+v err=%v", calls, err)
	}
	for index := 1; index < len(calls); index++ {
		if calls[index].TS.After(calls[index-1].TS) {
			t.Fatalf("recent calls not newest-first at %d: %+v", index, calls)
		}
	}
	byTask, err := store.SkillCallsByTask("task-991")
	if err != nil {
		t.Fatal(err)
	}
	taskCalls := 0
	for _, stat := range byTask {
		if stat.Skill == skillA {
			taskCalls = stat.Calls
		}
		if stat.Skill == missing {
			t.Fatalf("misses must not appear in SkillCallsByTask: %+v", stat)
		}
	}
	if taskCalls != 2 {
		t.Fatalf("task calls = %d, want 2", taskCalls)
	}
}

func TestToolUsageLedger(t *testing.T) {
	store := OpenTest(t)
	const (
		toolA = "zz_test_tool_usage_a"
		toolB = "zz_test_tool_usage_b"
	)
	rows := []*ToolUsage{
		{ToolKey: toolA, AgentKey: "worker", TaskID: "task-991", ExplorationID: "exp-5", IntentID: "intent-7"},
		{ToolKey: toolA, AgentKey: "planner", TaskID: "task-992", ExplorationID: "exp-6"},
		{ToolKey: toolA, AgentKey: "chatbot", SessionID: "conv-1"},
		{ToolKey: toolB, AgentKey: "worker", TaskID: "task-991"},
	}
	for _, row := range rows {
		if err := store.InsertToolUsage(row); err != nil {
			t.Fatalf("insert %s: %v", row.ToolKey, err)
		}
	}
	counts, err := store.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if counts[toolA] != 3 || counts[toolB] != 1 {
		t.Fatalf("tool usage counts = %+v", counts)
	}
}
