package db

import "testing"

func TestLLMUsageLedgerAndAggregates(t *testing.T) {
	store := OpenTest(t)
	if err := store.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	rows := []*LLMUsage{
		{TaskID: "task-a", ExplorationID: "exp-a", Worker: "planner", Model: "model-one", ProfileName: "profile-one", InputTokens: 100, OutputTokens: 20, CacheRead: 5, CacheWrite: 3, Status: "ok"},
		{TaskID: "task-a", ExplorationID: "exp-a", Worker: "worker", Model: "model-two", ProfileName: "profile-two", InputTokens: 200, OutputTokens: 50, Status: "ok"},
		{TaskID: "task-a", ExplorationID: "exp-a", Worker: "judge", Model: "model-one", ProfileName: "profile-one", InputTokens: 10, OutputTokens: 2, Status: "error"},
		{TaskID: "task-b", ExplorationID: "exp-b", Worker: "worker", Model: "model-one", ProfileName: "profile-one", InputTokens: 50, OutputTokens: 5, Status: "ok"},
		{TaskID: "task-b", ExplorationID: "exp-b", Worker: "judge", Model: "model-two", ProfileName: "profile-two", InputTokens: 20, OutputTokens: 4, Status: "ok"},
	}
	for _, row := range rows {
		if err := store.InsertLLMUsage(row); err != nil {
			t.Fatalf("insert llm usage: %v", err)
		}
	}
	byModel, err := store.TokenByModel("task-a")
	if err != nil || len(byModel) != 2 {
		t.Fatalf("TokenByModel = %+v err=%v", byModel, err)
	}
	if byModel[0].Model != "model-two" || byModel[0].Calls != 1 || byModel[0].InputTokens != 200 || byModel[0].OutputTokens != 50 {
		t.Fatalf("first model stats = %+v", byModel[0])
	}
	if byModel[1].Model != "model-one" || byModel[1].Calls != 2 || byModel[1].InputTokens != 110 ||
		byModel[1].OutputTokens != 22 || byModel[1].CacheReadTokens != 5 || byModel[1].CacheWriteTokens != 3 {
		t.Fatalf("second model stats = %+v", byModel[1])
	}
	profiles, err := store.UsageByProfile()
	if err != nil || len(profiles) != 2 {
		t.Fatalf("UsageByProfile = %+v err=%v", profiles, err)
	}
	if profiles[0].ProfileName != "profile-two" || profiles[0].Calls != 2 || profiles[0].Tasks != 2 {
		t.Fatalf("profile two = %+v", profiles[0])
	}
	if profiles[1].ProfileName != "profile-one" || profiles[1].Calls != 3 || profiles[1].Tasks != 2 ||
		profiles[1].InputTokens != 160 || profiles[1].OutputTokens != 27 ||
		profiles[1].CacheReadTokens != 5 || profiles[1].CacheWriteTokens != 3 {
		t.Fatalf("profile one = %+v", profiles[1])
	}
	daily, err := store.UsageDaily(30)
	if err != nil || len(daily) != 2 {
		t.Fatalf("UsageDaily = %+v err=%v", daily, err)
	}
	judge, err := store.JudgeUsageStats(30)
	if err != nil || judge.Calls != 2 || judge.InputTokens != 30 || judge.OutputTokens != 6 || len(judge.Daily) != 1 {
		t.Fatalf("JudgeUsageStats = %+v err=%v", judge, err)
	}
	validID := "abcdefghij01234"
	if got := ParseExpID(validID); got != validID {
		t.Fatalf("ParseExpID valid = %q", got)
	}
	if got := ParseExpID("not-an-id"); got != "" {
		t.Fatalf("ParseExpID invalid = %q", got)
	}
}

func TestLLMRecordsCRUD(t *testing.T) {
	store := OpenTest(t)
	if err := store.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	records := []*LLMRecord{
		{Model: "m1", ProfileName: "p1", SessionID: "session-one", TaskID: "task-a", Worker: "worker", LatencyMs: 15, InputTokens: 10, OutputTokens: 5, Status: "ok", RequestBody: `{"a":1}`, ResponseBody: `{"b":2}`, RawRequest: "raw-req", RawResponse: "raw-resp"},
		{Model: "m2", ProfileName: "p2", SessionID: "session-two", TaskID: "task-a", Worker: "planner", LatencyMs: 25, InputTokens: 20, OutputTokens: 10, Status: "error", Error: "boom"},
		{Model: "m1", ProfileName: "p1", SessionID: "session-three", TaskID: "task-b", Worker: "worker", LatencyMs: 35, InputTokens: 30, OutputTokens: 15, Status: "ok"},
	}
	for _, record := range records {
		if err := store.InsertLLMRecord(record); err != nil {
			t.Fatalf("insert llm record: %v", err)
		}
	}
	all, total, err := store.ListLLMRecords("", "", "", 0, 50)
	if err != nil || total != 3 || len(all) != 3 {
		t.Fatalf("ListLLMRecords = %d %+v err=%v", total, all, err)
	}
	for index := 1; index < len(all); index++ {
		if all[index].ID == "" || all[index-1].ID == all[index].ID {
			t.Fatalf("invalid llm record ordering: %+v", all)
		}
	}
	filtered, total, err := store.ListLLMRecords("m1", "session-one", "task-a", 0, 50)
	if err != nil || total != 1 || len(filtered) != 1 || filtered[0].SessionID != "session-one" {
		t.Fatalf("filtered records = %d %+v err=%v", total, filtered, err)
	}
	tasks, err := store.LLMTasks()
	if err != nil || len(tasks) != 2 {
		t.Fatalf("LLMTasks = %+v err=%v", tasks, err)
	}
	full, err := store.GetLLMRecord(filtered[0].ID)
	if err != nil || full.RequestBody != `{"a":1}` || full.RawRequest != "raw-req" || full.RawResponse != "raw-resp" {
		t.Fatalf("GetLLMRecord = %+v err=%v", full, err)
	}
	deleted, err := store.DeleteLLMRecords("task-a")
	if err != nil || deleted != 2 {
		t.Fatalf("DeleteLLMRecords = %d err=%v", deleted, err)
	}
	remaining, total, err := store.ListLLMRecords("", "", "", 0, 50)
	if err != nil || total != 1 || len(remaining) != 1 || remaining[0].TaskID != "task-b" {
		t.Fatalf("remaining records = %d %+v err=%v", total, remaining, err)
	}
	if _, err := store.GetLLMRecord("missingrecord01"); err == nil {
		t.Fatal("missing llm record succeeded")
	}
}
