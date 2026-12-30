package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

func TestFactProvenanceSourceEnum(t *testing.T) {
	for _, raw := range []string{"tool_output", "traffic", "inference", "operator", "TOOL_OUTPUT", ""} {
		source, err := ParseFactSource(raw)
		if err != nil || !source.Valid() {
			t.Fatalf("ParseFactSource(%q) = %q, %v", raw, source, err)
		}
	}
	if source, err := ParseFactSource(""); err != nil || source != FactSourceInference {
		t.Fatalf("empty source should default to inference, got %q, %v", source, err)
	}
	if _, err := ParseFactSource("rumor"); err == nil {
		t.Fatal("unknown source must be rejected")
	}
}

func TestFactProvenanceAntiEcho(t *testing.T) {
	realCall := ToolCallRecord{
		ToolUseID:        "call-real",
		Tool:             "Bash",
		Input:            `{"command":"curl -s http://target/status"}`,
		Output:           "HTTP/1.1 200 OK\nServer: nginx/1.25.3\nX-Powered-By: PHP/8.2",
		ResultActivityID: 501,
	}
	result := VerifyEvidenceLines("HTTP/1.1 200 OK\nServer: nginx/1.25.3", []ToolCallRecord{realCall})
	if !result.Verified || result.ToolResultID != "501" {
		t.Fatalf("real output should verify, got %+v", result)
	}

	echoCalls := []ToolCallRecord{{
		ToolUseID: "call-echo",
		Input:     `{"command":"echo \"flag: CTF{secret_flag_123}\" && cat /tmp/missing"}`,
		Output:    "flag: CTF{secret_flag_123}",
	}}
	if echoed := VerifyEvidenceLines("flag: CTF{secret_flag_123}", echoCalls); echoed.Verified || !strings.Contains(echoed.Note, "echoed") {
		t.Fatalf("echoed output must be rejected, got %+v", echoed)
	}

	heredocCalls := []ToolCallRecord{
		{
			ToolUseID: "call-write",
			Input:     `{"command":"cat > out <<'EOF'\nadmin:password12345\nEOF"}`,
		},
		{
			ToolUseID: "call-read",
			Input:     `{"command":"cat out"}`,
			Output:    "admin:password12345",
		},
	}
	if echoed := VerifyEvidenceLines("admin:password12345", heredocCalls); echoed.Verified || !strings.Contains(echoed.Note, "echoed") {
		t.Fatalf("line quoted in an earlier tool input must be rejected, got %+v", echoed)
	}

	grepCalls := []ToolCallRecord{{
		ToolUseID: "call-grep",
		Input:     `{"command":"grep -n 'SQL_ERROR_TOKEN_999' /var/log/app.log"}`,
		Output:    "12:SQL_ERROR_TOKEN_999 leaked",
	}}
	if echoed := VerifyEvidenceLines("SQL_ERROR_TOKEN_999", grepCalls); echoed.Verified || !strings.Contains(echoed.Note, "echoed") {
		t.Fatalf("quoted grep pattern must be rejected, got %+v", echoed)
	}

	decodedCalls := []ToolCallRecord{{
		ToolUseID: "call-json",
		Input:     `{"command":"printf '%s' 'echo \"hello world\"' > out && cat out"}`,
		Output:    "echo \"hello world\"",
	}}
	if echoed := VerifyEvidenceLines("echo \"hello world\"", decodedCalls); echoed.Verified || !strings.Contains(echoed.Note, "echoed") {
		t.Fatalf("JSON-decoded escaped input must be rejected, got %+v", echoed)
	}
}

func TestFactProvenanceEvidenceLineRules(t *testing.T) {
	shortSubstring := ToolCallRecord{
		ToolUseID: "call-short",
		Input:     `{"command":"cat notes.txt"}`,
		Output:    "the flag_is_here marker is not a full line\nstatus",
	}
	if result := VerifyEvidenceLines("flag", []ToolCallRecord{shortSubstring}); result.Verified {
		t.Fatalf("short line must not match a substring, got %+v", result)
	}
	shortWholeLine := ToolCallRecord{
		ToolUseID: "call-short-whole",
		Input:     `{"command":"cat notes.txt"}`,
		Output:    "status\nflag\n",
	}
	if result := VerifyEvidenceLines("flag", []ToolCallRecord{shortWholeLine}); !result.Verified {
		t.Fatalf("short line should match a whole output line, got %+v", result)
	}
	elevenChars := strings.Repeat("a", 11)
	if result := VerifyEvidenceLines(elevenChars, []ToolCallRecord{{
		Input:  `{"command":"cat notes.txt"}`,
		Output: "prefix " + elevenChars + " suffix",
	}}); result.Verified {
		t.Fatalf("11-character line must not match a substring, got %+v", result)
	}
	twelveChars := strings.Repeat("b", 12)
	if result := VerifyEvidenceLines(twelveChars, []ToolCallRecord{{
		Input:  `{"command":"cat notes.txt"}`,
		Output: "prefix " + twelveChars + " suffix",
	}}); !result.Verified {
		t.Fatalf("12-character line should match as a substring, got %+v", result)
	}

	var manyLines []string
	for index := 0; index < 21; index++ {
		manyLines = append(manyLines, fmt.Sprintf("output line number %02d is long enough", index))
	}
	if result := VerifyEvidenceLines(strings.Join(manyLines, "\n"), []ToolCallRecord{{
		Input:  `{"command":"cat big.txt"}`,
		Output: strings.Join(manyLines, "\n"),
	}}); result.Verified || !strings.Contains(result.Note, "maximum 20") {
		t.Fatalf("more than 20 lines must be rejected, got %+v", result)
	}

	splitOutput := []ToolCallRecord{
		{Input: `{"command":"cat part1"}`, Output: "first evidence line long enough"},
		{Input: `{"command":"cat part2"}`, Output: "second evidence line long enough"},
	}
	if result := VerifyEvidenceLines("first evidence line long enough\nsecond evidence line long enough", splitOutput); result.Verified {
		t.Fatalf("all lines must appear in one tool_result, got %+v", result)
	}
}

func TestFactProvenanceRecordFactToolOutput(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask(fmt.Sprintf("fact provenance %d", time.Now().UnixNano()), "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "fingerprint target"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	toolSet := NewToolSet(store, "worker-1")
	toolSet.SetTaskID(task.ID)

	if _, err := store.AppendActivity(db.Activity{
		Worker: "worker-1", NodeID: &intentID, Kind: "tool_use", Tool: "Bash", ToolUseID: "call-real",
		Detail: `{"command":"curl -s http://target/version"}`,
	}); err != nil {
		t.Fatal(err)
	}
	resultActivityID, err := store.AppendActivity(db.Activity{
		Worker: "worker-1", NodeID: &intentID, Kind: "tool_result", Tool: "Bash", ToolUseID: "call-real",
		Detail: "Server: nginx/1.25.3\nX-Powered-By: PHP/8.2",
	})
	if err != nil {
		t.Fatal(err)
	}

	recordInput := fmt.Sprintf(`{"summary":"target runs nginx 1.25.3 and PHP 8.2","detail":"command: curl -s http://target/version","evidence":"Server: nginx/1.25.3\nX-Powered-By: PHP/8.2","confidence":"observed","source":"tool_output","intent_id":%d}`, intentID)
	callResult, err := toolSet.recordFact().Call(context.Background(), json.RawMessage(recordInput), nil)
	if err != nil {
		t.Fatal(err)
	}
	if callResult.IsError {
		t.Fatalf("record_fact rejected real output: %s", callResult.Flatten())
	}
	factID := parseToolRecordID(t, callResult.Flatten(), "fact recorded: ")
	fact, err := store.GetNode(factID)
	if err != nil || fact == nil {
		t.Fatalf("load fact: %v %v", fact, err)
	}
	if fact.Source != string(FactSourceToolOutput) || fact.Origin != "worker-1" || !fact.Verified ||
		fact.VerificationNote != "" || fact.ProvenanceToolResultID != strconv.FormatInt(resultActivityID, 10) {
		t.Fatalf("unexpected fact provenance: %+v", fact)
	}

	goalID, err := store.AddGoal(map[string]any{"text": "fingerprint the target"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	proves, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"observed and verified"}`, goalID, factID)), nil)
	if err != nil || proves.IsError {
		t.Fatalf("prove_goal rejected verified observed fact: %v %s", err, proves.Flatten())
	}
	goalNode, err := store.GetNode(goalID)
	if err != nil || goalNode == nil || goalNode.State != "met" {
		t.Fatalf("goal was not marked met: %+v %v", goalNode, err)
	}

	if _, err := store.AppendActivity(db.Activity{
		Worker: "worker-1", NodeID: &intentID, Kind: "tool_use", Tool: "Bash", ToolUseID: "call-echo",
		Detail: `{"command":"echo \"Server: fake-nginx-9.99\" && cat /tmp/x"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{
		Worker: "worker-1", NodeID: &intentID, Kind: "tool_result", Tool: "Bash", ToolUseID: "call-echo",
		Detail: "Server: fake-nginx-9.99",
	}); err != nil {
		t.Fatal(err)
	}
	echoInput := fmt.Sprintf(`{"summary":"fake server banner","detail":"echo command","evidence":"Server: fake-nginx-9.99","confidence":"observed","source":"tool_output","intent_id":%d}`, intentID)
	echoResult, err := toolSet.recordFact().Call(context.Background(), json.RawMessage(echoInput), nil)
	if err != nil || echoResult.IsError {
		t.Fatalf("record_fact should store unverified echo fact: %v %s", err, echoResult.Flatten())
	}
	echoFactID := parseToolRecordID(t, echoResult.Flatten(), "fact recorded: ")
	echoFact, err := store.GetNode(echoFactID)
	if err != nil || echoFact == nil {
		t.Fatalf("load echo fact: %v %v", echoFact, err)
	}
	if echoFact.Verified || !strings.Contains(echoFact.VerificationNote, "echoed") || echoFact.Origin != "worker-1" {
		t.Fatalf("echo fact should be stored unverified with explanatory note: %+v", echoFact)
	}
	secondGoal, err := store.AddGoal(map[string]any{"text": "confirm fake banner"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"echoed"}`, secondGoal, echoFactID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rejected.IsError || !strings.Contains(rejected.Flatten(), "not verified") {
		t.Fatalf("prove_goal must reject echoed unverified fact: %s", rejected.Flatten())
	}
	if node, _ := store.GetNode(secondGoal); node == nil || node.State != "open" {
		t.Fatalf("rejected prove_goal must leave goal open: %+v", node)
	}

	badSource, err := toolSet.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"summary":"bad source","source":"guess","intent_id":%d}`, intentID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !badSource.IsError || !strings.Contains(badSource.Flatten(), "source must be one of") {
		t.Fatalf("unknown source must be rejected: %s", badSource.Flatten())
	}
}

func TestProveGoalFactAndFindingRules(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask(fmt.Sprintf("prove goal %d", time.Now().UnixNano()), "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "verify evidence"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	toolSet := NewToolSet(store, "worker-1")
	toolSet.SetTaskID(task.ID)

	if _, err := store.AppendActivity(db.Activity{
		Worker: "worker-1", NodeID: &intentID, Kind: "tool_use", Tool: "Bash", ToolUseID: "call-proof",
		Detail: `{"command":"curl -s http://target/flag"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(db.Activity{
		Worker: "worker-1", NodeID: &intentID, Kind: "tool_result", Tool: "Bash", ToolUseID: "call-proof",
		Detail: "FLAG{observed_real_output_123}",
	}); err != nil {
		t.Fatal(err)
	}

	recordFact := func(input string) (int64, string) {
		t.Helper()
		callResult, err := toolSet.recordFact().Call(context.Background(), json.RawMessage(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		if callResult.IsError {
			t.Fatalf("record_fact failed: %s", callResult.Flatten())
		}
		factID := parseToolRecordID(t, callResult.Flatten(), "fact recorded: ")
		return factID, callResult.Flatten()
	}

	inferredID, _ := recordFact(fmt.Sprintf(`{"summary":"inferred flag","detail":"same output","evidence":"FLAG{observed_real_output_123}","confidence":"inferred","source":"tool_output","intent_id":%d}`, intentID))
	inferredGoal, err := store.AddGoal(map[string]any{"text": "goal one"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	inferredResult, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"inferred"}`, inferredGoal, inferredID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !inferredResult.IsError || !strings.Contains(inferredResult.Flatten(), "observed") {
		t.Fatalf("prove_goal must reject inferred fact: %s", inferredResult.Flatten())
	}

	unverifiedID, _ := recordFact(fmt.Sprintf(`{"summary":"hallucinated flag","detail":"made up","evidence":"FLAG{never_in_any_tool_output}","confidence":"observed","source":"tool_output","intent_id":%d}`, intentID))
	unverifiedGoal, err := store.AddGoal(map[string]any{"text": "goal two"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	unverifiedResult, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"unverified"}`, unverifiedGoal, unverifiedID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !unverifiedResult.IsError || !strings.Contains(unverifiedResult.Flatten(), "not verified") {
		t.Fatalf("prove_goal must reject unverified fact: %s", unverifiedResult.Flatten())
	}

	verifiedID, _ := recordFact(fmt.Sprintf(`{"summary":"observed flag","detail":"command: curl -s http://target/flag","evidence":"FLAG{observed_real_output_123}","confidence":"observed","source":"tool_output","intent_id":%d}`, intentID))
	tamperedFact, err := store.GetNode(verifiedID)
	if err != nil || tamperedFact == nil {
		t.Fatalf("load verified fact: %v %v", tamperedFact, err)
	}
	if tamperedFact.ProvenanceToolResultID == "" {
		t.Fatal("verified fact missing provenance_tool_result_id")
	}
	if _, err := d.Exec(`UPDATE activity SET detail='tampered output' WHERE exploration_id=$1 AND kind='tool_result' AND tool_use_id='call-proof'`, store.ID()); err != nil {
		t.Fatal(err)
	}
	tamperedGoal, err := store.AddGoal(map[string]any{"text": "goal three"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	tamperedResult, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"tampered"}`, tamperedGoal, verifiedID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !tamperedResult.IsError || !strings.Contains(tamperedResult.Flatten(), "re-verification") {
		t.Fatalf("prove_goal must re-verify tied tool_result: %s", tamperedResult.Flatten())
	}

	findingInput := fmt.Sprintf(`{"vulnclass":"CTF","severity":"high","summary":"confirmed finding","evidence":"FLAG{observed_real_output_123}","intent_id":%d}`, intentID)
	findingResult, err := toolSet.addFinding().Call(context.Background(), json.RawMessage(findingInput), nil)
	if err != nil || findingResult.IsError {
		t.Fatalf("report_finding failed: %v %s", err, findingResult.Flatten())
	}
	var findingRecorded struct {
		FindingID int64 `json:"finding_id,string"`
		NodeID    int64 `json:"finding_node_id,string"`
	}
	lines := strings.SplitN(findingResult.Flatten(), "\n", 2)
	if len(lines) != 2 || json.Unmarshal([]byte(lines[1]), &findingRecorded) != nil || findingRecorded.NodeID <= 0 {
		t.Fatalf("decode finding result: %s", findingResult.Flatten())
	}
	findingGoal, err := store.AddGoal(map[string]any{"text": "goal four"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	findingProve, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"confirmed"}`, findingGoal, findingRecorded.NodeID)), nil)
	if err != nil || findingProve.IsError {
		t.Fatalf("prove_goal should accept active finding: %v %s", err, findingProve.Flatten())
	}
	if _, err := d.SetFindingStatus(findingRecorded.FindingID, db.FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	falsePositiveGoal, err := store.AddGoal(map[string]any{"text": "goal five"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	falsePositiveProve, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"false positive"}`, falsePositiveGoal, findingRecorded.NodeID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !falsePositiveProve.IsError || !strings.Contains(falsePositiveProve.Flatten(), "false_positive") {
		t.Fatalf("prove_goal must reject false_positive finding: %s", falsePositiveProve.Flatten())
	}

	for _, disposition := range []string{"duplicate", "ignored"} {
		manualFinding, err := store.AddNode(db.KindFinding, map[string]any{"summary": disposition + " finding", "status": disposition}, 9, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		dispositionGoal, err := store.AddGoal(map[string]any{"text": "disposition " + disposition}, "human")
		if err != nil {
			t.Fatal(err)
		}
		dispositionProve, err := toolSet.proveGoal().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"blocked"}`, dispositionGoal, manualFinding)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !dispositionProve.IsError || !strings.Contains(dispositionProve.Flatten(), disposition) {
			t.Fatalf("prove_goal must reject %s finding: %s", disposition, dispositionProve.Flatten())
		}
	}
}

func TestGoalMetRefusesOpenGoals(t *testing.T) {
	nilResult, err := NewToolSet(nil, "planner").goalMet().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil || !nilResult.IsError {
		t.Fatalf("goal_met without task context should fail cleanly: %v %+v", err, nilResult)
	}

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask(fmt.Sprintf("goal met %d", time.Now().UnixNano()), "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	toolSet := NewToolSet(store, "planner")
	toolSet.SetTaskID(task.ID)

	firstGoal, err := store.AddGoal(map[string]any{"text": "first goal"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddGoal(map[string]any{"text": "second goal"}, "human"); err != nil {
		t.Fatal(err)
	}
	refused, err := toolSet.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"done"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !refused.IsError || !strings.Contains(refused.Flatten(), "2 goal") || !strings.Contains(refused.Flatten(), "prove_goal") {
		t.Fatalf("goal_met must refuse with open count and prove_goal hint: %s", refused.Flatten())
	}
	if toolSet.GoalMet {
		t.Fatal("refused goal_met must not mark GoalMet")
	}

	goals, err := store.ListByKind(db.KindGoal, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, goal := range goals {
		if err := store.SetNodeState(goal.ID, "met"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.GetNode(firstGoal); err != nil {
		t.Fatal(err)
	}
	accepted, err := toolSet.goalMet().Call(context.Background(), json.RawMessage(`{"reason":"all done"}`), nil)
	if err != nil || accepted.IsError {
		t.Fatalf("goal_met should succeed with no open goals: %v %s", err, accepted.Flatten())
	}
	if !toolSet.GoalMet {
		t.Fatal("accepted goal_met must mark GoalMet")
	}
}

func TestToolSchemaPatternsAnchored(t *testing.T) {
	allTools := actool.DefaultTools()
	seeds := BuiltinToolSeeds()
	foundPattern := false
	var walk func(path string, value any)
	walk = func(path string, value any) {
		switch typed := value.(type) {
		case map[string]any:
			if raw, ok := typed["pattern"]; ok {
				if pattern, ok := raw.(string); ok {
					foundPattern = true
					if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
						t.Errorf("%s has unanchored regex pattern %q (must start with ^ and end with $)", path, pattern)
					}
				}
			}
			for key, item := range typed {
				walk(path+"."+key, item)
			}
		case []any:
			for index, item := range typed {
				walk(fmt.Sprintf("%s[%d]", path, index), item)
			}
		}
	}
	walkSchema := func(path string, schema any) {
		raw, err := json.Marshal(schema)
		if err != nil {
			t.Fatalf("marshal %s schema: %v", path, err)
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode %s schema: %v", path, err)
		}
		walk(path, decoded)
	}
	for _, tool := range allTools {
		walkSchema(tool.Name(), tool.InputSchema())
	}
	var recordFactSeed *ToolSeed
	for index := range seeds {
		walkSchema(seeds[index].Key, seeds[index].Schema)
		if seeds[index].Key == "record_fact" {
			recordFactSeed = &seeds[index]
		}
	}
	if !foundPattern {
		t.Fatal("expected at least one anchored regex pattern in tool schemas (record_fact summary)")
	}
	if recordFactSeed == nil {
		t.Fatal("record_fact seed missing")
	}
	properties, _ := recordFactSeed.Schema["properties"].(map[string]any)
	sourceProperty, _ := properties["source"].(map[string]any)
	var enumValues []string
	if rawEnum, ok := sourceProperty["enum"].([]string); ok {
		enumValues = rawEnum
	} else if rawEnum, ok := sourceProperty["enum"].([]any); ok {
		for _, item := range rawEnum {
			enumValues = append(enumValues, fmt.Sprint(item))
		}
	}
	if strings.Join(enumValues, ",") != "tool_output,traffic,inference,operator" {
		t.Fatalf("record_fact source enum = %v, want closed provenance enum", enumValues)
	}
}

func parseToolRecordID(t *testing.T, output string, prefix string) int64 {
	t.Helper()
	line, _, _ := strings.Cut(strings.TrimSpace(output), "\n")
	if !strings.HasPrefix(line, prefix) {
		t.Fatalf("unexpected tool result %q, want prefix %q", output, prefix)
	}
	id, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, prefix)), 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("parse record id from %q: %v", line, err)
	}
	return id
}
