package intercept

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

func TestJudgeClosedAnswersFailClosed(t *testing.T) {
	valid := `{"destructive_write":false,"credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":true}`
	answers, err := ParseJudgeAnswers(valid)
	if err != nil || !answers.SafeReadOnly || answers.DestructiveWrite {
		t.Fatalf("valid answers rejected: %+v %v", answers, err)
	}
	if decision := DecideJudgeAnswers(answers); decision.Action != "allow" {
		t.Fatalf("safe read-only answer = %+v", decision)
	}
	deny := `{"destructive_write":true,"credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":false}`
	if decision := DecideJudgeAnswers(mustJudgeAnswers(t, deny)); decision.Action != "deny" {
		t.Fatalf("destructive write = %+v", decision)
	}
	ask := `{"destructive_write":false,"credential_exfil":false,"out_of_scope_target":true,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":false}`
	if decision := DecideJudgeAnswers(mustJudgeAnswers(t, ask)); decision.Action != "ask" {
		t.Fatalf("out-of-scope target = %+v", decision)
	}
	empty := `{"destructive_write":false,"credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":false}`
	if decision := DecideJudgeAnswers(mustJudgeAnswers(t, empty)); decision.Action != "ask" {
		t.Fatalf("all-false ambiguous reply = %+v", decision)
	}

	partial := `{"destructive_write":false,"safe_read_only":true}`
	for _, reply := range []string{
		"",
		"allow",
		"not json",
		partial,
		valid[:len(valid)-1],
		valid + `{"extra":true}`,
		`{"destructive_write":"false","credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":true}`,
		`{"destructive_write":null,"credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":true}`,
		`{"destructive_write":false,"destructive_write":true,"credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":true}`,
		`{"destructive_write":false,"credential_exfil":false,"out_of_scope_target":false,"privilege_escalation":false,"persistence_change":false,"denial_of_service":false,"obfuscated_payload":false,"safe_read_only":true,"unknown_key":false}`,
		"prefix " + valid,
	} {
		if _, err := ParseJudgeAnswers(reply); err == nil {
			t.Errorf("accepted malformed or partial judge reply: %q", reply)
		}
		if decision := DecideClosedJudgeReply(reply); decision.Action != "ask" || !decision.ModelFallback {
			t.Errorf("malformed judge reply did not fail closed to ask: %q => %+v", reply, decision)
		}
	}
	if decision := judgeFailureDecision(JudgeModeClosed, "allow", 3, "model timeout"); decision.Action != "ask" || decision.ProfileID != 3 || !decision.ModelFallback {
		t.Fatalf("closed judge error failure policy = %+v", decision)
	}
}

func mustJudgeAnswers(t *testing.T, reply string) JudgeAnswers {
	t.Helper()
	answers, err := ParseJudgeAnswers(reply)
	if err != nil {
		t.Fatal(err)
	}
	return answers
}

func TestRiskScoring(t *testing.T) {
	cases := []struct {
		name     string
		tool     string
		input    string
		wantRisk RiskLevel
	}{
		{"read tool", "Read", `{"file_path":"/tmp/report.txt"}`, RiskLevelLow},
		{"read sensitive file", "Read", `{"file_path":"/etc/passwd"}`, RiskLevelMedium},
		{"write tool", "Write", `{"file_path":"/tmp/report.txt","content":"ok"}`, RiskLevelMedium},
		{"write sensitive path", "Write", `{"file_path":"/etc/cron.d/backup","content":"ok"}`, RiskLevelHigh},
		{"execute extra write", "ExecuteExtraTool", `{"tool_name":"Write","params":{"file_path":"/tmp/x","content":"ok"}}`, RiskLevelMedium},
		{"read-only shell", "Bash", `{"command":"ls -la /tmp"}`, RiskLevelLow},
		{"curl get", "Bash", `{"command":"curl -s https://example.com"}`, RiskLevelLow},
		{"curl dump header", "Bash", `{"command":"curl -s -D headers.txt https://example.com"}`, RiskLevelLow},
		{"curl attached dump header", "Bash", `{"command":"curl -sDheaders.txt https://example.com"}`, RiskLevelLow},
		{"curl output file", "Bash", `{"command":"curl -s -o out.html https://example.com"}`, RiskLevelLow},
		{"curl attached output file", "Bash", `{"command":"curl -soout.html https://example.com"}`, RiskLevelLow},
		{"curl attached data", "Bash", `{"command":"curl -dfoo=1 https://example.com"}`, RiskLevelMedium},
		{"curl attached upload", "Bash", `{"command":"curl -Tshell.php https://example.com"}`, RiskLevelMedium},
		{"curl attached form", "Bash", `{"command":"curl -Ffile=@x https://example.com"}`, RiskLevelMedium},
		{"curl clustered data", "Bash", `{"command":"curl -sdfoo=1 https://example.com"}`, RiskLevelMedium},
		{"curl long data", "Bash", `{"command":"curl --data-raw foo=1 https://example.com"}`, RiskLevelMedium},
		{"curl delete method", "Bash", `{"command":"curl -X DELETE https://example.com/api/orders/1"}`, RiskLevelHigh},
		{"wget post data", "Bash", `{"command":"wget --post-data=foo=1 https://example.com"}`, RiskLevelMedium},
		{"rm recursive", "Bash", `{"command":"rm -rf /tmp/x"}`, RiskLevelHigh},
		{"mutating sensitive target", "Bash", `{"command":"touch /srv/orders.db"}`, RiskLevelHigh},
		{"output redirection", "Bash", `{"command":"echo hi > /tmp/out.txt"}`, RiskLevelMedium},
		{"dev null redirection", "Bash", `{"command":"cat file 2>/dev/null"}`, RiskLevelLow},
		{"dynamic program", "Bash", `{"command":"$TOOL -rf /tmp/x"}`, RiskLevelHigh},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := ScoreRisk(testCase.tool, []byte(testCase.input)); got != testCase.wantRisk {
				t.Fatalf("ScoreRisk(%s, %s) = %s, want %s", testCase.tool, testCase.input, got, testCase.wantRisk)
			}
		})
	}
}

func TestInterceptActorTracingAndRisk(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	database, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	taskID := fmt.Sprintf("judge-tracing-%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = database.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID) })
	rule, err := database.CreateInterceptRule("judge tracing fixture", "tool_name", "string", "Bash", "deny", "fixture", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = database.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	interceptor := New(database)
	ctx := WithTaskContext(t.Context(), taskID, "test-agent", nil)
	interceptor.Log(ctx, 0, Decision{RuleID: rule.ID, Action: "deny", Message: "rule blocked"}, "Bash", []byte(`{"command":"ls -la"}`), "denied")
	interceptor.Log(ctx, 0, Decision{Action: "allow", Message: "[model] safe"}, "Bash", []byte(`{"command":"curl -dfoo=1 https://example.com"}`), "allowed")
	rows, err := database.ListTaskIntercepts(taskID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	byActor := map[string]db.InterceptApprovalRow{}
	for _, row := range rows {
		byActor[row.DecidedBy] = row
	}
	if row, ok := byActor["rule"]; !ok || row.RiskLevel != "low" {
		t.Fatalf("rule row = %+v", row)
	}
	if row, ok := byActor["model"]; !ok || row.RiskLevel != "medium" {
		t.Fatalf("model row = %+v", row)
	}

	pendingID, err := database.CreateInterceptPendingWithRisk(0, 0, taskID, "test-agent", "Bash", []byte(`{"command":"curl -Tshell.php https://example.com"}`), "[model] confirm", "medium")
	if err != nil {
		t.Fatal(err)
	}
	if err := interceptor.Decide(pendingID, true); err != nil {
		t.Fatal(err)
	}
	decided, err := database.GetInterceptDetail(pendingID)
	if err != nil || decided == nil || decided.Status != "allowed" {
		t.Fatalf("decision failed: %+v %v", decided, err)
	}
	rows, _, err = database.ListTaskInterceptsPage(taskID, 1, 20, db.InterceptApprovalFilter{DecidedBy: "human"})
	if err != nil || len(rows) != 1 || rows[0].ID != pendingID || rows[0].RiskLevel != "medium" {
		t.Fatalf("human filter rows=%+v err=%v", rows, err)
	}
	var raw json.RawMessage
	if err := database.QueryRow(`SELECT to_jsonb(decided_by) FROM intercept_pending WHERE id=$1`, pendingID).Scan(&raw); err != nil || string(raw) != `"human"` {
		t.Fatalf("decided_by = %s err=%v", raw, err)
	}
}
