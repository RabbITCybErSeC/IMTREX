package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/knowledge"
)

func TestKnowledgeLookupToolResolvesExactIDs(t *testing.T) {
	tool := NewKnowledgeLookupTool()
	if tool.Name() != "knowledge_lookup" {
		t.Fatalf("name = %q, want knowledge_lookup", tool.Name())
	}
	if !tool.IsReadOnly(json.RawMessage(`{}`)) {
		t.Fatal("knowledge_lookup must be read-only")
	}
	if !tool.IsConcurrencySafe(json.RawMessage(`{}`)) {
		t.Fatal("knowledge_lookup must be concurrency-safe")
	}
	if err := actool.ValidateInput(tool.InputSchema(), json.RawMessage(`{"query":"T1190","source":"attack","limit":5}`)); err != nil {
		t.Fatalf("schema rejects valid input: %v", err)
	}
	cases := []struct {
		input       string
		expectedID  string
		expectedURL string
	}{
		{`{"query":"T1190"}`, "T1190", "https://attack.mitre.org/techniques/T1190/"},
		{`{"query":"wstg-inpv-05"}`, "WSTG-INPV-05", "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection/"},
		{`{"query":"CWE-89","source":"cwe"}`, "CWE-89", "https://cwe.mitre.org/data/definitions/89.html"},
	}
	for _, testCase := range cases {
		result, err := tool.Call(context.Background(), json.RawMessage(testCase.input), nil)
		if err != nil {
			t.Fatalf("call %s: %v", testCase.input, err)
		}
		if result.IsError {
			t.Fatalf("call %s returned tool error: %s", testCase.input, result.Flatten())
		}
		var decoded knowledge.QueryResult
		if err := json.Unmarshal([]byte(result.Flatten()), &decoded); err != nil {
			t.Fatalf("decode %s: %v", result.Flatten(), err)
		}
		if decoded.Match != "exact_id" || decoded.Count != 1 || len(decoded.Results) != 1 {
			t.Fatalf("call %s = %+v", testCase.input, decoded)
		}
		entry := decoded.Results[0]
		if entry.ID != testCase.expectedID || entry.URL != testCase.expectedURL {
			t.Fatalf("entry = %+v, want %s at %s", entry, testCase.expectedID, testCase.expectedURL)
		}
		if entry.Source == "" || entry.Title == "" || entry.Summary == "" {
			t.Fatalf("entry missing required fields: %+v", entry)
		}
		if len(decoded.Sources) != 1 || decoded.Sources[0].License == "" {
			t.Fatalf("source metadata missing: %+v", decoded.Sources)
		}
	}
}

func TestKnowledgeLookupToolKeywordSearchAndLimits(t *testing.T) {
	tool := NewKnowledgeLookupTool()
	cases := []struct {
		input       string
		expectedIDs []string
		expectedMax int
		excludedSrc string
	}{
		{`{"query":"SQL injection","limit":10}`, []string{"CWE-89", "WSTG-INPV-05"}, 10, ""},
		{`{"query":"SSRF"}`, []string{"CWE-918", "WSTG-INPV-19"}, 5, ""},
		{`{"query":"injection","limit":50}`, nil, 10, ""},
		{`{"query":"cross site scripting","source":"wstg","limit":3}`, []string{"WSTG-INPV-01"}, 3, "cwe"},
	}
	for _, testCase := range cases {
		result, err := tool.Call(context.Background(), json.RawMessage(testCase.input), nil)
		if err != nil {
			t.Fatalf("call %s: %v", testCase.input, err)
		}
		if result.IsError {
			t.Fatalf("call %s returned tool error: %s", testCase.input, result.Flatten())
		}
		var decoded knowledge.QueryResult
		if err := json.Unmarshal([]byte(result.Flatten()), &decoded); err != nil {
			t.Fatalf("decode %s: %v", result.Flatten(), err)
		}
		if decoded.Match != "keyword" || decoded.Count == 0 {
			t.Fatalf("call %s = %+v", testCase.input, decoded)
		}
		if decoded.Count > testCase.expectedMax {
			t.Fatalf("call %s count = %d, want <= %d", testCase.input, decoded.Count, testCase.expectedMax)
		}
		foundIDs := map[string]bool{}
		for _, entry := range decoded.Results {
			foundIDs[entry.ID] = true
			if testCase.excludedSrc != "" && entry.Source == testCase.excludedSrc {
				t.Fatalf("call %s returned excluded source %q", testCase.input, entry.Source)
			}
		}
		for _, expectedID := range testCase.expectedIDs {
			if !foundIDs[expectedID] {
				t.Fatalf("call %s missing %s in %+v", testCase.input, expectedID, decoded.Results)
			}
		}
	}
}

func TestKnowledgeLookupToolRejectsEmptyQuery(t *testing.T) {
	tool := NewKnowledgeLookupTool()
	result, err := tool.Call(context.Background(), json.RawMessage(`{"query":"   "}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !result.IsError || !strings.Contains(result.Flatten(), "query is required") {
		t.Fatalf("want query error, got IsError=%v %q", result.IsError, result.Flatten())
	}
	malformed, err := tool.Call(context.Background(), json.RawMessage(`{`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !malformed.IsError {
		t.Fatalf("want error for malformed input, got %q", malformed.Flatten())
	}
}
