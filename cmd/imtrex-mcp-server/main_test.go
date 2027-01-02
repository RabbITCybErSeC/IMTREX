package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMCPProtocolAndToolsAgainstMockAPI(t *testing.T) {
	server := newMockIMTREX(t, "test-token", nil)
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"7"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"start_task","arguments":{"goal":"Assess example.com","description":"demo task","name":"demo","timeout_seconds":300}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"pause_task","arguments":{"task_id":"7"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"resume_task","arguments":{"task_id":"7"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_task_coverage","arguments":{"task_id":"7"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_task_egress","arguments":{"task_id":"7"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_findings","arguments":{"task_id":"7","severity":"high","query":"sql injection","page":2,"limit":50}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_finding","arguments":{"finding_id":"f00000000000042","context_task":"7"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"start_finding_retest","arguments":{"finding_id":"f00000000000042","notes":"confirm fix"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"get_task_report","arguments":{"task_id":"7"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"404"}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"500"}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"7"}}}`,
	}
	responses, stderr, code := runMCP(t, server.URL, "test-token", lines)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr = %s", code, stderr)
	}
	if len(responses) != 16 {
		t.Fatalf("response count = %d, want 16", len(responses))
	}

	initializeResult := decodeInitializeResult(t, responses[0])
	if initializeResult.ProtocolVersion != "2025-11-25" {
		t.Fatalf("protocolVersion = %q, want 2025-11-25", initializeResult.ProtocolVersion)
	}
	if initializeResult.ServerInfo.Name != serverName {
		t.Fatalf("serverInfo.name = %q, want %q", initializeResult.ServerInfo.Name, serverName)
	}

	requireResponseID(t, responses[1], `"list-1"`)
	rawListResult, err := json.Marshal(responses[1].Result)
	if err != nil {
		t.Fatalf("marshal tools/list result: %v", err)
	}
	var listResult mcpListToolsResult
	if err := json.Unmarshal(rawListResult, &listResult); err != nil {
		t.Fatalf("unmarshal tools/list result: %v", err)
	}
	expectedNames := []string{
		"list_tasks",
		"get_task",
		"start_task",
		"pause_task",
		"resume_task",
		"get_task_coverage",
		"get_task_egress",
		"list_findings",
		"get_finding",
		"start_finding_retest",
		"get_task_report",
	}
	if len(listResult.Tools) != len(expectedNames) {
		t.Fatalf("tool count = %d, want %d", len(listResult.Tools), len(expectedNames))
	}
	for index, tool := range listResult.Tools {
		if tool.Name != expectedNames[index] {
			t.Fatalf("tool[%d] = %q, want %q", index, tool.Name, expectedNames[index])
		}
		if tool.Description == "" {
			t.Fatalf("tool %s has an empty description", tool.Name)
		}
		if tool.InputSchema.Type != "object" {
			t.Fatalf("tool %s input schema type = %q, want object", tool.Name, tool.InputSchema.Type)
		}
		if tool.InputSchema.AdditionalProperties {
			t.Fatalf("tool %s input schema allows additional properties", tool.Name)
		}
	}

	successExpectations := []struct {
		index    int
		id       string
		wantText string
	}{
		{2, "3", `{"tasks":[{"id":"7"}],"active":"7"}`},
		{3, "4", `{"id":"7","status":"running"}`},
		{4, "5", `{"id":"8","status":"running"}`},
		{5, "6", `{"id":"7","action":"pause"}`},
		{6, "7", `{"id":"7","action":"resume"}`},
		{7, "8", `{"enabled":true,"by_type":[]}`},
		{8, "9", `{"task_id":"7","domains":["example.com"]}`},
		{9, "10", `{"items":[{"id":"42","severity":"high"}],"total":1,"page":2,"page_size":50}`},
		{10, "11", `{"id":"f00000000000042","finding_id":"f00000000000042"}`},
		{11, "12", `{"retest":{"id":1},"created":true}`},
		{12, "13", "# IMTREX report\n"},
		{15, "16", `{"id":"7","status":"running"}`},
	}
	for _, expectation := range successExpectations {
		requireResponseID(t, responses[expectation.index], expectation.id)
		requireToolSuccess(t, responses[expectation.index], expectation.wantText)
	}

	requireResponseID(t, responses[13], "14")
	requireToolError(t, responses[13], "IMTREX API returned 404: task not found")
	requireResponseID(t, responses[14], "15")
	requireToolError(t, responses[14], "IMTREX API returned 500: internal failure")
}

func TestProtocolVersionNegotiation(t *testing.T) {
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}`,
	}
	responses, stderr, code := runMCP(t, "http://127.0.0.1:1", "test-token", lines)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr = %s", code, stderr)
	}
	if len(responses) != 4 {
		t.Fatalf("response count = %d, want 4", len(responses))
	}
	wantVersions := []string{"2025-11-25", "2025-06-18", "2025-11-25", "2025-11-25"}
	for index, wantVersion := range wantVersions {
		result := decodeInitializeResult(t, responses[index])
		if result.ProtocolVersion != wantVersion {
			t.Fatalf("response %d protocolVersion = %q, want %q", index, result.ProtocolVersion, wantVersion)
		}
	}
	resultMap, ok := responses[0].Result.(map[string]any)
	if !ok {
		t.Fatalf("initialize result is %T, want object", responses[0].Result)
	}
	capabilities, ok := resultMap["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("initialize capabilities is %T, want object", resultMap["capabilities"])
	}
	if _, ok := capabilities["tools"]; !ok {
		t.Fatalf("initialize capabilities missing tools: %+v", capabilities)
	}
}

func TestProtocolAndArgumentErrorsReturnStructuredResponses(t *testing.T) {
	var requestCount atomic.Int32
	server := newMockIMTREX(t, "test-token", &requestCount)
	lines := []string{
		`{`,
		`{"jsonrpc":"1.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"missing_tool"}}`,
		`{"jsonrpc":"2.0","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_task","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"7","extra":true}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_task","arguments":{"task_id":"bad/id"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_finding","arguments":{"finding_id":""}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_findings","arguments":{"limit":500}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"start_task","arguments":{"goal":"   "}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"start_task","arguments":{"goal":"test","timeout_seconds":-1}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"list_tasks","arguments":"not-an-object"}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`,
	}
	responses, stderr, code := runMCP(t, server.URL, "test-token", lines)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr = %s", code, stderr)
	}
	if len(responses) != 14 {
		t.Fatalf("response count = %d, want 14", len(responses))
	}

	requireRPCError(t, responses[0], -32700)
	requireResponseID(t, responses[0], "null")
	requireRPCError(t, responses[1], -32600)
	requireResponseID(t, responses[1], "1")
	requireRPCError(t, responses[2], -32601)
	requireResponseID(t, responses[2], "2")
	requireRPCError(t, responses[3], -32602)
	requireRPCError(t, responses[4], -32602)

	toolErrorExpectations := []struct {
		index     int
		id        string
		substring string
	}{
		{5, "5", "task_id is required"},
		{6, "6", "unknown field"},
		{7, "7", "invalid characters"},
		{8, "8", "finding_id"},
		{9, "9", "limit"},
		{10, "10", "goal is required"},
		{11, "11", "timeout_seconds"},
		{12, "12", "invalid arguments"},
	}
	for _, expectation := range toolErrorExpectations {
		requireResponseID(t, responses[expectation.index], expectation.id)
		requireToolError(t, responses[expectation.index], expectation.substring)
	}

	requireResponseID(t, responses[13], "13")
	requireToolSuccess(t, responses[13], `{"tasks":[{"id":"7"}],"active":"7"}`)
	if requestCount.Load() != 1 {
		t.Fatalf("mock API request count = %d, want 1", requestCount.Load())
	}
}

func TestStartupConfigurationErrors(t *testing.T) {
	t.Run("missing token", func(t *testing.T) {
		t.Setenv("IMTREX_API_TOKEN", "")
		t.Setenv("IMTREX_URL", "")
		var stdout, stderr bytes.Buffer
		code := run(nil, strings.NewReader(""), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code")
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", stdout.String())
		}
		if !strings.Contains(stderr.String(), "IMTREX_API_TOKEN") {
			t.Fatalf("stderr = %q, want IMTREX_API_TOKEN message", stderr.String())
		}
	})

	t.Run("invalid url", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-url", "ftp://127.0.0.1:8787", "-token", "token"}, strings.NewReader(""), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code")
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", stdout.String())
		}
		if !strings.Contains(stderr.String(), "IMTREX_URL") {
			t.Fatalf("stderr = %q, want IMTREX_URL message", stderr.String())
		}
	})

	t.Run("unexpected argument", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"extra"}, strings.NewReader(""), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code")
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", stdout.String())
		}
	})

	t.Run("environment values", func(t *testing.T) {
		var requestCount atomic.Int32
		server := newMockIMTREX(t, "env-token", &requestCount)
		t.Setenv("IMTREX_URL", server.URL)
		t.Setenv("IMTREX_API_TOKEN", "env-token")
		input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}` + "\n"
		var stdout, stderr bytes.Buffer
		code := run(nil, strings.NewReader(input), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run exit code = %d, stderr = %s", code, stderr.String())
		}
		var response rpcResponse
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &response); err != nil {
			t.Fatalf("stdout = %q: %v", stdout.String(), err)
		}
		requireToolSuccess(t, response, `{"tasks":[{"id":"7"}],"active":"7"}`)
		if requestCount.Load() != 1 {
			t.Fatalf("mock API request count = %d, want 1", requestCount.Load())
		}
	})

	t.Run("default url", func(t *testing.T) {
		t.Setenv("IMTREX_URL", "")
		var stdout, stderr bytes.Buffer
		code := run([]string{"-token", "token"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run exit code = %d, stderr = %s", code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", stdout.String())
		}
	})
}

func TestOverlongLineRejectedWithoutCrashing(t *testing.T) {
	overlong := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("a", maxMessageBytes) + `"}}`
	lines := []string{
		overlong,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
	}
	responses, stderr, code := runMCP(t, "http://127.0.0.1:1", "test-token", lines)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr = %s", code, stderr)
	}
	if len(responses) != 2 {
		t.Fatalf("response count = %d, want 2", len(responses))
	}
	requireRPCError(t, responses[0], -32600)
	requireResponseID(t, responses[0], "null")
	if !strings.Contains(responses[0].Error.Message, "8 MiB") {
		t.Fatalf("error message = %q, want 8 MiB limit", responses[0].Error.Message)
	}
	result := decodeInitializeResult(t, responses[1])
	if result.ProtocolVersion != "2025-06-18" {
		t.Fatalf("protocolVersion = %q, want 2025-06-18", result.ProtocolVersion)
	}
	if !strings.Contains(stderr, "overlong") {
		t.Fatalf("stderr = %q, want overlong diagnostic", stderr)
	}
}

func newMockIMTREX(t *testing.T, token string, requestCount *atomic.Int32) *httptest.Server {
	t.Helper()
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if requestCount != nil {
			requestCount.Add(1)
		}
		if request.Header.Get("Authorization") != "Bearer "+token {
			writeMockJSON(writer, http.StatusUnauthorized, `{"error":"unauthorized"}`)
			return
		}
		switch request.URL.Path {
		case "/api/tasks":
			switch request.Method {
			case http.MethodGet:
				writeMockJSON(writer, http.StatusOK, `{"tasks":[{"id":"7"}],"active":"7"}`)
			case http.MethodPost:
				var payload map[string]any
				if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
					t.Errorf("decode start_task body: %v", err)
				}
				if payload["goal"] != "Assess example.com" {
					t.Errorf("start_task goal = %v", payload["goal"])
				}
				if payload["description"] != "demo task" {
					t.Errorf("start_task description = %v", payload["description"])
				}
				if payload["name"] != "demo" {
					t.Errorf("start_task name = %v", payload["name"])
				}
				if payload["timeout_seconds"] != float64(300) {
					t.Errorf("start_task timeout_seconds = %v", payload["timeout_seconds"])
				}
				writeMockJSON(writer, http.StatusCreated, `{"id":"8","status":"running"}`)
			default:
				writeMockJSON(writer, http.StatusMethodNotAllowed, `{"error":"method not allowed"}`)
			}
		case "/api/tasks/7":
			writeMockJSON(writer, http.StatusOK, `{"id":"7","status":"running"}`)
		case "/api/tasks/7/control":
			var payload struct {
				Action string `json:"action"`
			}
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Errorf("decode task control body: %v", err)
			}
			if payload.Action != "pause" && payload.Action != "resume" {
				writeMockJSON(writer, http.StatusBadRequest, `{"error":"action must be pause|resume"}`)
				return
			}
			writeMockJSON(writer, http.StatusOK, `{"id":"7","action":"`+payload.Action+`"}`)
		case "/api/tasks/7/coverage":
			writeMockJSON(writer, http.StatusOK, `{"enabled":true,"by_type":[]}`)
		case "/api/tasks/7/egress":
			writeMockJSON(writer, http.StatusOK, `{"task_id":"7","domains":["example.com"]}`)
		case "/api/tasks/404":
			writeMockJSON(writer, http.StatusNotFound, `{"error":"task not found"}`)
		case "/api/tasks/500":
			writeMockJSON(writer, http.StatusInternalServerError, `{"error":"internal failure"}`)
		case "/api/exploration/findings":
			query := request.URL.Query()
			if query.Get("page") != "2" || query.Get("limit") != "50" || query.Get("task_id") != "7" || query.Get("severity") != "high" || query.Get("q") != "sql injection" {
				t.Errorf("unexpected list_findings query: %s", request.URL.RawQuery)
			}
			writeMockJSON(writer, http.StatusOK, `{"items":[{"id":"42","severity":"high"}],"total":1,"page":2,"page_size":50}`)
		case "/api/exploration/findings/f00000000000042":
			if request.URL.Query().Get("context_task") != "7" {
				t.Errorf("unexpected context_task: %s", request.URL.RawQuery)
			}
			writeMockJSON(writer, http.StatusOK, `{"id":"f00000000000042","finding_id":"f00000000000042"}`)
		case "/api/exploration/findings/f00000000000042/retests":
			var payload struct {
				Notes string `json:"notes"`
			}
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Errorf("decode retest body: %v", err)
			}
			if payload.Notes != "confirm fix" {
				t.Errorf("retest notes = %q", payload.Notes)
			}
			writeMockJSON(writer, http.StatusAccepted, `{"retest":{"id":1},"created":true}`)
		case "/api/report":
			if request.URL.Query().Get("task") != "7" {
				t.Errorf("unexpected report query: %s", request.URL.RawQuery)
			}
			writer.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write([]byte("# IMTREX report\n"))
		default:
			writeMockJSON(writer, http.StatusNotFound, `{"error":"not found"}`)
		}
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

func writeMockJSON(writer http.ResponseWriter, status int, body string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write([]byte(body))
}

func runMCP(t *testing.T, baseURL string, token string, lines []string) ([]rpcResponse, string, int) {
	t.Helper()
	input := strings.Join(lines, "\n") + "\n"
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	code := run([]string{"-url", baseURL, "-token", token}, strings.NewReader(input), &stdout, &stderr)
	responses := make([]rpcResponse, 0)
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var response rpcResponse
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("stdout line is not valid JSON-RPC: %q: %v", line, err)
		}
		if response.JSONRPC != "2.0" {
			t.Fatalf("response jsonrpc = %q, want 2.0", response.JSONRPC)
		}
		responses = append(responses, response)
	}
	return responses, stderr.String(), code
}

func decodeInitializeResult(t *testing.T, response rpcResponse) mcpInitializeResult {
	t.Helper()
	if response.Error != nil {
		t.Fatalf("initialize returned error: %+v", response.Error)
	}
	rawResult, err := json.Marshal(response.Result)
	if err != nil {
		t.Fatalf("marshal initialize result: %v", err)
	}
	var result mcpInitializeResult
	if err := json.Unmarshal(rawResult, &result); err != nil {
		t.Fatalf("unmarshal initialize result: %v", err)
	}
	return result
}

func decodeToolResult(t *testing.T, response rpcResponse) (string, bool) {
	t.Helper()
	if response.Error != nil {
		t.Fatalf("expected tool result, got rpc error %+v", response.Error)
	}
	result, ok := response.Result.(map[string]any)
	if !ok {
		t.Fatalf("tool result is %T, want object", response.Result)
	}
	isError, ok := result["isError"].(bool)
	if !ok {
		t.Fatalf("tool result isError is %T, want bool", result["isError"])
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("tool result content is %T, want non-empty array", result["content"])
	}
	block, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("tool content block is %T, want object", content[0])
	}
	if block["type"] != "text" {
		t.Fatalf("tool content type = %v, want text", block["type"])
	}
	text, ok := block["text"].(string)
	if !ok {
		t.Fatalf("tool content text is %T, want string", block["text"])
	}
	return text, isError
}

func requireToolSuccess(t *testing.T, response rpcResponse, wantText string) {
	t.Helper()
	text, isError := decodeToolResult(t, response)
	if isError {
		t.Fatalf("unexpected tool error: %s", text)
	}
	if text != wantText {
		t.Fatalf("tool text = %q, want %q", text, wantText)
	}
}

func requireToolError(t *testing.T, response rpcResponse, wantSubstring string) {
	t.Helper()
	text, isError := decodeToolResult(t, response)
	if !isError {
		t.Fatalf("expected isError=true, got text %q", text)
	}
	if !strings.Contains(text, wantSubstring) {
		t.Fatalf("error text %q does not contain %q", text, wantSubstring)
	}
}

func requireRPCError(t *testing.T, response rpcResponse, wantCode int) {
	t.Helper()
	if response.Error == nil {
		t.Fatalf("expected rpc error code %d, got result %+v", wantCode, response.Result)
	}
	if response.Error.Code != wantCode {
		t.Fatalf("rpc error code = %d, want %d (%s)", response.Error.Code, wantCode, response.Error.Message)
	}
}

func requireResponseID(t *testing.T, response rpcResponse, want string) {
	t.Helper()
	got := strings.TrimSpace(string(response.ID))
	if got != want {
		t.Fatalf("response id = %s, want %s", got, want)
	}
}
