package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

type toolsSkillsRouteCase struct {
	name        string
	method      string
	target      string
	body        string
	contentType string
	serviceErr  error
	wantCall    []any
	wantStatus  int
	wantJSON    string
}

type fakeToolsSkillsService struct {
	// Unused operations fail if a tested request is dispatched to them.
	ToolService
	MCPService
	SkillService
	err   error
	calls [][]any
}

func TestToolsSkillsCustomRoutePrecedence(t *testing.T) {
	runToolsSkillsRouteCases(t, []toolsSkillsRouteCase{
		{
			name: "create custom tool accepts trailing JSON", method: http.MethodPost, target: "/api/tools/custom",
			body: `{"key":"sample","kind":"script","enabled":true,"exec":{"fixture":true}} {"key":"ignored"}`,
			wantCall: []any{"CreateCustomTool", CustomToolRequest{
				Key: "sample", Kind: "script", Exec: json.RawMessage(`{"fixture":true}`),
				Enabled: true,
			}},
			wantStatus: http.StatusOK, wantJSON: `{"key":"sample"}`,
		},
		{
			name: "test custom tool returns execution error as a result", method: http.MethodPost, target: "/api/tools/custom/test",
			body: `{"kind":"script","exec":{},"params":{"input":"sample"}}`,
			wantCall: []any{"TestCustomTool", CustomToolTestRequest{
				Kind: "script", Exec: json.RawMessage(`{}`), Params: map[string]any{"input": "sample"},
			}},
			wantStatus: http.StatusOK, wantJSON: `{"output":"fixture output","is_error":true}`,
		},
		{
			name: "custom as reset key", method: http.MethodPost, target: "/api/tools/custom/reset",
			wantCall:   []any{"ResetTool", "custom"},
			wantStatus: http.StatusOK, wantJSON: `{"ok":true}`,
		},
		{
			name: "custom as ordinary update key", method: http.MethodPut, target: "/api/tools/custom",
			body: `{"description":"updated","schema":{},"agents":["auto"],"enabled":true}`,
			wantCall: []any{"UpdateTool", "custom", ToolUpdateRequest{
				Description: "updated", Schema: json.RawMessage(`{}`), Agents: []string{"auto"}, Enabled: true,
			}},
			wantStatus: http.StatusOK, wantJSON: `{"ok":true}`,
		},
		{
			name: "nested custom update uses decoded key", method: http.MethodPut, target: "/api/tools/custom/sample%5Ftool",
			body:       `{"description":"nested","kind":"shell","deferred":true}`,
			wantCall:   []any{"UpdateCustomTool", "sample_tool", CustomToolRequest{Kind: "shell", Deferred: true, Description: "nested"}},
			wantStatus: http.StatusOK, wantJSON: `{"ok":true}`,
		},
		{
			name: "custom create preserves decoder type name", method: http.MethodPost, target: "/api/tools/custom",
			body:       `{"enabled":"true"}`,
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"json: cannot unmarshal string into Go struct field CustomToolRequest.enabled of type bool"}`,
		},
		{
			name: "custom create preserves raw decoder error", method: http.MethodPost, target: "/api/tools/custom",
			body:       `{`,
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"unexpected EOF"}`,
		},
		{
			name: "custom test uses fixed decoder error", method: http.MethodPost, target: "/api/tools/custom/test",
			body:       `{`,
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid request body"}`,
		},
		{
			name: "missing update key is rejected before malformed body", method: http.MethodPut, target: "/api/tools/absent",
			body: `{`, wantCall: []any{"CheckToolExists", "absent"},
			serviceErr: &ServiceError{Kind: ErrNotFound, Message: "tool not found: absent"},
			wantStatus: http.StatusNotFound, wantJSON: `{"error":"tool not found: absent"}`,
		},
	})
}

func TestToolsSkillsSkillRoutePrecedence(t *testing.T) {
	uploadBody, uploadType := makeToolsSkillsUpload(t, "file")
	wrongFieldBody, wrongFieldType := makeToolsSkillsUpload(t, "archive")
	runToolsSkillsRouteCases(t, []toolsSkillsRouteCase{
		{
			name: "missing skills with malformed limit", method: http.MethodGet, target: "/api/skills/missing?limit=12nope",
			wantCall:   []any{"MissingSkills", 0},
			wantStatus: http.StatusOK, wantJSON: `{"missing":["sample"]}`,
		},
		{
			name: "usage for skill named missing preserves signed limit", method: http.MethodGet, target: "/api/skills/missing/usage?limit=-3",
			wantCall:   []any{"SkillUsage", "missing", -3},
			wantStatus: http.StatusOK, wantJSON: `{"calls":["sample-call"]}`,
		},
		{
			name: "upload with exact overwrite flag", method: http.MethodPost, target: "/api/skills/upload?overwrite=true",
			body: uploadBody, contentType: uploadType,
			wantCall:   []any{"UploadSkill", "sample.zip", "fixture archive bytes", true},
			wantStatus: http.StatusCreated, wantJSON: `{"name":"sample","files":2}`,
		},
		{
			name: "uppercase overwrite does not bypass conflict", method: http.MethodPost, target: "/api/skills/upload?overwrite=TRUE",
			body: uploadBody, contentType: uploadType,
			wantCall:   []any{"UploadSkill", "sample.zip", "fixture archive bytes", false},
			serviceErr: &ServiceError{Kind: ErrConflict, Message: "the skill already exists: sample (to overwrite it, confirm and retry)"},
			wantStatus: http.StatusConflict, wantJSON: `{"error":"the skill already exists: sample (to overwrite it, confirm and retry)"}`,
		},
		{
			name: "multipart upload requires file field", method: http.MethodPost, target: "/api/skills/upload",
			body: wrongFieldBody, contentType: wrongFieldType,
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"the uploaded file is missing (form field file) or exceeds the size limit"}`,
		},
		{
			name: "create directory within skill named upload", method: http.MethodPost, target: "/api/skills/upload/dirs",
			body:       `{"path":"docs/examples"}`,
			wantCall:   []any{"CreateSkillDir", "upload", SkillDirRequest{Path: "docs/examples"}},
			wantStatus: http.StatusCreated, wantJSON: `{"dir":"docs/examples"}`,
		},
	})
}

func TestToolsSkillsWildcardParsing(t *testing.T) {
	runToolsSkillsRouteCases(t, []toolsSkillsRouteCase{
		{
			name: "files without trailing separator lists files", method: http.MethodGet, target: "/api/skills/sample/files",
			wantCall:   []any{"ListSkillFiles", "sample"},
			wantStatus: http.StatusOK, wantJSON: `{"files":["docs/guide.md"]}`,
		},
		{
			name: "files with trailing separator sends empty wildcard", method: http.MethodGet, target: "/api/skills/sample/files/",
			wantCall:   []any{"ReadSkillFile", "sample", ""},
			serviceErr: &ServiceError{Kind: ErrValidation, Message: "invalid path: empty or too long"},
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid path: empty or too long"}`,
		},
		{
			name: "nested file path decodes slash and space", method: http.MethodGet, target: "/api/skills/sample/files/docs%2Fquick%20start.md",
			wantCall:   []any{"ReadSkillFile", "sample", "docs/quick start.md"},
			wantStatus: http.StatusOK, wantJSON: `{"file":"docs/quick start.md","content":"fixture content"}`,
		},
		{
			name: "literal second slash reaches service", method: http.MethodGet, target: "/api/skills/sample/files//docs/guide.md",
			wantCall:   []any{"ReadSkillFile", "sample", "/docs/guide.md"},
			serviceErr: &ServiceError{Kind: ErrValidation, Message: "invalid path: must be relative with no empty segments"},
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid path: must be relative with no empty segments"}`,
		},
		{
			name: "encoded second slash reaches service before body decode", method: http.MethodPut, target: "/api/skills/sample/files/%2Fdocs/guide.md",
			body: `{`, wantCall: []any{"CheckSkillPath", "sample", "/docs/guide.md"},
			serviceErr: &ServiceError{Kind: ErrValidation, Message: "invalid path: must be relative with no empty segments"},
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid path: must be relative with no empty segments"}`,
		},
		{
			name: "delete wildcard is decoded only once", method: http.MethodDelete, target: "/api/skills/sample/files/docs%252Fguide.md",
			wantCall:   []any{"DeleteSkillPath", "sample", "docs%2Fguide.md"},
			serviceErr: &ServiceError{Kind: ErrValidation, Message: "invalid path: illegal character '%'"},
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid path: illegal character '%'"}`,
		},
		{
			name: "encoded slash stays inside the skill name", method: http.MethodGet, target: "/api/skills/sample%2Fother/files",
			wantCall:   []any{"ListSkillFiles", "sample/other"},
			serviceErr: &ServiceError{Kind: ErrValidation, Message: "invalid skill name"},
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid skill name"}`,
		},
	})
}

func TestToolsSkillsWriteDecoderParity(t *testing.T) {
	const target = "/api/skills/sample/files/docs/guide.md"
	const prefix, suffix = `{"content":"`, `"}`
	const limit = 2 * 1024 * 1024
	contentAtLimit := strings.Repeat("x", limit-len(prefix)-len(suffix))
	runToolsSkillsRouteCases(t, []toolsSkillsRouteCase{
		{
			name: "write decodes only the first value", method: http.MethodPut, target: target,
			body:       `{"content":"first"} {"content":"ignored"}`,
			wantCall:   []any{"WriteSkillFile", "sample", "docs/guide.md", SkillWriteRequest{Content: "first"}},
			wantStatus: http.StatusOK, wantJSON: `{"ok":true}`,
		},
		{
			name: "write accepts JSON exactly at two MiB", method: http.MethodPut, target: target,
			body:       prefix + contentAtLimit + suffix,
			wantCall:   []any{"WriteSkillFile", "sample", "docs/guide.md", SkillWriteRequest{Content: contentAtLimit}},
			wantStatus: http.StatusOK, wantJSON: `{"ok":true}`,
		},
		{
			name: "write one byte over two MiB returns 400 not 413", method: http.MethodPut, target: target,
			body:       prefix + contentAtLimit + "x" + suffix,
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"invalid request body"}`,
		},
	})
}

func TestToolsSkillsMCPNumericParity(t *testing.T) {
	runToolsSkillsRouteCases(t, []toolsSkillsRouteCase{
		{
			name: "delete passes malformed ID as zero", method: http.MethodDelete, target: "/api/mcp/not-a-number",
			wantCall:   []any{"DeleteMCP", int64(0)},
			wantStatus: http.StatusOK, wantJSON: `{"deleted":0}`,
		},
		{
			name: "delete keeps ParseInt overflow result", method: http.MethodDelete, target: "/api/mcp/9223372036854775808",
			wantCall:   []any{"DeleteMCP", int64(math.MaxInt64)},
			wantStatus: http.StatusOK, wantJSON: `{"deleted":9223372036854775807}`,
		},
		{
			name: "cached tools passes malformed ID as zero", method: http.MethodGet, target: "/api/mcp/42oops/tools",
			wantCall:   []any{"MCPTools", int64(0)},
			wantStatus: http.StatusOK, wantJSON: `{"tools":[]}`,
		},
		{
			name: "cached tools parses decoded signed ID", method: http.MethodGet, target: "/api/mcp/%2B42/tools",
			wantCall:   []any{"MCPTools", int64(42)},
			wantStatus: http.StatusOK, wantJSON: `{"tools":[]}`,
		},
		{
			name: "refresh passes malformed ID through to service lookup", method: http.MethodPost, target: "/api/mcp/not-a-number/refresh",
			wantCall:   []any{"RefreshMCP", int64(0)},
			serviceErr: &ServiceError{Kind: ErrNotFound, Message: "MCP not found"},
			wantStatus: http.StatusNotFound, wantJSON: `{"error":"MCP not found"}`,
		},
		{
			name: "save preserves numeric ID precision", method: http.MethodPost, target: "/api/mcp",
			body:       `{"id":9007199254740993,"name":"sample","env":{"FIXTURE":"value"}}`,
			wantCall:   []any{"SaveMCP", MCPConfigRequest{ID: 9007199254740993, Name: "sample", Env: json.RawMessage(`{"FIXTURE":"value"}`)}},
			wantStatus: http.StatusOK, wantJSON: `{"id":42}`,
		},
		{
			name: "save preserves decoder type name", method: http.MethodPost, target: "/api/mcp",
			body:       `{"id":"42"}`,
			wantStatus: http.StatusBadRequest, wantJSON: `{"error":"json: cannot unmarshal string into Go struct field MCPConfigRequest.id of type int64"}`,
		},
	})
}

func runToolsSkillsRouteCases(t *testing.T, cases []toolsSkillsRouteCase) {
	t.Helper()
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			service := &fakeToolsSkillsService{err: testCase.serviceErr}
			engine := NewEngine()
			NewToolsSkillsHandler(service, service, service).RegisterRoutes(engine)
			request := httptest.NewRequest(testCase.method, testCase.target, strings.NewReader(testCase.body))
			if testCase.contentType != "" {
				request.Header.Set("Content-Type", testCase.contentType)
			}
			response := httptest.NewRecorder()

			engine.ServeHTTP(response, request)

			if response.Code != testCase.wantStatus {
				t.Errorf("status = %d, want %d; body = %s", response.Code, testCase.wantStatus, response.Body)
			}
			var wantCalls [][]any
			if testCase.wantCall != nil {
				wantCalls = [][]any{testCase.wantCall}
			}
			if !reflect.DeepEqual(service.calls, wantCalls) {
				t.Errorf("service calls = %.180v, want %.180v", service.calls, wantCalls)
			}
			gotJSON := decodeToolsSkillsResponse(t, response.Body.String())
			wantJSON := decodeToolsSkillsResponse(t, testCase.wantJSON)
			if !reflect.DeepEqual(gotJSON, wantJSON) {
				t.Errorf("body = %s, want %s", response.Body, testCase.wantJSON)
			}
		})
	}
}

func decodeToolsSkillsResponse(t *testing.T, body string) any {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	var value, trailing any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("invalid JSON response %q: %v", body, err)
	}
	if err := decoder.Decode(&trailing); err != io.EOF {
		t.Fatalf("expected one JSON value in %q; trailing decode error = %v", body, err)
	}
	return value
}

func makeToolsSkillsUpload(t *testing.T, field string) (body, contentType string) {
	t.Helper()
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	if err := writer.SetBoundary("tools-skills-test-boundary"); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile(field, "sample.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, "fixture archive bytes"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.String(), writer.FormDataContentType()
}

func (service *fakeToolsSkillsService) record(operation string, arguments ...any) error {
	service.calls = append(service.calls, append([]any{operation}, arguments...))
	return service.err
}

func (service *fakeToolsSkillsService) CheckReady() error {
	return service.err
}

func (service *fakeToolsSkillsService) CheckToolExists(key string) error {
	if service.err != nil {
		return service.record("CheckToolExists", key)
	}
	return nil
}

func (service *fakeToolsSkillsService) CheckCustomToolEditable(key string) error {
	if service.err != nil {
		return service.record("CheckCustomToolEditable", key)
	}
	return nil
}

func (service *fakeToolsSkillsService) CheckSkillName(name string) error {
	if service.err != nil {
		return service.record("CheckSkillName", name)
	}
	return nil
}

func (service *fakeToolsSkillsService) CheckSkillPath(name, relPath string) error {
	if service.err != nil {
		return service.record("CheckSkillPath", name, relPath)
	}
	return nil
}

func (service *fakeToolsSkillsService) CreateCustomTool(request CustomToolRequest) (string, error) {
	return "sample", service.record("CreateCustomTool", request)
}

func (service *fakeToolsSkillsService) TestCustomTool(_ context.Context, request CustomToolTestRequest) (CustomToolTestResult, error) {
	return CustomToolTestResult{Output: "fixture output", IsError: true}, service.record("TestCustomTool", request)
}

func (service *fakeToolsSkillsService) ResetTool(key string) error {
	return service.record("ResetTool", key)
}

func (service *fakeToolsSkillsService) UpdateTool(key string, request ToolUpdateRequest) error {
	return service.record("UpdateTool", key, request)
}

func (service *fakeToolsSkillsService) UpdateCustomTool(key string, request CustomToolRequest) error {
	return service.record("UpdateCustomTool", key, request)
}

func (service *fakeToolsSkillsService) MissingSkills(limit int) (any, error) {
	return []string{"sample"}, service.record("MissingSkills", limit)
}

func (service *fakeToolsSkillsService) SkillUsage(name string, limit int) (any, error) {
	return []string{"sample-call"}, service.record("SkillUsage", name, limit)
}

func (service *fakeToolsSkillsService) UploadSkill(filename string, file io.Reader, overwrite bool) (SkillUploadResult, error) {
	content, err := io.ReadAll(file)
	if err != nil {
		return SkillUploadResult{}, err
	}
	return SkillUploadResult{Name: "sample", Files: 2}, service.record("UploadSkill", filename, string(content), overwrite)
}

func (service *fakeToolsSkillsService) CreateSkillDir(name string, request SkillDirRequest) (string, error) {
	return "docs/examples", service.record("CreateSkillDir", name, request)
}

func (service *fakeToolsSkillsService) ListSkillFiles(name string) ([]string, error) {
	return []string{"docs/guide.md"}, service.record("ListSkillFiles", name)
}

func (service *fakeToolsSkillsService) ReadSkillFile(name, file string) (SkillFileResult, error) {
	return SkillFileResult{Content: "fixture content", File: file}, service.record("ReadSkillFile", name, file)
}

func (service *fakeToolsSkillsService) WriteSkillFile(name, file string, request SkillWriteRequest) error {
	return service.record("WriteSkillFile", name, file, request)
}

func (service *fakeToolsSkillsService) DeleteSkillPath(name, file string) (string, error) {
	return file, service.record("DeleteSkillPath", name, file)
}

func (service *fakeToolsSkillsService) DeleteMCP(id int64) error {
	return service.record("DeleteMCP", id)
}

func (service *fakeToolsSkillsService) MCPTools(id int64) ([]db.MCPTool, error) {
	return []db.MCPTool{}, service.record("MCPTools", id)
}

func (service *fakeToolsSkillsService) RefreshMCP(_ context.Context, id int64) ([]db.MCPTool, error) {
	return []db.MCPTool{}, service.record("RefreshMCP", id)
}

func (service *fakeToolsSkillsService) SaveMCP(_ context.Context, request MCPConfigRequest) (int64, error) {
	return 42, service.record("SaveMCP", request)
}
