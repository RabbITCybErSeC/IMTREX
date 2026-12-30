package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

var errStubDBTxUnsupported = errors.New("stub db transaction unsupported")

type recordedSQLQuery struct {
	query string
	args  []driver.NamedValue
}

type stubDBRecorder struct {
	mu      sync.Mutex
	queries []recordedSQLQuery
	begins  int
}

type stubDBDriver struct {
	recorder *stubDBRecorder
}

type stubDBConnector struct {
	recorder *stubDBRecorder
}

type stubDBConn struct {
	recorder *stubDBRecorder
}

type stubDBEmptyRows struct{}

type stubDBStmt struct {
	recorder *stubDBRecorder
	query    string
}

type routeContractHarness struct {
	server   *Server
	handler  http.Handler
	token    string
	skillDir string
	recorder *stubDBRecorder
}

type overlapRouteCase struct {
	name            string
	method          string
	path            string
	body            string
	wantStatus      int
	wantBodyContain string
	wantQuerySubstr string
	wantQueryArgs   []any
	wantBegin       bool
}

func (recorder *stubDBRecorder) reset() {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.queries = nil
	recorder.begins = 0
}

func (recorder *stubDBRecorder) recordQuery(query string, args []driver.NamedValue) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	copied := make([]driver.NamedValue, len(args))
	copy(copied, args)
	recorder.queries = append(recorder.queries, recordedSQLQuery{query: query, args: copied})
}

func (recorder *stubDBRecorder) recordBegin() {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.begins++
}

func (recorder *stubDBRecorder) snapshot() ([]recordedSQLQuery, int) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	copied := make([]recordedSQLQuery, len(recorder.queries))
	copy(copied, recorder.queries)
	return copied, recorder.begins
}

func (stubDriver stubDBDriver) Open(string) (driver.Conn, error) {
	return &stubDBConn{recorder: stubDriver.recorder}, nil
}

func (connector stubDBConnector) Connect(context.Context) (driver.Conn, error) {
	return &stubDBConn{recorder: connector.recorder}, nil
}

func (connector stubDBConnector) Driver() driver.Driver {
	return stubDBDriver{recorder: connector.recorder}
}

func (conn *stubDBConn) Prepare(query string) (driver.Stmt, error) {
	return &stubDBStmt{recorder: conn.recorder, query: query}, nil
}

func (conn *stubDBConn) Close() error { return nil }

func (conn *stubDBConn) Begin() (driver.Tx, error) {
	conn.recorder.recordBegin()
	return nil, errStubDBTxUnsupported
}

func (conn *stubDBConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	conn.recorder.recordBegin()
	return nil, errStubDBTxUnsupported
}

func (conn *stubDBConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	conn.recorder.recordQuery(query, args)
	return stubDBEmptyRows{}, nil
}

func (conn *stubDBConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	conn.recorder.recordQuery(query, args)
	return driver.RowsAffected(0), nil
}

func (stmt *stubDBStmt) Close() error  { return nil }
func (stmt *stubDBStmt) NumInput() int { return -1 }

func (stmt *stubDBStmt) Exec(args []driver.Value) (driver.Result, error) {
	stmt.recorder.recordQuery(stmt.query, valuesToNamed(args))
	return driver.RowsAffected(0), nil
}

func (stmt *stubDBStmt) Query(args []driver.Value) (driver.Rows, error) {
	stmt.recorder.recordQuery(stmt.query, valuesToNamed(args))
	return stubDBEmptyRows{}, nil
}

func (stubDBEmptyRows) Columns() []string              { return []string{"col"} }
func (stubDBEmptyRows) Close() error                   { return nil }
func (stubDBEmptyRows) Next(dest []driver.Value) error { return io.EOF }

func valuesToNamed(values []driver.Value) []driver.NamedValue {
	named := make([]driver.NamedValue, len(values))
	for index, value := range values {
		named[index] = driver.NamedValue{Ordinal: index + 1, Value: value}
	}
	return named
}

func newRouteContractHarness(t *testing.T) *routeContractHarness {
	t.Helper()

	skillDir := t.TempDir()
	demoSkillDir := filepath.Join(skillDir, "demo-skill")
	if err := os.MkdirAll(filepath.Join(demoSkillDir, "scripts"), 0o755); err != nil {
		t.Fatalf("create demo skill directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(demoSkillDir, "SKILL.md"), []byte("# demo skill\n"), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(demoSkillDir, "scripts", "extract.py"), []byte("print('ok')\n"), 0o644); err != nil {
		t.Fatalf("write extract.py: %v", err)
	}

	recorder := &stubDBRecorder{}
	sqlDB := sql.OpenDB(stubDBConnector{recorder: recorder})
	t.Cleanup(func() { _ = sqlDB.Close() })

	// Task "1" is marked deleting so intent overlap handlers return distinct 409/400
	// responses before touching a per-task store.
	engine := &Engine{}
	engine.deleting.Store("1", true)
	manager := &Manager{
		pg: &db.DB{DB: sqlDB},
		tasks: map[string]*Task{
			"1": {ID: "1"},
		},
	}
	jwtKey := []byte("0123456789abcdef0123456789abcdef")
	server := &Server{
		m:        manager,
		engine:   engine,
		skillDir: skillDir,
		jwtKey:   jwtKey,
	}
	token, err := signJWT(jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	return &routeContractHarness{
		server:   server,
		handler:  server.Handler(),
		token:    token,
		skillDir: skillDir,
		recorder: recorder,
	}
}

func (harness *routeContractHarness) doAuthenticated(method, target, body string) *httptest.ResponseRecorder {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, bodyReader)
	request.Header.Set("Authorization", "Bearer "+harness.token)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	harness.handler.ServeHTTP(response, request)
	return response
}

func TestRouteContractOverlapPrecedence(t *testing.T) {
	harness := newRouteContractHarness(t)

	cases := []overlapRouteCase{
		// 1. GET /api/exploration/activity/{history,stream} vs :seq
		{
			name:            "activity static history",
			method:          http.MethodGet,
			path:            "/api/exploration/activity/history",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"task not found"`,
		},
		{
			name:            "activity static stream",
			method:          http.MethodGet,
			path:            "/api/exploration/activity/stream",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"task not found"`,
		},
		{
			name:            "activity param seq",
			method:          http.MethodGet,
			path:            "/api/exploration/activity/7",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"no task"`,
		},

		// 2. GET /api/exploration/findings/{groups,asset-tree,stats,export,retests/active} vs :id/...
		{
			name:            "findings static groups",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/groups",
			wantStatus:      http.StatusInternalServerError,
			wantQuerySubstr: "findings",
		},
		{
			name:            "findings static asset-tree",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/asset-tree",
			wantStatus:      http.StatusOK,
			wantQuerySubstr: "findings",
		},
		{
			name:            "findings static stats",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/stats",
			wantStatus:      http.StatusInternalServerError,
			wantQuerySubstr: "findings",
		},
		{
			name:            "findings static export",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/export?scope=invalid",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad scope: invalid"`,
		},
		{
			name:            "findings static retests active",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/retests/active",
			wantStatus:      http.StatusOK,
			wantBodyContain: `"retests"`,
			wantQuerySubstr: "finding_retests",
		},
		{
			name:            "findings param id invalid",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/notanid",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad finding id"`,
		},
		{
			name:            "findings param id numeric",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/42",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"finding not found"`,
		},
		{
			name:            "findings param id lineage",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/notanid/lineage",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad finding id"`,
		},
		{
			name:            "findings param id retests",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/notanid/retests",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad finding id"`,
		},
		{
			name:            "findings param id traffic",
			method:          http.MethodGet,
			path:            "/api/exploration/findings/notanid/traffic",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid finding id"`,
		},

		// 3. GET /api/llm/records/{tasks,by-model} vs :id
		{
			name:            "llm records static tasks",
			method:          http.MethodGet,
			path:            "/api/llm/records/tasks",
			wantStatus:      http.StatusOK,
			wantBodyContain: `"tasks"`,
		},
		{
			name:            "llm records static by-model",
			method:          http.MethodGet,
			path:            "/api/llm/records/by-model",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"missing task"`,
		},
		{
			name:            "llm records param id invalid",
			method:          http.MethodGet,
			path:            "/api/llm/records/notanid",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid id"`,
		},
		{
			name:            "llm records param id numeric",
			method:          http.MethodGet,
			path:            "/api/llm/records/42",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"not found"`,
		},

		// 4. GET /api/skills/missing vs :name/{usage,files,files/*file}
		{
			name:            "skills static missing",
			method:          http.MethodGet,
			path:            "/api/skills/missing",
			wantStatus:      http.StatusOK,
			wantBodyContain: `"missing"`,
		},
		{
			name:            "skills param name usage",
			method:          http.MethodGet,
			path:            "/api/skills/Bad_Name/usage",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"illegal skill name"`,
		},
		{
			name:            "skills param name files list",
			method:          http.MethodGet,
			path:            "/api/skills/demo-skill/files",
			wantStatus:      http.StatusOK,
			wantBodyContain: `scripts/extract.py`,
		},
		{
			name:            "skills param name files wildcard",
			method:          http.MethodGet,
			path:            "/api/skills/demo-skill/files/scripts/extract.py",
			wantStatus:      http.StatusOK,
			wantBodyContain: `print('ok')`,
		},

		// 5. GET /api/visibility/skill/:name vs :kind/:id
		{
			name:            "visibility static skill prefix",
			method:          http.MethodGet,
			path:            "/api/visibility/skill/demo-skill",
			wantStatus:      http.StatusOK,
			wantBodyContain: `"agents"`,
			wantQuerySubstr: "agent_skill_visibility",
			wantQueryArgs:   []any{"demo-skill"},
		},
		{
			name:            "visibility param kind and id",
			method:          http.MethodGet,
			path:            "/api/visibility/mcp/42",
			wantStatus:      http.StatusOK,
			wantBodyContain: `"agents"`,
			wantQuerySubstr: "agent_visibility",
			wantQueryArgs:   []any{"mcp", int64(42)},
		},

		// 6. POST /api/companies/reattribute vs :id/scope
		{
			name:       "companies static reattribute",
			method:     http.MethodPost,
			path:       "/api/companies/reattribute",
			wantStatus: http.StatusInternalServerError,
			wantBegin:  true,
		},
		{
			name:            "companies param id scope invalid id",
			method:          http.MethodPost,
			path:            "/api/companies/notanid/scope",
			body:            `{}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid company id"`,
		},
		{
			name:            "companies param id scope invalid json",
			method:          http.MethodPost,
			path:            "/api/companies/42/scope",
			body:            `{`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid JSON`,
		},

		// 7. POST /api/conversations/delete/batch vs :id/{messages,stop,side-questions}
		{
			name:            "conversations static delete batch",
			method:          http.MethodPost,
			path:            "/api/conversations/delete/batch",
			body:            `{"ids":[]}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"the number of ids must be between 1 and 100"`,
		},
		{
			name:            "conversations param id messages",
			method:          http.MethodPost,
			path:            "/api/conversations/notanid/messages",
			body:            `{}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad conversation id"`,
		},
		{
			name:            "conversations param id stop",
			method:          http.MethodPost,
			path:            "/api/conversations/42/stop",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"conversation not found"`,
		},
		{
			name:            "conversations param id side-questions",
			method:          http.MethodPost,
			path:            "/api/conversations/42/side-questions",
			wantStatus:      http.StatusServiceUnavailable,
			wantBodyContain: `"the side-question service is unavailable"`,
		},

		// 8. POST /api/skills/upload vs :name/dirs
		{
			name:            "skills static upload",
			method:          http.MethodPost,
			path:            "/api/skills/upload",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"the uploaded file is missing`,
		},
		{
			name:            "skills param name dirs",
			method:          http.MethodPost,
			path:            "/api/skills/demo-skill/dirs",
			body:            `{"path":"notes"}`,
			wantStatus:      http.StatusCreated,
			wantBodyContain: `"notes"`,
		},

		// 9. POST /api/task-archives/{restore/batch,delete/batch} vs :id/restore
		{
			name:            "task-archives static restore batch",
			method:          http.MethodPost,
			path:            "/api/task-archives/restore/batch",
			body:            `{"archive_ids":[]}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"archive_ids must not be empty"`,
		},
		{
			name:            "task-archives static delete batch",
			method:          http.MethodPost,
			path:            "/api/task-archives/delete/batch",
			body:            `{"archive_ids":[]}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"archive_ids must not be empty"`,
		},
		{
			name:            "task-archives param id restore",
			method:          http.MethodPost,
			path:            "/api/task-archives/restore/restore",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid archive id"`,
		},

		// 10. POST /api/tasks/{category/batch,control/batch,archive/batch} vs :id/...
		{
			name:            "tasks static category batch",
			method:          http.MethodPost,
			path:            "/api/tasks/category/batch",
			body:            `{"task_ids":[],"category_id":null}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"the number of task_ids must be between 1 and`,
		},
		{
			name:            "tasks static control batch",
			method:          http.MethodPost,
			path:            "/api/tasks/control/batch",
			body:            `{"task_ids":[],"action":"pause"}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"the number of task_ids must be between 1 and`,
		},
		{
			name:            "tasks static archive batch",
			method:          http.MethodPost,
			path:            "/api/tasks/archive/batch",
			body:            `{"task_ids":[]}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"task_ids must not be empty"`,
		},
		{
			name:            "tasks param id control",
			method:          http.MethodPost,
			path:            "/api/tasks/missing/control",
			body:            `{"action":"pause"}`,
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"task not found"`,
		},
		{
			name:            "tasks param id archive",
			method:          http.MethodPost,
			path:            "/api/tasks/missing/archive",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"invalid task id"`,
		},

		// 11. POST /api/tasks/:id/intents/rerun-blocked vs :iid/{control,messages,rerun,side-questions}
		{
			name:            "task intents static rerun-blocked",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/rerun-blocked",
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"the task is being deleted, so intents cannot be rerun"`,
		},
		{
			name:            "task intents param iid control",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/7/control",
			body:            `{"action":"pause"}`,
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"the task is being deleted, so its intents cannot be controlled"`,
		},
		{
			name:            "task intents param iid messages",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/7/messages",
			body:            `{"message":"hello","request_id":"req-1"}`,
			wantStatus:      http.StatusConflict,
			wantBodyContain: `"the task is being deleted, so a message cannot be sent to the worker"`,
		},
		{
			name:            "task intents param iid rerun",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/notanid/rerun",
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"bad intent id"`,
		},
		{
			name:            "task intents param iid side-questions",
			method:          http.MethodPost,
			path:            "/api/tasks/1/intents/7/side-questions",
			wantStatus:      http.StatusServiceUnavailable,
			wantBodyContain: `"the side-question service is unavailable"`,
		},

		// 12. POST /api/tools/{custom,custom/test} vs :key/reset
		{
			name:            "tools static custom create",
			method:          http.MethodPost,
			path:            "/api/tools/custom",
			body:            `{}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"key must start with a lowercase letter`,
		},
		{
			name:            "tools static custom test",
			method:          http.MethodPost,
			path:            "/api/tools/custom/test",
			body:            `{"kind":"shell"}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"a shell-type tool is a bash environment declaration`,
		},
		{
			name:            "tools param key reset with static prefix key",
			method:          http.MethodPost,
			path:            "/api/tools/custom/reset",
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"not a builtin tool, or it does not exist: custom"`,
		},

		// 13. PUT /api/tools/custom/:key vs :key
		{
			name:            "tools static custom update",
			method:          http.MethodPut,
			path:            "/api/tools/custom/my_tool",
			body:            `{}`,
			wantStatus:      http.StatusBadRequest,
			wantBodyContain: `"only a custom tool can be edited"`,
		},
		{
			name:            "tools param key update",
			method:          http.MethodPut,
			path:            "/api/tools/my_tool",
			body:            `{}`,
			wantStatus:      http.StatusNotFound,
			wantBodyContain: `"tool not found: my_tool"`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			harness.recorder.reset()
			response := harness.doAuthenticated(testCase.method, testCase.path, testCase.body)

			if response.Code != testCase.wantStatus {
				t.Fatalf("%s %s status = %d, want %d; body=%s", testCase.method, testCase.path, response.Code, testCase.wantStatus, response.Body.String())
			}
			if testCase.wantBodyContain != "" && !strings.Contains(response.Body.String(), testCase.wantBodyContain) {
				t.Fatalf("%s %s body = %s, want substring %q", testCase.method, testCase.path, response.Body.String(), testCase.wantBodyContain)
			}
			queries, begins := harness.recorder.snapshot()
			if testCase.wantQuerySubstr != "" {
				var matchedQuery *recordedSQLQuery
				for index := range queries {
					if strings.Contains(queries[index].query, testCase.wantQuerySubstr) {
						matchedQuery = &queries[index]
						break
					}
				}
				if matchedQuery == nil {
					t.Fatalf("%s %s queries = %+v, want query containing %q", testCase.method, testCase.path, queries, testCase.wantQuerySubstr)
				}
				if len(testCase.wantQueryArgs) > 0 {
					if len(matchedQuery.args) != len(testCase.wantQueryArgs) {
						t.Fatalf("%s %s query args = %+v, want %v", testCase.method, testCase.path, matchedQuery.args, testCase.wantQueryArgs)
					}
					for argIndex, wantArg := range testCase.wantQueryArgs {
						if matchedQuery.args[argIndex].Value != wantArg {
							t.Fatalf("%s %s query arg[%d] = %#v, want %#v", testCase.method, testCase.path, argIndex, matchedQuery.args[argIndex].Value, wantArg)
						}
					}
				}
			}
			if testCase.wantBegin && begins == 0 {
				t.Fatalf("%s %s expected DB transaction begin, got 0", testCase.method, testCase.path)
			}
		})
	}
}

func TestRouteContractSkillWildcardAndDecoding(t *testing.T) {
	harness := newRouteContractHarness(t)

	cases := []struct {
		name            string
		path            string
		wantStatuses    []int
		wantBodyContain string
		wantNotContain  string
	}{
		{
			name:            "list skill files",
			path:            "/api/skills/demo-skill/files",
			wantStatuses:    []int{http.StatusOK},
			wantBodyContain: `"scripts/extract.py"`,
		},
		{
			name:            "read nested skill file",
			path:            "/api/skills/demo-skill/files/scripts/extract.py",
			wantStatuses:    []int{http.StatusOK},
			wantBodyContain: `print('ok')`,
		},
		{
			name:            "empty wildcard file path rejected",
			path:            "/api/skills/demo-skill/files/",
			wantStatuses:    []int{http.StatusBadRequest},
			wantBodyContain: `"invalid path: empty or too long"`,
		},
		{
			// ServeMux cleans double slashes with 307; Gin with RemoveExtraSlash=false rejects directly with 400.
			name:           "double slash path never serves outside file",
			path:           "/api/skills/demo-skill/files//etc/passwd",
			wantStatuses:   []int{http.StatusBadRequest, http.StatusTemporaryRedirect},
			wantNotContain: "root:",
		},
		{
			name:            "percent-encoded leading slash in wildcard rejected",
			path:            "/api/skills/demo-skill/files/%2Fetc%2Fpasswd",
			wantStatuses:    []int{http.StatusBadRequest},
			wantBodyContain: `"invalid path: must be relative with no empty segments"`,
			wantNotContain:  "root:",
		},
		{
			name:            "encoded slash stays in skill name parameter",
			path:            "/api/skills/foo%2Fbar/files",
			wantStatuses:    []int{http.StatusBadRequest},
			wantBodyContain: `"invalid skill name"`,
		},
		{
			name:            "double-encoded traversal rejected",
			path:            "/api/skills/demo-skill/files/%252e%252e/secret",
			wantStatuses:    []int{http.StatusBadRequest},
			wantBodyContain: `illegal character '%'`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			response := harness.doAuthenticated(http.MethodGet, testCase.path, "")
			statusMatched := false
			for _, wantStatus := range testCase.wantStatuses {
				if response.Code == wantStatus {
					statusMatched = true
					break
				}
			}
			if !statusMatched {
				t.Fatalf("GET %s status = %d, want one of %v; body=%s", testCase.path, response.Code, testCase.wantStatuses, response.Body.String())
			}
			if testCase.wantBodyContain != "" && !strings.Contains(response.Body.String(), testCase.wantBodyContain) {
				t.Fatalf("GET %s body = %s, want substring %q", testCase.path, response.Body.String(), testCase.wantBodyContain)
			}
			if testCase.wantNotContain != "" && strings.Contains(response.Body.String(), testCase.wantNotContain) {
				t.Fatalf("GET %s body unexpectedly leaked %q", testCase.path, testCase.wantNotContain)
			}
		})
	}
}

func TestRouteContractMiddlewareAndIsolation(t *testing.T) {
	harness := newRouteContractHarness(t)

	t.Run("security headers on api health and root", func(t *testing.T) {
		apiResponse := httptest.NewRecorder()
		harness.handler.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "/api/health", nil))
		if apiResponse.Code != http.StatusOK {
			t.Fatalf("GET /api/health status = %d, want 200", apiResponse.Code)
		}
		for headerName, wantValue := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "SAMEORIGIN",
			"Referrer-Policy":        "same-origin",
			"Cache-Control":          "no-store",
		} {
			if got := apiResponse.Header().Get(headerName); got != wantValue {
				t.Errorf("/api/health header %s = %q, want %q", headerName, got, wantValue)
			}
		}

		rootResponse := httptest.NewRecorder()
		harness.handler.ServeHTTP(rootResponse, httptest.NewRequest(http.MethodGet, "/", nil))
		if rootResponse.Code != http.StatusNotFound {
			t.Fatalf("GET / status = %d, want 404", rootResponse.Code)
		}
		for headerName, wantValue := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "SAMEORIGIN",
			"Referrer-Policy":        "same-origin",
		} {
			if got := rootResponse.Header().Get(headerName); got != wantValue {
				t.Errorf("/ header %s = %q, want %q", headerName, got, wantValue)
			}
		}
		if got := rootResponse.Header().Get("Cache-Control"); got == "no-store" {
			t.Errorf("/ unexpectedly set Cache-Control: no-store")
		}
		rootBody := strings.ToLower(rootResponse.Body.String())
		for _, forbidden := range []string{"embedui", "next dev", "binary"} {
			if strings.Contains(rootBody, forbidden) {
				t.Errorf("/ 404 body leaked %q: %s", forbidden, rootResponse.Body.String())
			}
		}
	})

	t.Run("cors origin allowlist and unauthenticated preflight", func(t *testing.T) {
		allowedRequest := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		allowedRequest.Host = "localhost:5173"
		allowedRequest.Header.Set("Origin", "http://localhost:5173")
		allowedResponse := httptest.NewRecorder()
		harness.handler.ServeHTTP(allowedResponse, allowedRequest)
		if got := allowedResponse.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
			t.Fatalf("allowed origin header = %q, want http://localhost:5173", got)
		}
		if got := allowedResponse.Header().Get("Vary"); got != "Origin" {
			t.Fatalf("allowed origin Vary = %q, want Origin", got)
		}

		evilRequest := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		evilRequest.Header.Set("Origin", "https://evil.example")
		evilResponse := httptest.NewRecorder()
		harness.handler.ServeHTTP(evilResponse, evilRequest)
		if got := evilResponse.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("disallowed origin unexpectedly received Access-Control-Allow-Origin=%q", got)
		}

		preflightRequest := httptest.NewRequest(http.MethodOptions, "/api/tasks", nil)
		preflightRequest.Header.Set("Origin", "http://localhost:5173")
		preflightResponse := httptest.NewRecorder()
		harness.handler.ServeHTTP(preflightResponse, preflightRequest)
		if preflightResponse.Code != http.StatusNoContent {
			t.Fatalf("OPTIONS /api/tasks status = %d, want 204", preflightResponse.Code)
		}
		for headerName, wantValue := range map[string]string{
			"Access-Control-Allow-Origin":  "http://localhost:5173",
			"Vary":                         "Origin",
			"Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
			"Access-Control-Allow-Headers": "Content-Type,Authorization",
		} {
			if got := preflightResponse.Header().Get(headerName); got != wantValue {
				t.Errorf("OPTIONS header %s = %q, want %q", headerName, got, wantValue)
			}
		}
	})

	t.Run("unknown api path auth and 404 isolation", func(t *testing.T) {
		unauthResponse := httptest.NewRecorder()
		harness.handler.ServeHTTP(unauthResponse, httptest.NewRequest(http.MethodGet, "/api/does-not-exist", nil))
		if unauthResponse.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET /api/does-not-exist status = %d, want 401; body=%s", unauthResponse.Code, unauthResponse.Body.String())
		}
		var errPayload map[string]string
		if err := json.Unmarshal(unauthResponse.Body.Bytes(), &errPayload); err != nil {
			t.Fatalf("decode 401 body: %v", err)
		}
		if errPayload["error"] != "Unauthorized" {
			t.Fatalf("401 error = %q, want Unauthorized", errPayload["error"])
		}

		authUnknownResponse := harness.doAuthenticated(http.MethodPost, "/api/tasks/missing/intents/control/batch", `{"action":"pause"}`)
		if authUnknownResponse.Code != http.StatusNotFound {
			t.Fatalf("authenticated unknown API status = %d, want 404; body=%s", authUnknownResponse.Code, authUnknownResponse.Body.String())
		}
		if !strings.Contains(authUnknownResponse.Body.String(), "404 page not found") {
			t.Fatalf("authenticated unknown API body = %q, want 404 page not found", authUnknownResponse.Body.String())
		}
	})

	t.Run("query token rejected on SSE and REST routes", func(t *testing.T) {
		queryCases := []struct {
			name        string
			path        string
			cancelCtx   bool
			wantStatus  int
			wantSSE     bool
			wantContain string
		}{
			{
				name:        "logs SSE stream rejects query token",
				path:        "/api/logs/stream?token=" + harness.token,
				cancelCtx:   true,
				wantStatus:  http.StatusUnauthorized,
				wantContain: `"Unauthorized"`,
			},
			{
				name:        "update SSE stream rejects query token",
				path:        "/api/update/stream?token=" + harness.token,
				cancelCtx:   true,
				wantStatus:  http.StatusUnauthorized,
				wantContain: `"Unauthorized"`,
			},
			{
				name:        "activity SSE stream rejects query token",
				path:        "/api/exploration/activity/stream?token=" + harness.token,
				wantStatus:  http.StatusUnauthorized,
				wantContain: `"Unauthorized"`,
			},
			{
				name:        "side-questions SSE events rejects query token",
				path:        "/api/side-questions/req-1/events?token=" + harness.token,
				wantStatus:  http.StatusUnauthorized,
				wantContain: `"Unauthorized"`,
			},
			{
				name:        "REST tasks rejects query token",
				path:        "/api/tasks?token=" + harness.token,
				wantStatus:  http.StatusUnauthorized,
				wantContain: `"Unauthorized"`,
			},
			{
				name:        "REST activity history rejects query token",
				path:        "/api/exploration/activity/history?token=" + harness.token,
				wantStatus:  http.StatusUnauthorized,
				wantContain: `"Unauthorized"`,
			},
		}

		for _, testCase := range queryCases {
			t.Run(testCase.name, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodGet, testCase.path, nil)
				if testCase.cancelCtx {
					// Pre-cancelling exits the SSE loop right after headers and initial flush.
					ctx, cancel := context.WithCancel(request.Context())
					cancel()
					request = request.WithContext(ctx)
				}
				response := httptest.NewRecorder()
				harness.handler.ServeHTTP(response, request)

				if response.Code != testCase.wantStatus {
					t.Fatalf("GET %s status = %d, want %d; body=%s", testCase.path, response.Code, testCase.wantStatus, response.Body.String())
				}
				if testCase.wantSSE {
					if got := response.Header().Get("Content-Type"); got != "text/event-stream" {
						t.Errorf("Content-Type = %q, want text/event-stream", got)
					}
					if got := response.Header().Get("Cache-Control"); got != "no-cache" {
						t.Errorf("Cache-Control = %q, want no-cache", got)
					}
					if got := response.Header().Get("X-Accel-Buffering"); got != "no" {
						t.Errorf("X-Accel-Buffering = %q, want no", got)
					}
				}
				if testCase.wantContain != "" && !strings.Contains(response.Body.String(), testCase.wantContain) {
					t.Fatalf("GET %s body = %s, want substring %q", testCase.path, response.Body.String(), testCase.wantContain)
				}
			})
		}
	})
}
