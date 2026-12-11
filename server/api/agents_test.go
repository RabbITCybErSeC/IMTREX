package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeAgentService struct {
	AgentService
	checkReady            func() error
	checkAgentExists      func(string) error
	getAgent              func(string) (map[string]any, error)
	createAgent           func(CreateAgentRequest) (any, error)
	saveAgentConfig       func(string, AgentConfigRequest) (map[string]any, error)
	updateTrigger         func(int64, AgentTriggerRequest) (map[string]any, error)
	deleteTrigger         func(int64) (map[string]any, error)
	resourceVisibility    func(string, int64) (map[string]any, error)
	skillVisibility       func(string) (map[string]any, error)
	toggleVisibility      func(ToggleVisibilityRequest) (map[string]any, error)
	toggleSkillVisibility func(ToggleSkillVisibilityRequest) (map[string]any, error)
}

func (fake fakeAgentService) CheckReady() error {
	if fake.checkReady != nil {
		return fake.checkReady()
	}
	return nil
}

func (fake fakeAgentService) CheckAgentExists(key string) error {
	if fake.checkAgentExists != nil {
		return fake.checkAgentExists(key)
	}
	return nil
}

func (fake fakeAgentService) GetAgent(key string) (map[string]any, error) {
	return fake.getAgent(key)
}

func (fake fakeAgentService) CreateAgent(request CreateAgentRequest) (any, error) {
	return fake.createAgent(request)
}

func (fake fakeAgentService) SaveAgentConfig(key string, request AgentConfigRequest) (map[string]any, error) {
	return fake.saveAgentConfig(key, request)
}

func (fake fakeAgentService) UpdateTrigger(id int64, request AgentTriggerRequest) (map[string]any, error) {
	return fake.updateTrigger(id, request)
}

func (fake fakeAgentService) DeleteTrigger(id int64) (map[string]any, error) {
	return fake.deleteTrigger(id)
}

func (fake fakeAgentService) ResourceVisibility(kind string, id int64) (map[string]any, error) {
	return fake.resourceVisibility(kind, id)
}

func (fake fakeAgentService) SkillVisibility(name string) (map[string]any, error) {
	return fake.skillVisibility(name)
}

func (fake fakeAgentService) ToggleVisibility(request ToggleVisibilityRequest) (map[string]any, error) {
	return fake.toggleVisibility(request)
}

func (fake fakeAgentService) ToggleSkillVisibility(request ToggleSkillVisibilityRequest) (map[string]any, error) {
	return fake.toggleSkillVisibility(request)
}

func TestAgentsHandlerVisibilityRouting(t *testing.T) {
	const unquotedAgentID = `{"agent_id":12}`
	var sampleBody ToggleSkillVisibilityRequest
	sampleErr := json.NewDecoder(strings.NewReader(unquotedAgentID)).Decode(&sampleBody)
	if sampleErr == nil {
		t.Fatal("decode unexpectedly accepts an unquoted agent_id")
	}
	sampleErrorJSON, err := json.Marshal(map[string]string{"error": sampleErr.Error()})
	if err != nil {
		t.Fatal(err)
	}
	service := fakeAgentService{
		resourceVisibility: func(kind string, id int64) (map[string]any, error) {
			return map[string]any{"route": "resource", "kind": kind, "id": id}, nil
		},
		skillVisibility: func(name string) (map[string]any, error) {
			return map[string]any{"route": "skill", "name": name}, nil
		},
		toggleVisibility: func(request ToggleVisibilityRequest) (map[string]any, error) {
			return map[string]any{"route": "resource toggle", "request": request}, nil
		},
		toggleSkillVisibility: func(request ToggleSkillVisibilityRequest) (map[string]any, error) {
			return map[string]any{"route": "skill toggle", "request": request}, nil
		},
	}
	engine := NewEngine()
	NewAgentsHandler(service).RegisterRoutes(engine)
	for _, test := range []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"static wins for numeric skill", "GET", "/api/visibility/skill/42", "", 200, `{"name":"42","route":"skill"}`},
		{"escaped skill name", "GET", "/api/visibility/skill/demo%2Fskill", "", 200, `{"name":"demo/skill","route":"skill"}`},
		{"get toggle is a skill name", "GET", "/api/visibility/skill/toggle", "", 200, `{"name":"toggle","route":"skill"}`},
		{"generic lookup", "GET", "/api/visibility/mcp/42", "", 200, `{"id":42,"kind":"mcp","route":"resource"}`},
		{"non-numeric lookup", "GET", "/api/visibility/mcp/bad", "", 200, `{"id":0,"kind":"mcp","route":"resource"}`},
		{"overflowing lookup", "GET", "/api/visibility/mcp/9223372036854775808", "", 200, `{"id":9223372036854775807,"kind":"mcp","route":"resource"}`},
		{"resource toggle", "POST", "/api/visibility/toggle", `{"agent_id":"12","kind":"mcp","resource_id":42,"visible":true}`, 200,
			`{"request":{"agent_id":"12","kind":"mcp","resource_id":42,"visible":true},"route":"resource toggle"}`},
		{"skill toggle", "POST", "/api/visibility/skill/toggle", `{"agent_id":"12","skill_name":"demo","visible":true}`, 200,
			`{"request":{"agent_id":"12","skill_name":"demo","visible":true},"route":"skill toggle"}`},
		{"agent id must be quoted", "POST", "/api/visibility/skill/toggle", unquotedAgentID, 400, string(sampleErrorJSON)},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertAgentResponse(t, engine, test.method, test.path, test.body, test.status, test.want)
		})
	}
}

func TestAgentsHandlerTriggerIDs(t *testing.T) {
	service := fakeAgentService{
		updateTrigger: func(id int64, request AgentTriggerRequest) (map[string]any, error) {
			return map[string]any{"id": id, "on_goal_met": request.OnGoalMet}, nil
		},
		deleteTrigger: func(id int64) (map[string]any, error) {
			return map[string]any{"deleted": id}, nil
		},
	}
	engine := NewEngine()
	NewAgentsHandler(service).RegisterRoutes(engine)
	for _, test := range []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"signed id", "PATCH", "/api/triggers/-42", `{"on_goal_met":true}`, 200, `{"id":-42,"on_goal_met":true}`},
		{"max int64", "DELETE", "/api/triggers/9223372036854775807", "", 200, `{"deleted":9223372036854775807}`},
		{"overflow", "DELETE", "/api/triggers/9223372036854775808", "", 400, `{"error":"bad trigger id"}`},
		{"bad id before bad JSON", "PATCH", "/api/triggers/nope", `{`, 400, `{"error":"bad trigger id"}`},
		{"named type error", "PATCH", "/api/triggers/42", `{"enabled":1}`, 400,
			`{"error":"json: cannot unmarshal number into Go struct field AgentTriggerRequest.enabled of type bool"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertAgentResponse(t, engine, test.method, test.path, test.body, test.status, test.want)
		})
	}
}

func TestAgentsHandlerAgentRequests(t *testing.T) {
	service := fakeAgentService{
		checkAgentExists: func(key string) error {
			if key == "offline" {
				return &ServiceError{Kind: ErrUnavailable, Message: "the admin data source (PostgreSQL) is not connected"}
			}
			return nil
		},
		getAgent: func(key string) (map[string]any, error) {
			if key == "missing" {
				return nil, &ServiceError{Kind: ErrNotFound, Message: "agent not found"}
			}
			return map[string]any{"key": key}, nil
		},
		createAgent: func(request CreateAgentRequest) (any, error) {
			if request.Key == "duplicate" {
				return nil, &ServiceError{Kind: ErrConflict, Message: "that key already exists"}
			}
			return map[string]any{"key": request.Key, "name": request.Name}, nil
		},
		saveAgentConfig: func(key string, request AgentConfigRequest) (map[string]any, error) {
			return map[string]any{"max_turns": request.MaxTurns, "profile": string(request.LLMProfileID)}, nil
		},
	}
	engine := NewEngine()
	NewAgentsHandler(service).RegisterRoutes(engine)
	for _, test := range []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"decoded key", "GET", "/api/agents/demo%5Fkey", "", 200, `{"key":"demo_key"}`},
		{"missing key", "GET", "/api/agents/missing", "", 404, `{"error":"agent not found"}`},
		{"existing key", "POST", "/api/agents", `{"key":"duplicate"}`, 409, `{"error":"that key already exists"}`},
		{"only first value is decoded", "POST", "/api/agents", `{"key":" demo ","name":"Demo"}{`, 200, `{"key":" demo ","name":"Demo"}`},
		{"legacy syntax error", "POST", "/api/agents", `{`, 400, `{"error":"unexpected EOF"}`},
		{"legacy empty body error", "POST", "/api/agents", "", 400, `{"error":"EOF"}`},
		{"typed struct error", "POST", "/api/agents", `{"Name":5}`, 400,
			`{"error":"json: cannot unmarshal number into Go struct field CreateAgentRequest.Name of type string"}`},
		{"unavailable before JSON", "PUT", "/api/agents/offline/config", `{`, 503,
			`{"error":"the admin data source (PostgreSQL) is not connected"}`},
		{"omitted profile", "PUT", "/api/agents/demo/config", `{}`, 200, `{"max_turns":null,"profile":""}`},
		{"explicit null profile", "PUT", "/api/agents/demo/config", `{"max_turns":0,"llm_profile_id":null}`, 200, `{"max_turns":0,"profile":"null"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertAgentResponse(t, engine, test.method, test.path, test.body, test.status, test.want)
		})
	}
}

func assertAgentResponse(t *testing.T, handler http.Handler, method, path, body string, status int, want string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(method, path, strings.NewReader(body)))
	if got := strings.TrimSpace(recorder.Body.String()); recorder.Code != status || got != want {
		t.Fatalf("%s %s: got %d %s; want %d %s", method, path, recorder.Code, got, status, want)
	}
}
