package api

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type stubLLMService struct {
	deletedID   int64
	deleteErr   error
	activateErr error
}

func (stub *stubLLMService) CheckReady() error {
	return stub.activateErr
}

func (stub *stubLLMService) GetConfig() map[string]any {
	return map[string]any{"configured": true}
}

func (stub *stubLLMService) SetConfig(request LLMConfigRequest) (map[string]any, error) {
	return map[string]any{"model": request.Model}, nil
}

func (stub *stubLLMService) TestConnection(context.Context, LLMTestRequest) (map[string]any, error) {
	return map[string]any{"ok": false, "error": "no API key was provided"}, nil
}

func (stub *stubLLMService) ListModels(context.Context, LLMModelsRequest) (map[string]any, error) {
	return map[string]any{"ok": true, "models": []string{}}, nil
}

func (stub *stubLLMService) ListProfiles() (map[string]any, error) {
	return map[string]any{"profiles": []any{}}, nil
}

func (stub *stubLLMService) SaveProfile(request LLMProfileRequest) (int64, error) {
	return request.ID, nil
}

func (stub *stubLLMService) DeleteProfile(_ context.Context, id int64) error {
	stub.deletedID = id
	return stub.deleteErr
}

func (stub *stubLLMService) ActivateProfile(LLMProfileIDRequest) error {
	return stub.activateErr
}

func (stub *stubLLMService) GetRetryPolicy() (LLMRetryPolicy, error) {
	return LLMRetryPolicy{}, nil
}

func (stub *stubLLMService) SaveRetryPolicy(request LLMRetryPolicy) (LLMRetryPolicy, error) {
	return request, nil
}

func (stub *stubLLMService) PoolStatus() (map[string]any, error) {
	return map[string]any{"chain": []int64{12}}, nil
}

func (stub *stubLLMService) ResetPool(request LLMProfileIDRequest) (map[string]any, error) {
	return map[string]any{"chain": []int64{request.ID}}, nil
}

func TestLLMHandlerRoutes(t *testing.T) {
	engine := NewEngine()
	NewLLMHandler(&stubLLMService{}).RegisterRoutes(engine)
	engine.GET("/api/llm/records/:id", func(ginCtx *gin.Context) {
		WriteJSON(ginCtx, http.StatusOK, map[string]any{"record": ginCtx.Param("id")})
	})
	const zeroPolicy = `{"connect":{"attempts":0,"interval_ms":0},"empty":{"attempts":0,"interval_ms":0},"stream":{"attempts":0,"interval_ms":0},"breaker":{"attempts":0,"interval_ms":0},"intent":{"attempts":0,"interval_ms":0}}`
	cases := []struct {
		method string
		path   string
		body   string
		want   string
	}{
		{http.MethodGet, "/api/llm", "", `{"configured":true}`},
		{http.MethodPost, "/api/llm", `{"model":"example"} trailing`, `{"model":"example"}`},
		{http.MethodPost, "/api/llm/test", `{}`, `{"ok":false,"error":"no API key was provided"}`},
		{http.MethodPost, "/api/llm/models", `{}`, `{"ok":true,"models":[]}`},
		{http.MethodGet, "/api/llm/profiles", "", `{"profiles":[]}`},
		{http.MethodPost, "/api/llm/profiles", `{"id":12,"streaming":false}`, `{"id":12}`},
		{http.MethodDelete, "/api/llm/profiles/12", "", `{"deleted":12}`},
		{http.MethodPost, "/api/llm/profiles/active", `{"id":12}`, `{"ok":true}`},
		{http.MethodGet, "/api/llm/retry-policy", "", zeroPolicy},
		{http.MethodPost, "/api/llm/retry-policy", zeroPolicy, zeroPolicy},
		{http.MethodGet, "/api/llm/pool", "", `{"chain":[12]}`},
		{http.MethodPost, "/api/llm/pool/reset", `{"id":13}`, `{"chain":[13]}`},
		{http.MethodGet, "/api/llm/records/12", "", `{"record":"12"}`},
	}
	for _, testCase := range cases {
		t.Run(testCase.method+" "+testCase.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, httptest.NewRequest(testCase.method, testCase.path, strings.NewReader(testCase.body)))
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body)
			}
			var got, want any
			if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(testCase.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("body = %s, want %s", recorder.Body, testCase.want)
			}
		})
	}
}

func TestLLMHandlerErrorsAndProfileIDs(t *testing.T) {
	const unavailable = "the admin data source (PostgreSQL) is not connected"
	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		serviceErr *ServiceError
		status     int
		message    string
		deletedID  int64
	}{
		{"empty body", http.MethodPost, "/api/llm/test", "", nil, 400, "EOF", 0},
		{"malformed body", http.MethodPost, "/api/llm/models", "{", nil, 400, "unexpected EOF", 0},
		{"wrong field type", http.MethodPost, "/api/llm", `{"model":1}`, nil, 400, "json: cannot unmarshal number into Go struct field LLMConfigRequest.model of type string", 0},
		{"database checked first", http.MethodPost, "/api/llm/profiles/active", "{", &ServiceError{Kind: ErrUnavailable, Message: unavailable}, 503, unavailable, 0},
		{"active literal is an ID only on DELETE", http.MethodDelete, "/api/llm/profiles/active", "", &ServiceError{Kind: ErrNotFound, Message: "profile not found"}, 404, "profile not found", 0},
		{"negative ID preserved", http.MethodDelete, "/api/llm/profiles/-2", "", &ServiceError{Kind: ErrNotFound, Message: "profile not found"}, 404, "profile not found", -2},
		{"overflow ID preserved", http.MethodDelete, "/api/llm/profiles/9223372036854775808", "", &ServiceError{Kind: ErrNotFound, Message: "profile not found"}, 404, "profile not found", math.MaxInt64},
		{"escaped ID", http.MethodDelete, "/api/llm/profiles/%31", "", &ServiceError{Kind: ErrConflict, Message: "active profile"}, 409, "active profile", 1},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			stub := &stubLLMService{deleteErr: testCase.serviceErr, activateErr: testCase.serviceErr, deletedID: -1}
			engine := NewEngine()
			NewLLMHandler(stub).RegisterRoutes(engine)
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, httptest.NewRequest(testCase.method, testCase.path, strings.NewReader(testCase.body)))
			if recorder.Code != testCase.status {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, testCase.status, recorder.Body)
			}
			var payload map[string]string
			if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if len(payload) != 1 || payload["error"] != testCase.message {
				t.Errorf("body = %s, want error %q", recorder.Body, testCase.message)
			}
			if testCase.method == http.MethodDelete && stub.deletedID != testCase.deletedID {
				t.Errorf("delete called with ID %d, want %d", stub.deletedID, testCase.deletedID)
			}
		})
	}
}
