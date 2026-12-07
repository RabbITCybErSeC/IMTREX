package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/gin-gonic/gin"
)

func TestMaskProxyURL(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		want       string
		wantMasked bool
	}{
		{
			name:       "http proxy with user and password",
			input:      "http://alice:s3cret@proxy.example:8080",
			want:       "http://alice:***@proxy.example:8080",
			wantMasked: true,
		},
		{
			name:       "socks5 proxy with user and password",
			input:      "socks5://bob:topsecret@10.0.0.2:1080",
			want:       "socks5://bob:***@10.0.0.2:1080",
			wantMasked: true,
		},
		{
			name:       "proxy with token-only userinfo",
			input:      "http://secret-token@proxy.example:8080",
			want:       "http://***@proxy.example:8080",
			wantMasked: true,
		},
		{
			name:       "proxy without credentials",
			input:      "http://proxy.example:8080",
			want:       "http://proxy.example:8080",
			wantMasked: false,
		},
		{
			name:       "empty string",
			input:      "",
			want:       "",
			wantMasked: false,
		},
		{
			name:       "whitespace only",
			input:      "   ",
			want:       "",
			wantMasked: false,
		},
		{
			name:       "invalid url",
			input:      "://not-a-valid-url",
			want:       "://not-a-valid-url",
			wantMasked: false,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := maskProxyURL(testCase.input)
			if got != testCase.want {
				t.Fatalf("maskProxyURL(%q) = %q, want %q", testCase.input, got, testCase.want)
			}
			if isMasked := isMaskedProxyURL(got); isMasked != testCase.wantMasked {
				t.Fatalf("isMaskedProxyURL(%q) = %v, want %v", got, isMasked, testCase.wantMasked)
			}
		})
	}

	profileDTO := llmProfileDTO(&db.LLMProfile{
		ID:    1,
		Name:  "default",
		Proxy: "http://alice:s3cret@proxy.example:8080",
	})
	if profileDTO.Proxy != "http://alice:***@proxy.example:8080" {
		t.Fatalf("llmProfileDTO.Proxy = %q, want masked proxy", profileDTO.Proxy)
	}

	srv := &Server{
		llmOn: true,
		llmCfg: agent.Config{
			Model:  "gpt-4o",
			APIKey: "sk-live",
			Proxy:  "http://alice:s3cret@proxy.example:8080",
		},
	}
	rec := httptest.NewRecorder()
	srv.getLLM(rec, httptest.NewRequest(http.MethodGet, "/api/llm", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("getLLM status = %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode getLLM response: %v", err)
	}
	if payload["proxy"] != "http://alice:***@proxy.example:8080" {
		t.Fatalf("getLLM proxy = %v, want masked proxy", payload["proxy"])
	}
}

func TestCORSOriginRestriction(t *testing.T) {
	t.Setenv("IMTREX_CORS_ORIGINS", "https://ui.example.com, https://admin.example.com")

	gin.SetMode(gin.ReleaseMode)
	handler := gin.New()
	handler.Use(api.CORSMiddleware(isAllowedCORSOrigin))
	handler.Any("/*path", func(ginCtx *gin.Context) {
		ginCtx.Status(http.StatusOK)
	})

	cases := []struct {
		name       string
		method     string
		origin     string
		wantOrigin string
		wantVary   string
		wantStatus int
	}{
		{
			name:       "rejects arbitrary cross-origin",
			method:     http.MethodGet,
			origin:     "https://evil.example",
			wantOrigin: "",
			wantVary:   "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "rejects localhost lookalike domain",
			method:     http.MethodGet,
			origin:     "http://localhost.evil.example",
			wantOrigin: "",
			wantVary:   "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "allows localhost dev port",
			method:     http.MethodOptions,
			origin:     "http://localhost:5173",
			wantOrigin: "http://localhost:5173",
			wantVary:   "Origin",
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "allows 127.0.0.1 bare origin",
			method:     http.MethodGet,
			origin:     "https://127.0.0.1",
			wantOrigin: "https://127.0.0.1",
			wantVary:   "Origin",
			wantStatus: http.StatusOK,
		},
		{
			name:       "allows configured env origin",
			method:     http.MethodGet,
			origin:     "https://admin.example.com",
			wantOrigin: "https://admin.example.com",
			wantVary:   "Origin",
			wantStatus: http.StatusOK,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(testCase.method, "/api/health", nil)
			if testCase.origin != "" {
				req.Header.Set("Origin", testCase.origin)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, testCase.wantStatus)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != testCase.wantOrigin {
				t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, testCase.wantOrigin)
			}
			if got := rec.Header().Get("Vary"); got != testCase.wantVary {
				t.Fatalf("Vary = %q, want %q", got, testCase.wantVary)
			}
			methods := rec.Header().Get("Access-Control-Allow-Methods")
			if !strings.Contains(methods, "PATCH") {
				t.Fatalf("Access-Control-Allow-Methods = %q, want PATCH included", methods)
			}
			headers := rec.Header().Get("Access-Control-Allow-Headers")
			if !strings.Contains(headers, "Authorization") {
				t.Fatalf("Access-Control-Allow-Headers = %q, want Authorization included", headers)
			}
		})
	}
}

func TestEgressLLMTestGuards(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "")

	srv := &Server{
		llmOn: true,
		llmCfg: agent.Config{
			Model:   "gpt-4o",
			BaseURL: "https://api.openai.com/v1",
			Proxy:   "http://proxy.example:8080",
			APIKey:  "sk-stored-secret",
		},
	}

	cases := []struct {
		name string
		body string
	}{
		{
			name: "blocks base_url override when reusing stored key",
			body: `{"provider":"openai","model":"gpt-4o","base_url":"https://attacker.example/v1"}`,
		},
		{
			name: "blocks proxy override when reusing stored key",
			body: `{"provider":"openai","model":"gpt-4o","base_url":"https://api.openai.com/v1","proxy":"http://attacker.example:8080"}`,
		},
		{
			name: "blocks metadata IP base_url with explicit key",
			body: `{"provider":"openai","model":"gpt-4o","api_key":"sk-caller","base_url":"http://169.254.169.254/latest/meta-data"}`,
		},
		{
			name: "blocks loopback base_url with explicit key",
			body: `{"provider":"openai","model":"gpt-4o","api_key":"sk-caller","base_url":"http://127.0.0.1:8080/v1"}`,
		},
		{
			name: "blocks loopback proxy with explicit key",
			body: `{"provider":"openai","model":"gpt-4o","api_key":"sk-caller","proxy":"http://127.0.0.1:8080"}`,
		},
		{
			name: "blocks non-http scheme",
			body: `{"provider":"openai","model":"gpt-4o","api_key":"sk-caller","base_url":"file:///etc/passwd"}`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(testCase.body))
			rec := httptest.NewRecorder()
			srv.testLLM(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestEgressWebSearchTestGuards(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "")

	srv := &Server{
		m: &Manager{
			webSearchBackend: "brave-free",
			braveKey:         "brave-stored-secret",
			tavilyKey:        "tavily-stored-secret",
			webSearchProxy:   "http://proxy.example:8080",
		},
	}

	cases := []struct {
		name string
		body string
	}{
		{
			name: "blocks proxy override when reusing stored brave key",
			body: `{"web_search_backend":"brave-free","web_search_proxy":"http://attacker.example:8080"}`,
		},
		{
			name: "blocks proxy override when reusing stored tavily key",
			body: `{"web_search_backend":"tavily","web_search_proxy":"http://attacker.example:8080"}`,
		},
		{
			name: "blocks metadata IP proxy with explicit key",
			body: `{"web_search_backend":"brave-free","brave_search_api_key":"caller-key","web_search_proxy":"http://169.254.169.254:80"}`,
		},
		{
			name: "blocks loopback proxy on ddgs",
			body: `{"web_search_backend":"ddgs","web_search_proxy":"http://127.0.0.1:8080"}`,
		},
		{
			name: "blocks unsupported proxy scheme",
			body: `{"web_search_backend":"ddgs","web_search_proxy":"file:///etc/passwd"}`,
		},
	}

	engine := gin.New()
	api.RegisterCommandsSettingsRoutes(engine, NewCommandsSettingsService(srv))

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(testCase.body))
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}
