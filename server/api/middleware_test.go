package api

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type stubAuthVerifier struct {
	validToken string
}

func (verifier stubAuthVerifier) VerifyToken(token string) bool {
	return token != "" && token == verifier.validToken
}

func TestRouterMiddlewareAndNoRouteIsolation(t *testing.T) {
	allowLocal := func(origin string) bool {
		return origin == "http://localhost:5173"
	}
	webUI := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte("WEBUI:" + request.URL.Path))
	})

	router := NewRouter(RouterConfig{
		AuthVerifier:    stubAuthVerifier{validToken: "good-token"},
		IsAllowedOrigin: allowLocal,
		WebUIHandler:    webUI,
		LegacyRoutes: []LegacyRoute{
			{
				Method: http.MethodGet,
				Path:   "/api/health",
				Handler: func(writer http.ResponseWriter, request *http.Request) {
					writer.Header().Set("Content-Type", "application/json")
					writer.WriteHeader(http.StatusOK)
					_, _ = writer.Write([]byte(`{"ok":true}`))
				},
			},
			{
				Method: http.MethodGet,
				Path:   "/api/logs/stream",
				Handler: func(writer http.ResponseWriter, request *http.Request) {
					writer.Header().Set("Cache-Control", "no-cache")
					writer.WriteHeader(http.StatusOK)
				},
			},
			{
				Method: http.MethodGet,
				Path:   "/api/tasks",
				Handler: func(writer http.ResponseWriter, request *http.Request) {
					writer.WriteHeader(http.StatusOK)
				},
			},
			{
				Method: http.MethodGet,
				Path:   "/api/panic",
				Handler: func(writer http.ResponseWriter, request *http.Request) {
					panic("boom")
				},
			},
		},
	})

	t.Run("public api gets security headers and no-store", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		req.Header.Set("Origin", "http://localhost:5173")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
			t.Fatalf("Access-Control-Allow-Origin = %q", rec.Header().Get("Access-Control-Allow-Origin"))
		}
		if rec.Header().Get("Vary") != "Origin" {
			t.Fatalf("Vary = %q, want Origin", rec.Header().Get("Vary"))
		}
	})

	t.Run("options preflight returns 204 before auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodOptions, "/api/tasks", nil)
		req.Header.Set("Origin", "http://localhost:5173")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rec.Code)
		}
	})

	t.Run("unauthenticated unknown api route returns 401 instead of 404 or webui", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/does-not-exist", nil))

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%s", rec.Code, rec.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "Unauthorized" {
			t.Fatalf("unexpected 401 body: %s", rec.Body.String())
		}
	})

	t.Run("authenticated unknown api route returns 404 text without webui", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/does-not-exist", nil)
		req.Header.Set("Authorization", "Bearer good-token")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "404 page not found") {
			t.Fatalf("body = %q, want 404 page not found", rec.Body.String())
		}
	})

	t.Run("non-api falls through to webui without api no-store", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tasks/123", nil))

		if rec.Code != http.StatusOK || rec.Body.String() != "WEBUI:/tasks/123" {
			t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("missing security headers on webui response")
		}
		if rec.Header().Get("Cache-Control") == "no-store" {
			t.Fatalf("webui response should not force Cache-Control: no-store")
		}
	})

	t.Run("query token accepted on sse and rejected on rest", func(t *testing.T) {
		sseRec := httptest.NewRecorder()
		router.ServeHTTP(sseRec, httptest.NewRequest(http.MethodGet, "/api/logs/stream?token=good-token", nil))
		if sseRec.Code != http.StatusOK {
			t.Fatalf("sse query token status = %d, want 200", sseRec.Code)
		}
		if sseRec.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("sse Cache-Control = %q, want no-cache", sseRec.Header().Get("Cache-Control"))
		}

		restRec := httptest.NewRecorder()
		router.ServeHTTP(restRec, httptest.NewRequest(http.MethodGet, "/api/tasks?token=good-token", nil))
		if restRec.Code != http.StatusUnauthorized {
			t.Fatalf("rest query token status = %d, want 401", restRec.Code)
		}
	})

	t.Run("custom recovery logs panic and returns sanitized 500", func(t *testing.T) {
		var logBuf bytes.Buffer
		prevOut := log.Writer()
		log.SetOutput(&logBuf)
		t.Cleanup(func() { log.SetOutput(prevOut) })

		req := httptest.NewRequest(http.MethodGet, "/api/panic", nil)
		req.Header.Set("Authorization", "Bearer good-token")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("panic status = %d, want 500", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "boom") {
			t.Fatalf("panic response leaked panic message: %s", rec.Body.String())
		}
		if !strings.Contains(logBuf.String(), "boom") {
			t.Fatalf("expected panic to be logged server-side, got %q", logBuf.String())
		}
	})
}

func TestMountLegacyTrimsSingleLeadingSlashForWildcardFile(t *testing.T) {
	var gotName string
	var gotFile string

	router := NewRouter(RouterConfig{
		AuthVerifier: stubAuthVerifier{validToken: "good-token"},
	})
	MountLegacy(router, http.MethodGet, "/api/skills/:name/files/*file", func(writer http.ResponseWriter, request *http.Request) {
		gotName = request.PathValue("name")
		gotFile = request.PathValue("file")
		writer.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name     string
		path     string
		wantName string
		wantFile string
	}{
		{
			name:     "nested file path",
			path:     "/api/skills/demo-skill/files/scripts/extract.py",
			wantName: "demo-skill",
			wantFile: "scripts/extract.py",
		},
		{
			name:     "empty wildcard after trailing slash",
			path:     "/api/skills/demo-skill/files/",
			wantName: "demo-skill",
			wantFile: "",
		},
		{
			name:     "double slash preserves second slash",
			path:     "/api/skills/demo-skill/files//etc/passwd",
			wantName: "demo-skill",
			wantFile: "/etc/passwd",
		},
		{
			name:     "encoded slash stays in skill name",
			path:     "/api/skills/foo%2Fbar/files/SKILL.md",
			wantName: "foo/bar",
			wantFile: "SKILL.md",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			gotName, gotFile = "", ""
			req := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			req.Header.Set("Authorization", "Bearer good-token")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200; body=%s", testCase.path, rec.Code, rec.Body.String())
			}
			if gotName != testCase.wantName {
				t.Fatalf("name = %q, want %q", gotName, testCase.wantName)
			}
			if gotFile != testCase.wantFile {
				t.Fatalf("file = %q, want %q", gotFile, testCase.wantFile)
			}
		})
	}
}

func TestStandaloneCORSMiddleware(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.Use(CORSMiddleware(func(origin string) bool {
		return origin == "https://allowed.example"
	}))
	engine.GET("/test", func(ginCtx *gin.Context) {
		ginCtx.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set("Origin", "https://allowed.example")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "https://allowed.example" {
		t.Fatalf("unexpected response: status=%d header=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
}
