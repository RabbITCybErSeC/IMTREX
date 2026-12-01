package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHealthRedactsInstanceDetailsWhenUnauthenticated(t *testing.T) {
	previousVersion := BuildVersion
	BuildVersion = "1.2.3-test"
	defer func() { BuildVersion = previousVersion }()

	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	handler := srv.Handler()
	token, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	cases := []struct {
		name        string
		authHeader  string
		wantVersion bool
	}{
		{name: "unauthenticated", authHeader: "", wantVersion: false},
		{name: "invalid token", authHeader: "Bearer invalid.token.value", wantVersion: false},
		{name: "authenticated", authHeader: "Bearer " + token, wantVersion: true},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
			if testCase.authHeader != "" {
				req.Header.Set("Authorization", testCase.authHeader)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			var payload map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if okVal, _ := payload["ok"].(bool); !okVal {
				t.Fatalf("expected ok=true, got %v", payload)
			}
			_, hasService := payload["service"]
			_, hasVersion := payload["version"]
			if hasService != testCase.wantVersion || hasVersion != testCase.wantVersion {
				t.Fatalf("payload=%v, want service/version present=%v", payload, testCase.wantVersion)
			}
		})
	}
}

func TestSecurityHeadersAppliedToAPIResponses(t *testing.T) {
	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))

	wantHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	}
	for name, want := range wantHeaders {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}
}

func TestAuthMiddlewareAndDisconnectedDataSourceDoNotLeakDBEngine(t *testing.T) {
	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	handler := srv.Handler()

	// Unauthenticated password change must fail at middleware with 401 before checking DB state.
	changeRec := httptest.NewRecorder()
	handler.ServeHTTP(changeRec, httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(`{}`)))
	if changeRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated change-password status = %d, want 401; body=%s", changeRec.Code, changeRec.Body.String())
	}

	// Disconnected DB on public auth routes must return 503 without naming PostgreSQL.
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/auth/status"},
		{http.MethodPost, "/api/auth/init"},
		{http.MethodPost, "/api/auth/login"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(route.method, route.path, strings.NewReader(`{}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s status = %d, want 503", route.method, route.path, rec.Code)
		}
		if strings.Contains(strings.ToLower(rec.Body.String()), "postgres") {
			t.Fatalf("%s %s leaked database engine in body: %s", route.method, route.path, rec.Body.String())
		}
	}
}

func TestWebUIStubDoesNotLeakBuildDetails(t *testing.T) {
	srv := &Server{}
	rec := httptest.NewRecorder()
	srv.webuiHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	body := strings.ToLower(rec.Body.String())
	for _, forbidden := range []string{"embedui", "next dev", "binary"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("404 body leaked %q: %s", forbidden, rec.Body.String())
		}
	}
}

func TestWorkspaceBlocksProtectedCAPathAndSymlinkEscape(t *testing.T) {
	workspaceDir := t.TempDir()
	outsideDir := t.TempDir()

	secretFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(workspaceDir, "traffic", "_ca"), 0o755); err != nil {
		t.Fatalf("mkdir traffic/_ca: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspaceDir, "traffic", "_ca", "mitmproxy-ca.pem"), []byte("KEY"), 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspaceDir, "traffic", "notes.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("write normal file: %v", err)
	}
	if err := os.Symlink(secretFile, filepath.Join(workspaceDir, "escape.txt")); err != nil {
		t.Fatalf("create escape symlink: %v", err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "dangling.txt"), filepath.Join(workspaceDir, "dangling.txt")); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}

	srv := &Server{m: &Manager{dir: workspaceDir}}

	blockedPaths := []string{
		"traffic/_ca",
		"traffic/_ca/mitmproxy-ca.pem",
		"/traffic/_ca/mitmproxy-ca.pem",
		"escape.txt",
		"dangling.txt",
	}
	for _, blocked := range blockedPaths {
		if _, ok := srv.wsResolve(blocked); ok {
			t.Errorf("wsResolve(%q) unexpectedly succeeded", blocked)
		}
	}

	if _, ok := srv.wsResolve("traffic/notes.txt"); !ok {
		t.Fatalf("wsResolve(traffic/notes.txt) failed, want allowed")
	}

	rec := httptest.NewRecorder()
	srv.wsList(rec, httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=traffic", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("wsList traffic status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "_ca") {
		t.Fatalf("wsList traffic exposed _ca directory: %s", rec.Body.String())
	}
}
