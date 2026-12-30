package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/report"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/gin-gonic/gin"
)

type staticTokenVerifier struct {
	token string
}

func (verifier staticTokenVerifier) VerifyToken(token string) bool {
	return token != "" && token == verifier.token
}

func TestSetupTokenRequiredAndSingleUse(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	previousHash, hadPreviousHash, err := m.pg.GetSetting(authPassKey)
	if err != nil {
		t.Fatal(err)
	}
	restoreHash := func() {
		if hadPreviousHash {
			_ = m.pg.SetSetting(authPassKey, previousHash)
			return
		}
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey)
	}
	_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, authPassKey)
	t.Cleanup(restoreHash)
	defaultAuthLimiter.reset()
	t.Cleanup(defaultAuthLimiter.reset)

	srv := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	t.Cleanup(func() {
		defaultSetupTokens.clear(srv)
		defaultTokenVersions.delete(srv)
	})
	handler := srv.Handler()
	setupToken := defaultSetupTokens.get(srv)
	if len(setupToken) != 2*setupTokenBytes {
		t.Fatalf("startup setup token length = %d, want %d hex characters", len(setupToken), 2*setupTokenBytes)
	}

	postInit := func(remoteAddr, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/auth/init", strings.NewReader(body))
		request.RemoteAddr = remoteAddr
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	missingToken := postInit("203.0.113.20:1001", `{"password":"correct horse battery"}`)
	if missingToken.Code != http.StatusForbidden {
		t.Fatalf("init without setup token status = %d, want 403; body=%s", missingToken.Code, missingToken.Body.String())
	}
	if strings.Contains(missingToken.Body.String(), setupToken) {
		t.Fatalf("init response leaked the setup token: %s", missingToken.Body.String())
	}

	wrongToken := postInit("203.0.113.21:1001", `{"password":"correct horse battery","setup_token":"deadbeef"}`)
	if wrongToken.Code != http.StatusForbidden {
		t.Fatalf("init with wrong setup token status = %d, want 403; body=%s", wrongToken.Code, wrongToken.Body.String())
	}

	shortPassword := postInit("203.0.113.22:1001",
		`{"password":"short","setup_token":"`+setupToken+`"}`)
	if shortPassword.Code != http.StatusBadRequest {
		t.Fatalf("init with short password status = %d, want 400; body=%s", shortPassword.Code, shortPassword.Body.String())
	}
	if !strings.Contains(shortPassword.Body.String(), "at least 12") {
		t.Fatalf("short password body = %s, want minimum-length message", shortPassword.Body.String())
	}

	validInit := postInit("203.0.113.23:1001",
		`{"password":"correct horse battery","setup_token":"`+setupToken+`"}`)
	if validInit.Code != http.StatusOK {
		t.Fatalf("init with valid setup token status = %d, want 200; body=%s", validInit.Code, validInit.Body.String())
	}
	if defaultSetupTokens.get(srv) != "" {
		t.Fatal("setup token was not cleared after successful initialization")
	}

	replay := postInit("203.0.113.24:1001",
		`{"password":"another correct battery","setup_token":"`+setupToken+`"}`)
	if replay.Code != http.StatusForbidden {
		t.Fatalf("replayed init status = %d, want 403; body=%s", replay.Code, replay.Body.String())
	}
}

func TestAuthRateLimiterExponentialBackoff(t *testing.T) {
	limiter := newAuthRateLimiter(1, time.Minute, 10)
	now := time.Unix(1000, 0)
	for _, want := range authBlockBackoff {
		allowed, _ := limiter.allow("203.0.113.30", now)
		if !allowed {
			t.Fatalf("attempt after expired block was denied at %v", now)
		}
		blocked, retryAfter := limiter.allow("203.0.113.30", now)
		if blocked {
			t.Fatal("attempt over the limit was unexpectedly allowed")
		}
		if retryAfter != want {
			t.Fatalf("retryAfter = %v, want %v", retryAfter, want)
		}
		now = now.Add(retryAfter + time.Second)
	}
}

func TestAuthRateLimitUsesTrustedProxyForwardedFor(t *testing.T) {
	defaultAuthLimiter.reset()
	t.Cleanup(defaultAuthLimiter.reset)
	t.Setenv("IMTREX_TRUSTED_PROXIES", "10.0.0.0/8")

	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	handler := srv.Handler()

	cases := []struct {
		name       string
		remoteAddr string
		forwarded  string
		wantKey    string
	}{
		{
			name:       "untrusted peer ignores forged header",
			remoteAddr: "203.0.113.40:1234",
			forwarded:  "198.51.100.10",
			wantKey:    "203.0.113.40",
		},
		{
			name:       "trusted peer walks right to left",
			remoteAddr: "10.0.0.5:1234",
			forwarded:  "203.0.113.99, 198.51.100.10, 10.0.0.6",
			wantKey:    "198.51.100.10",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			defaultAuthLimiter.reset()
			request := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{}`))
			request.RemoteAddr = testCase.remoteAddr
			request.Header.Set("X-Forwarded-For", testCase.forwarded)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code == http.StatusTooManyRequests {
				t.Fatalf("first attempt was unexpectedly rate limited")
			}
			defaultAuthLimiter.mu.Lock()
			_, tracked := defaultAuthLimiter.attempts[testCase.wantKey]
			defaultAuthLimiter.mu.Unlock()
			if !tracked {
				t.Fatalf("limiter did not track key %q", testCase.wantKey)
			}
		})
	}
}

func TestChangePasswordRateLimitKeysSessionToken(t *testing.T) {
	defaultAuthLimiter.reset()
	t.Cleanup(defaultAuthLimiter.reset)
	service := &authService{server: &Server{}}
	token := "session-token-value"
	for index := 0; index < authRateLimit; index++ {
		clientIP := "198.51.100." + strconv.Itoa(index+1)
		if err := service.CheckChangePasswordRateLimit(clientIP, token); err != nil {
			t.Fatalf("attempt %d unexpectedly denied: %v", index+1, err)
		}
	}
	err := service.CheckChangePasswordRateLimit("203.0.113.77", token)
	var serviceErr *api.ServiceError
	if !errors.As(err, &serviceErr) || !errors.Is(serviceErr, api.ErrRateLimited) {
		t.Fatalf("11th attempt with the same session token err = %v, want ErrRateLimited", err)
	}
	if serviceErr.RetryAfterSeconds < 1 {
		t.Fatalf("RetryAfterSeconds = %d, want >= 1", serviceErr.RetryAfterSeconds)
	}

	defaultAuthLimiter.reset()
	router := api.NewRouter(api.RouterConfig{AuthVerifier: staticTokenVerifier{token: "good-token"}})
	api.NewAuthHandler(service).RegisterRoutes(router)
	for attempt := 0; attempt < authRateLimit; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/api/auth/change-password",
			strings.NewReader(`{"old_password":"old","new_password":"new-password"}`))
		request.RemoteAddr = "203.0.113.80:1234"
		request.Header.Set("Authorization", "Bearer good-token")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		if recorder.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d was unexpectedly rate limited", attempt+1)
		}
	}
	blocked := httptest.NewRequest(http.MethodPost, "/api/auth/change-password",
		strings.NewReader(`{"old_password":"old","new_password":"new-password"}`))
	blocked.RemoteAddr = "203.0.113.80:1234"
	blocked.Header.Set("Authorization", "Bearer good-token")
	blockedRecorder := httptest.NewRecorder()
	router.ServeHTTP(blockedRecorder, blocked)
	if blockedRecorder.Code != http.StatusTooManyRequests {
		t.Fatalf("11th change-password status = %d, want 429; body=%s", blockedRecorder.Code, blockedRecorder.Body.String())
	}
	if blockedRecorder.Header().Get("Retry-After") == "" {
		t.Fatal("change-password 429 response is missing Retry-After")
	}
}

func TestCSRFProtectionRequiresSameOriginForCookieWrites(t *testing.T) {
	router := api.NewRouter(api.RouterConfig{
		AuthVerifier:    staticTokenVerifier{token: "good-token"},
		IsAllowedOrigin: isAllowedCORSOrigin,
	})
	router.POST("/api/tasks", func(ginCtx *gin.Context) {
		ginCtx.Status(http.StatusOK)
	})

	cases := []struct {
		name       string
		origin     string
		fetchSite  string
		bearer     string
		cookie     bool
		wantStatus int
	}{
		{name: "foreign origin rejected", origin: "https://evil.example", cookie: true, wantStatus: http.StatusForbidden},
		{name: "same origin accepted", origin: "http://localhost:8787", cookie: true, wantStatus: http.StatusOK},
		{name: "same-origin fetch metadata accepted", fetchSite: "same-origin", cookie: true, wantStatus: http.StatusOK},
		{name: "missing provenance rejected", cookie: true, wantStatus: http.StatusForbidden},
		{name: "foreign origin with bearer accepted", origin: "https://evil.example", bearer: "good-token", wantStatus: http.StatusOK},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/tasks", strings.NewReader(`{}`))
			request.Host = "localhost:8787"
			if testCase.origin != "" {
				request.Header.Set("Origin", testCase.origin)
			}
			if testCase.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", testCase.fetchSite)
			}
			if testCase.bearer != "" {
				request.Header.Set("Authorization", "Bearer "+testCase.bearer)
			}
			if testCase.cookie {
				request.AddCookie(&http.Cookie{Name: "imtrex_token", Value: "good-token"})
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
		})
	}
}

func TestSecurityHeadersIncludeCSPAndConditionalHSTS(t *testing.T) {
	router := api.NewRouter(api.RouterConfig{AuthVerifier: staticTokenVerifier{token: "good-token"}})
	router.GET("/api/health", func(ginCtx *gin.Context) {
		ginCtx.Status(http.StatusOK)
	})

	plain := httptest.NewRecorder()
	router.ServeHTTP(plain, httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/health", nil))
	if plain.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("HSTS set on plain HTTP response: %q", plain.Header().Get("Strict-Transport-Security"))
	}
	csp := plain.Header().Get("Content-Security-Policy")
	for _, want := range []string{"frame-ancestors 'self'", "img-src 'self' data: blob:"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP = %q, want %q", csp, want)
		}
	}
	if plain.Header().Get("Permissions-Policy") == "" {
		t.Fatal("Permissions-Policy header is missing")
	}

	tlsRecorder := httptest.NewRecorder()
	router.ServeHTTP(tlsRecorder, httptest.NewRequest(http.MethodGet, "https://localhost:8787/api/health", nil))
	if tlsRecorder.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("HSTS header is missing on HTTPS response")
	}

	t.Setenv("IMTREX_TRUSTED_PROXIES", "10.0.0.0/8")
	proxied := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/health", nil)
	proxied.RemoteAddr = "10.0.0.5:443"
	proxied.Header.Set("X-Forwarded-Proto", "https")
	proxiedRecorder := httptest.NewRecorder()
	router.ServeHTTP(proxiedRecorder, proxied)
	if proxiedRecorder.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("HSTS header is missing behind a trusted TLS proxy")
	}
}

func TestSSRFGuardRejectsNonPublicTargets(t *testing.T) {
	blockedAddresses := []string{
		"127.0.0.1", "169.254.169.254", "0.0.0.1", "100.64.0.1",
		"10.0.0.5", "172.16.0.5", "192.168.1.10", "::1", "64:ff9b::7f00:1",
		"2002:a00:1::1", "::ffff:127.0.0.1",
	}
	for _, address := range blockedAddresses {
		urlHost := address
		if strings.Contains(address, ":") {
			urlHost = "[" + address + "]"
		}
		rawURL := "http://" + urlHost + ":8080/v1"
		if err := validateLLMEgressURL(context.Background(), rawURL, false); err == nil {
			t.Errorf("validateLLMEgressURL(%s) unexpectedly succeeded", rawURL)
		}
		if err := validateMCPURL(context.Background(), rawURL); err == nil {
			t.Errorf("validateMCPURL(%s) unexpectedly succeeded", rawURL)
		}

		ip := net.ParseIP(address)
		if ip == nil {
			t.Fatalf("test address %q did not parse", address)
		}
		dial := llmDialControl("https://api.openai.com/v1", "")
		if err := dial("tcp", net.JoinHostPort(address, "8080"), syscall.RawConn(nil)); err == nil {
			t.Errorf("dial guard unexpectedly allowed %s", address)
		}
	}
}

func TestSSRFGuardAllowsExactConfiguredEndpoints(t *testing.T) {
	if err := validateLLMEgressURL(context.Background(), "http://127.0.0.1:11434/v1", false); err != nil {
		t.Fatalf("default Ollama endpoint rejected: %v", err)
	}
	ollamaDial := llmDialControl("http://127.0.0.1:11434/v1", "")
	if err := ollamaDial("tcp", "127.0.0.1:11434", nil); err != nil {
		t.Fatalf("default Ollama dial rejected: %v", err)
	}
	if err := ollamaDial("tcp", "127.0.0.1:80", nil); err == nil {
		t.Fatal("dial guard allowed a different port on an allowlisted host")
	}

	t.Setenv(llmPrivateEndpointsEnv, "10.0.0.5:8443")
	if err := validateLLMEgressURL(context.Background(), "http://10.0.0.5:8443/v1", false); err != nil {
		t.Fatalf("configured private endpoint rejected: %v", err)
	}
	if err := validateLLMEgressURL(context.Background(), "http://10.0.0.5:80/v1", false); err == nil {
		t.Fatal("private endpoint with a non-allowlisted port was accepted")
	}
	customDial := llmDialControl("http://10.0.0.5:8443/v1", "")
	if err := customDial("tcp", "10.0.0.5:8443", nil); err != nil {
		t.Fatalf("configured private endpoint dial rejected: %v", err)
	}
	if err := customDial("tcp", "10.0.0.5:80", nil); err == nil {
		t.Fatal("configured private endpoint dial allowed a non-allowlisted port")
	}

	if err := validateMCPURL(context.Background(), "http://127.0.0.1:8080/mcp"); err == nil {
		t.Fatal("MCP local target was accepted without IMTREX_MCP_ALLOW_LOCAL")
	}
	t.Setenv(mcpAllowLocalEnv, "1")
	if err := validateMCPURL(context.Background(), "http://127.0.0.1:8080/mcp"); err != nil {
		t.Fatalf("MCP local target rejected with IMTREX_MCP_ALLOW_LOCAL=1: %v", err)
	}
}

func TestLLMTestModelsAndSaveRejectSSRFTargets(t *testing.T) {
	t.Setenv(llmPrivateEndpointsEnv, "")
	baseURLs := []string{
		"http://127.0.0.1:8080/v1",
		"http://169.254.169.254/latest/meta-data",
		"http://0.0.0.1:8080/v1",
		"http://100.64.0.1:8080/v1",
		"http://[64:ff9b::7f00:1]:8080/v1",
	}
	for _, baseURL := range baseURLs {
		t.Run(baseURL, func(t *testing.T) {
			service := &llmService{server: &Server{}}
			_, err := service.TestConnection(context.Background(), api.LLMTestRequest{
				Provider: "openai", Model: "gpt-4o", BaseURL: baseURL, APIKey: "sk-test",
			})
			if err == nil {
				t.Fatalf("TestConnection accepted %s", baseURL)
			}
			_, err = service.ListModels(context.Background(), api.LLMModelsRequest{
				Provider: "openai", BaseURL: baseURL, APIKey: "sk-test",
			})
			if err == nil {
				t.Fatalf("ListModels accepted %s", baseURL)
			}
		})
	}

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	srv := &Server{m: m}
	for _, baseURL := range baseURLs {
		body, _ := json.Marshal(map[string]any{
			"name": "ssrf", "format": "openai", "model": "gpt-4o",
			"api_key": "sk-test", "base_url": baseURL,
		})
		recorder := serveAPI(srv, http.MethodPost, "/api/llm/profiles", string(body))
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("SaveProfile base_url %s status = %d, want 400; body=%s", baseURL, recorder.Code, recorder.Body.String())
		}
	}
}

func TestRequestBodyCapsReturn413(t *testing.T) {
	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	handler := srv.Handler()

	jsonRequest := httptest.NewRequest(http.MethodPost, "/api/auth/init", strings.NewReader(`{}`))
	jsonRequest.RemoteAddr = "203.0.113.50:1234"
	jsonRequest.ContentLength = api.MaxJSONBodyBytes + 1
	jsonRecorder := httptest.NewRecorder()
	handler.ServeHTTP(jsonRecorder, jsonRequest)
	if jsonRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized JSON status = %d, want 413; body=%s", jsonRecorder.Code, jsonRecorder.Body.String())
	}

	multipartRequest := httptest.NewRequest(http.MethodPost, "/api/auth/init", strings.NewReader("x"))
	multipartRequest.Header.Set("Content-Type", "multipart/form-data; boundary=test")
	multipartRequest.ContentLength = api.MaxMultipartBodyBytes + 1
	multipartRecorder := httptest.NewRecorder()
	handler.ServeHTTP(multipartRecorder, multipartRequest)
	if multipartRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized multipart status = %d, want 413; body=%s", multipartRecorder.Code, multipartRecorder.Body.String())
	}
}

func TestDSLBoundsAndCSVFormulaEscaping(t *testing.T) {
	deep := strings.Repeat("(", 33) + "example" + strings.Repeat(")", 33)
	if err := db.ValidateDSL(deep); err == nil {
		t.Fatal("DSL with 33 nested parentheses was accepted")
	}
	allowedDepth := strings.Repeat("(", 32) + "example" + strings.Repeat(")", 32)
	if err := db.ValidateDSL(allowedDepth); err != nil {
		t.Fatalf("DSL with 32 nested parentheses rejected: %v", err)
	}
	tooLong := "domain=" + strings.Repeat("a", 4<<10)
	if err := db.ValidateDSL(tooLong); err == nil {
		t.Fatal("DSL longer than 4 KiB was accepted")
	}

	rows := []*db.DBFinding{
		{
			ID:              1,
			Name:            "=1+1",
			VulnClass:       "+calc",
			Severity:        "-high",
			Status:          "@pending",
			TaskDescription: "\tcmd",
			Summary:         "=cmd",
		},
		{ID: 2, Name: "plain", VulnClass: "info", Severity: "info", Status: "pending", TaskDescription: "@user", Summary: "-2+2"},
		{ID: 3, Name: "cr", VulnClass: "info", Severity: "info", Status: "pending", TaskDescription: "\r=cmd"},
	}
	raw := report.FindingsCSV(rows)
	raw = bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF"))
	parsed, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(parsed) != 4 {
		t.Fatalf("CSV rows = %d, want header + 3", len(parsed))
	}
	var escapedRows, plainRows [][]string
	for _, row := range parsed[1:] {
		switch row[0] {
		case "1":
			escapedRows = append(escapedRows, row)
		case "2":
			plainRows = append(plainRows, row)
		}
	}
	if len(escapedRows) != 1 || len(plainRows) != 1 {
		t.Fatalf("parsed rows = %v", parsed)
	}
	escapedCells := map[int]string{
		1: "'=1+1",
		2: "'+calc",
		3: "'-high",
		4: "'@pending",
		5: "'\tcmd",
		7: "'=cmd",
	}
	for column, want := range escapedCells {
		if got := escapedRows[0][column]; got != want {
			t.Fatalf("CSV cell %d = %q, want %q", column, got, want)
		}
	}
	if !bytes.Contains(raw, []byte("'\r=cmd")) {
		t.Fatalf("carriage-return formula cell was not escaped in raw CSV: %q", raw)
	}
	if plainRows[0][1] != "plain" || plainRows[0][3] != "info" {
		t.Fatalf("unexpected plain row: %v", plainRows[0])
	}
	if plainRows[0][5] != "'@user" || plainRows[0][7] != "'-2+2" {
		t.Fatalf("formula cells were not escaped: %v", plainRows[0])
	}
}

func TestPythonScriptsUseSafePathWhenSupported(t *testing.T) {
	dir := t.TempDir()
	newInterpreter := func(name, version string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"" + version + "\"; exit 0; fi\nprintf '%s\\n' \"$@\" > \"${0}.args\"\ncat >/dev/null\n"
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}

	modern := newInterpreter("python-modern", "Python 3.12.4")
	if !pythonSupportsSafePath(modern) {
		t.Fatal("Python 3.12 interpreter was not recognized as supporting -P")
	}
	if _, err := execPython(context.Background(), modern, "safe", "print('ok')", map[string]any{}, t.TempDir(), nil, 5*time.Second); err != nil {
		t.Fatalf("execPython modern: %v", err)
	}
	modernArgs, err := os.ReadFile(modern + ".args")
	if err != nil {
		t.Fatalf("read modern args: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(modernArgs)), "\n")
	if len(lines) < 2 || lines[0] != "-P" {
		t.Fatalf("modern interpreter args = %q, want leading -P", string(modernArgs))
	}

	legacy := newInterpreter("python-legacy", "Python 3.9.6")
	if pythonSupportsSafePath(legacy) {
		t.Fatal("Python 3.9 interpreter was unexpectedly treated as supporting -P")
	}
	if _, err := execPython(context.Background(), legacy, "legacy", "print('ok')", map[string]any{}, t.TempDir(), nil, 5*time.Second); err != nil {
		t.Fatalf("execPython legacy: %v", err)
	}
	legacyArgs, err := os.ReadFile(legacy + ".args")
	if err != nil {
		t.Fatalf("read legacy args: %v", err)
	}
	if strings.HasPrefix(string(legacyArgs), "-P") {
		t.Fatalf("legacy interpreter received unsupported -P: %q", string(legacyArgs))
	}
}
