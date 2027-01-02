package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/db"
)

func newPBTestServer(t *testing.T) (*Server, *db.Store) {
	return newPBTestServerWithContext(t, context.Background())
}

func newPBTestServerWithContext(t *testing.T, parent context.Context) (*Server, *db.Store) {
	t.Helper()
	defaultAuthLimiter.reset()
	t.Cleanup(defaultAuthLimiter.reset)
	defaultSessionCache.clear()
	t.Cleanup(defaultSessionCache.clear)

	store := db.OpenTest(t)
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	srv := &Server{
		ctx:    ctx,
		jwtKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	t.Cleanup(func() { defaultSetupTokens.clear(srv) })
	if err := srv.AttachPocketBase(store); err != nil {
		t.Fatalf("attach pocketbase: %v", err)
	}
	return srv, store
}

func pbTestRequest(method, path, body, remoteAddr string) *http.Request {
	request := httptest.NewRequest(method, "http://localhost:8787"+path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if remoteAddr != "" {
		request.RemoteAddr = remoteAddr
	}
	return request
}

func createPBUserRecord(t *testing.T, store *db.Store, username, email, password string) *core.Record {
	t.Helper()
	users, err := store.FindCachedCollectionByNameOrId(pbUsersCollectionName)
	if err != nil {
		t.Fatalf("find users collection: %v", err)
	}
	record := core.NewRecord(users)
	record.Set("username", username)
	record.Set("password", password)
	record.Set("source", "local")
	if email != "" {
		record.Set("email", email)
	}
	if err := store.Save(record); err != nil {
		t.Fatalf("save user %s: %v", username, err)
	}
	return record
}

func createPBSuperuser(t *testing.T, store *db.Store) *core.Record {
	t.Helper()
	collection, err := store.FindCachedCollectionByNameOrId(core.CollectionNameSuperusers)
	if err != nil {
		t.Fatalf("find superusers collection: %v", err)
	}
	record := core.NewRecord(collection)
	record.Set("email", "admin@example.test")
	record.Set("password", "super-secret-password")
	if err := store.Save(record); err != nil {
		t.Fatalf("save superuser: %v", err)
	}
	return record
}

func loginPBUser(t *testing.T, handler http.Handler, username, password string) string {
	t.Helper()
	body := fmt.Sprintf(`{"identity":%q,"password":%q}`, username, password)
	request := pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password", body, "198.51.100.10:12345")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("login %s status = %d, body=%s", username, recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.Token == "" {
		t.Fatal("login returned empty token")
	}
	return payload.Token
}

func TestPBPrimaryAllowlistBlocksAdminAndCollectionIDs(t *testing.T) {
	srv, _ := newPBTestServer(t)
	handler := srv.Handler()

	blocked := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/pb/api/collections/pbc_3142635823/auth-with-password"},
		{http.MethodGet, "/pb/api/collections/_pb_users_auth_/records"},
		{http.MethodGet, "/pb/api/collections/settings/records"},
		{http.MethodPost, "/pb/api/batch"},
		{http.MethodGet, "/pb/api/files/test"},
		{http.MethodGet, "/pb/api/collections"},
		{http.MethodGet, "/pb/api/settings"},
		{http.MethodGet, "/pb/api/backups"},
		{http.MethodGet, "/pb/api/logs"},
		{http.MethodGet, "/pb/api/crons"},
		{http.MethodGet, "/pb/_/"},
		{http.MethodGet, "/pb"},
		{http.MethodGet, "/pb/api/collections/users/../settings/records"},
		{http.MethodGet, "/pb/api/collections/users%2f..%2fsettings/records"},
	}
	for _, testCase := range blocked {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, pbTestRequest(testCase.method, testCase.path, "", "203.0.113.5:1111"))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want 404; body=%s", testCase.method, testCase.path, recorder.Code, recorder.Body.String())
		}
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, pbTestRequest(http.MethodGet, "/pb/api/health", "", "203.0.113.5:1111"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /pb/api/health status = %d, want 200; body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestPBPrimaryHeadersAndStrictCORS(t *testing.T) {
	srv, store := newPBTestServer(t)
	createPBUserRecord(t, store, "alice", "alice@example.test", "correct-horse-battery")
	handler := srv.Handler()
	token := loginPBUser(t, handler, "alice", "correct-horse-battery")

	recorder := httptest.NewRecorder()
	request := pbTestRequest(http.MethodGet, "/pb/api/collections/users/records", "", "203.0.113.20:1111")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Origin", "http://localhost:3000")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list users status = %d, want 200; body=%s", recorder.Code, recorder.Body.String())
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options":      "nosniff",
		"Cache-Control":               "no-store",
		"Access-Control-Allow-Origin": "http://localhost:3000",
	} {
		if got := recorder.Header().Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}
	if recorder.Header().Get("Content-Security-Policy") == "" {
		t.Error("missing Content-Security-Policy header")
	}

	recorder = httptest.NewRecorder()
	request = pbTestRequest(http.MethodGet, "/pb/api/health", "", "203.0.113.20:1111")
	request.Header.Set("Origin", "https://evil.example")
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("disallowed origin got Access-Control-Allow-Origin = %q", got)
	}

	recorder = httptest.NewRecorder()
	request = pbTestRequest(http.MethodOptions, "/pb/api/collections/users/records", "", "203.0.113.20:1111")
	request.Header.Set("Origin", "http://localhost:3000")
	request.Header.Set("Access-Control-Request-Method", "GET")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", recorder.Code)
	}
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Fatalf("preflight Allow-Origin = %q", got)
	}
}

func TestPBPrimaryRejectsSuperuserTokens(t *testing.T) {
	srv, store := newPBTestServer(t)
	superuser := createPBSuperuser(t, store)
	token, err := superuser.NewAuthToken()
	if err != nil {
		t.Fatalf("new superuser token: %v", err)
	}
	handler := srv.Handler()

	for _, path := range []string{
		"/pb/api/health",
		"/pb/api/collections/users/records",
		"/api/health",
		"/api/auth/init",
		"/api/me",
	} {
		for _, header := range []string{"Bearer " + token, token} {
			recorder := httptest.NewRecorder()
			request := pbTestRequest(http.MethodGet, path, "", "203.0.113.30:1111")
			request.Header.Set("Authorization", header)
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusForbidden {
				t.Errorf("GET %s with superuser token status = %d, want 403; body=%s", path, recorder.Code, recorder.Body.String())
			}
		}
	}
}

func TestPBAdminListenerHostHeaderAndConfiguration(t *testing.T) {
	_, store := newPBTestServer(t)
	if err := VerifyPBDataIsolation(store.DataDir()); err != nil {
		t.Fatalf("live pb_data failed isolation check: %v", err)
	}
	handler, err := NewPBAdminHandler(store)
	if err != nil {
		t.Fatalf("NewPBAdminHandler: %v", err)
	}
	for _, testCase := range []struct {
		host   string
		path   string
		status int
	}{
		{"127.0.0.1:8090", "/api/health", http.StatusOK},
		{"localhost:8090", "/api/health", http.StatusOK},
		{"[::1]:8090", "/api/health", http.StatusOK},
		{"imtrex:8090", "/api/health", http.StatusForbidden},
		{"evil.example:8090", "/_/", http.StatusForbidden},
		{"127.0.0.1:8090", "/_/", http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://"+testCase.host+testCase.path, nil)
		request.Host = testCase.host
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != testCase.status {
			t.Errorf("Host %s %s status = %d, want %d; body=%s", testCase.host, testCase.path, recorder.Code, testCase.status, recorder.Body.String())
		}
	}

	if err := ValidatePBAdminListenAddr("127.0.0.1:8090", false); err != nil {
		t.Fatalf("loopback address rejected: %v", err)
	}
	if err := ValidatePBAdminListenAddr("[::1]:8090", false); err != nil {
		t.Fatalf("ipv6 loopback address rejected: %v", err)
	}
	if err := ValidatePBAdminListenAddr("0.0.0.0:8090", false); err == nil {
		t.Fatal("non-loopback admin address accepted without opt-in")
	}
	if err := ValidatePBAdminListenAddr("0.0.0.0:8090", true); err != nil {
		t.Fatalf("opted-in non-loopback admin address rejected: %v", err)
	}

	t.Setenv("IMTREX_PB_ADMIN_UI", "false")
	if server, err := StartPBAdminListener(context.Background(), store); err != nil || server != nil {
		t.Fatalf("disabled admin listener = %v, %v; want nil, nil", server, err)
	}

	t.Setenv("IMTREX_PB_ADMIN_UI", "true")
	t.Setenv("IMTREX_PB_ADMIN_ADDR", "0.0.0.0:8090")
	t.Setenv("IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK", "false")
	if _, err := StartPBAdminListener(context.Background(), store); err == nil {
		t.Fatal("non-loopback admin listener started without opt-in")
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, listener, err := listenPBAdmin(ctx, store, "127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("listen loopback admin server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if listener.Addr().String() == "" {
		t.Fatal("loopback admin listener has empty address")
	}
}

func captureStderr(t *testing.T, action func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stderr pipe: %v", err)
	}
	original := os.Stderr
	os.Stderr = writer
	defer func() {
		os.Stderr = original
		_ = reader.Close()
	}()
	action()
	if err := writer.Close(); err != nil {
		t.Fatalf("close stderr writer: %v", err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stderr: %v", err)
	}
	return string(data)
}
