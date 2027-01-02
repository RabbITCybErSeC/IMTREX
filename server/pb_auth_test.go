package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
	"github.com/RabbITCybErSeC/IMTREX/db"
)

func registerPBRealtimeClient(store *db.Store, user *core.Record) *subscriptions.DefaultClient {
	client := subscriptions.NewDefaultClient()
	client.Set(pbClientUserIDKey, user.Id)
	client.Set(apis.RealtimeClientAuthKey, user)
	store.SubscriptionsBroker().Register(client)
	return client
}

func TestPBUsersAuthAndDisabledUser(t *testing.T) {
	srv, store := newPBTestServer(t)
	record := createPBUserRecord(t, store, "alice", "alice@example.test", "correct-horse-battery")
	handler := srv.Handler()
	token := loginPBUser(t, handler, "alice", "correct-horse-battery")

	request := pbTestRequest(http.MethodGet, "/api/me", "", "203.0.113.40:1111")
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /api/me with pocketbase token status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	var principal Principal
	if err := json.Unmarshal(recorder.Body.Bytes(), &principal); err != nil {
		t.Fatalf("decode principal: %v", err)
	}
	if principal.Username != "alice" || principal.AuthMethod != "pocketbase" {
		t.Fatalf("principal = %+v, want alice/pocketbase", principal)
	}

	refreshRequest := pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-refresh", "", "203.0.113.40:1111")
	refreshRequest.Header.Set("Authorization", "Bearer "+token)
	refreshRecorder := httptest.NewRecorder()
	handler.ServeHTTP(refreshRecorder, refreshRequest)
	if refreshRecorder.Code != http.StatusOK {
		t.Fatalf("auth-refresh active user status = %d, body=%s", refreshRecorder.Code, refreshRecorder.Body.String())
	}

	loaded, err := store.FindRecordById("users", record.Id)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	oldTokenKey := loaded.TokenKey()
	loaded.Set("disabled_at", time.Now().UTC().Format(time.RFC3339Nano))
	if err := store.Save(loaded); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if loaded.TokenKey() == oldTokenKey {
		t.Fatal("disabling user did not rotate tokenKey")
	}

	request = pbTestRequest(http.MethodGet, "/api/me", "", "203.0.113.40:1111")
	request.Header.Set("Authorization", "Bearer "+token)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user old token on /api/me status = %d, want 401; body=%s", recorder.Code, recorder.Body.String())
	}

	refreshRequest = pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-refresh", "", "203.0.113.40:1111")
	refreshRequest.Header.Set("Authorization", "Bearer "+token)
	refreshRecorder = httptest.NewRecorder()
	handler.ServeHTTP(refreshRecorder, refreshRequest)
	if refreshRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("disabled user refresh status = %d, want 401; body=%s", refreshRecorder.Code, refreshRecorder.Body.String())
	}

	loginBody := `{"identity":"alice","password":"correct-horse-battery"}`
	loginRequest := pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password", loginBody, "203.0.113.41:1111")
	loginRecorder := httptest.NewRecorder()
	handler.ServeHTTP(loginRecorder, loginRequest)
	if loginRecorder.Code != http.StatusForbidden {
		t.Fatalf("disabled user login status = %d, want 403; body=%s", loginRecorder.Code, loginRecorder.Body.String())
	}

	adminHandler, err := NewPBAdminHandler(store)
	if err != nil {
		t.Fatalf("NewPBAdminHandler: %v", err)
	}
	adminRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/collections/users/auth-with-password", strings.NewReader(loginBody))
	adminRequest.Host = "127.0.0.1:8090"
	adminRequest.Header.Set("Content-Type", "application/json")
	adminRecorder := httptest.NewRecorder()
	adminHandler.ServeHTTP(adminRecorder, adminRequest)
	if adminRecorder.Code != http.StatusForbidden {
		t.Fatalf("disabled user hook login via admin handler status = %d, want 403; body=%s", adminRecorder.Code, adminRecorder.Body.String())
	}
}

func TestPBAuthInitSerializedAndStderr(t *testing.T) {
	store := db.OpenTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := &Server{ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	var attachErr error
	stderr := captureStderr(t, func() {
		attachErr = srv.AttachPocketBase(store)
	})
	t.Cleanup(func() { defaultSetupTokens.clear(srv) })
	if attachErr != nil {
		t.Fatalf("AttachPocketBase: %v", attachErr)
	}
	setupToken := defaultSetupTokens.get(srv)
	if setupToken == "" {
		t.Fatal("setup token was not generated")
	}
	if !strings.Contains(stderr, "Setup token: "+setupToken) {
		t.Fatalf("stderr = %q, want setup token line", stderr)
	}

	defaultAuthLimiter.reset()
	t.Cleanup(defaultAuthLimiter.reset)
	handler := srv.Handler()

	postInit := func(ip, body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		request := pbTestRequest(http.MethodPost, "/api/auth/init", body, ip+":12345")
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	wrongTokenRecorder := postInit("198.51.100.201", fmt.Sprintf(`{"username":"setup","password":"correct-horse-battery","setup_token":"wrong"}`))
	if wrongTokenRecorder.Code != http.StatusForbidden {
		t.Fatalf("wrong setup token status = %d, want 403; body=%s", wrongTokenRecorder.Code, wrongTokenRecorder.Body.String())
	}

	shortPasswordRecorder := postInit("198.51.100.201", fmt.Sprintf(`{"username":"setup","password":"short","setup_token":%q}`, setupToken))
	if shortPasswordRecorder.Code != http.StatusBadRequest {
		t.Fatalf("short setup password status = %d, want 400; body=%s", shortPasswordRecorder.Code, shortPasswordRecorder.Body.String())
	}

	oversizedBody := fmt.Sprintf(`{"username":"setup","password":%q,"setup_token":%q}`, strings.Repeat("a", 5000), setupToken)
	oversizedRecorder := postInit("198.51.100.201", oversizedBody)
	if oversizedRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized setup body status = %d, want 413; body=%s", oversizedRecorder.Code, oversizedRecorder.Body.String())
	}

	var userCount int64
	userCount, err := store.CountRecords("users")
	if err != nil {
		t.Fatalf("count users after rejected init: %v", err)
	}
	if userCount != 0 {
		t.Fatalf("users created after rejected init = %d, want 0", userCount)
	}

	defaultAuthLimiter.reset()
	validBody := fmt.Sprintf(`{"username":"setup","password":"correct-horse-battery","setup_token":%q}`, setupToken)
	var waitGroup sync.WaitGroup
	start := make(chan struct{})
	results := make([]*httptest.ResponseRecorder, 2)
	for index := 0; index < 2; index++ {
		waitGroup.Add(1)
		go func(slot int) {
			defer waitGroup.Done()
			<-start
			results[slot] = postInit("198.51.100.202", validBody)
		}(index)
	}
	close(start)
	waitGroup.Wait()

	successCount := 0
	forbiddenCount := 0
	var token string
	for _, recorder := range results {
		switch recorder.Code {
		case http.StatusOK:
			successCount++
			var payload struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil || payload.Token == "" {
				t.Fatalf("decode concurrent init success: %v body=%s", err, recorder.Body.String())
			}
			token = payload.Token
		case http.StatusForbidden:
			forbiddenCount++
		default:
			t.Fatalf("unexpected concurrent init status = %d body=%s", recorder.Code, recorder.Body.String())
		}
	}
	if successCount != 1 || forbiddenCount != 1 {
		t.Fatalf("concurrent init results success=%d forbidden=%d, want 1/1", successCount, forbiddenCount)
	}

	record, err := store.FindAuthRecordByToken(token, core.TokenTypeAuth)
	if err != nil {
		t.Fatalf("verify returned setup token: %v", err)
	}
	if record.Collection().Name != "users" || record.GetString("username") != "setup" ||
		!record.GetBool("break_glass") || record.GetString("source") != "local" {
		t.Fatalf("setup user record = %+v", record)
	}
	userCount, err = store.CountRecords("users")
	if err != nil || userCount != 1 {
		t.Fatalf("users after init = %d err=%v, want 1", userCount, err)
	}
	completed, err := pbSetupCompleted(store)
	if err != nil || !completed {
		t.Fatalf("setup sentinel completed=%v err=%v, want true", completed, err)
	}
	if remaining := defaultSetupTokens.get(srv); remaining != "" {
		t.Fatalf("setup token not cleared: %q", remaining)
	}

	repeatedRecorder := postInit("198.51.100.202", validBody)
	if repeatedRecorder.Code != http.StatusForbidden {
		t.Fatalf("repeated init status = %d, want 403; body=%s", repeatedRecorder.Code, repeatedRecorder.Body.String())
	}

	statusRecorder := httptest.NewRecorder()
	handler.ServeHTTP(statusRecorder, pbTestRequest(http.MethodGet, "/api/auth/status", "", "198.51.100.203:12345"))
	if statusRecorder.Code != http.StatusOK || !strings.Contains(statusRecorder.Body.String(), `"initialized":true`) {
		t.Fatalf("status = %d body=%s, want initialized true", statusRecorder.Code, statusRecorder.Body.String())
	}
}

func TestPBAuthRateLimitCoversPBAuthPaths(t *testing.T) {
	srv, store := newPBTestServer(t)
	createPBUserRecord(t, store, "bob", "bob@example.test", "correct-horse-battery")
	handler := srv.Handler()

	loginBody := `{"identity":"bob","password":"wrong-password"}`
	for attempt := 0; attempt < authRateLimit; attempt++ {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password", loginBody, "198.51.100.77:12345"))
		if recorder.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d unexpectedly rate limited", attempt+1)
		}
	}
	blockedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(blockedRecorder, pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password", loginBody, "198.51.100.77:12345"))
	if blockedRecorder.Code != http.StatusTooManyRequests {
		t.Fatalf("blocked auth status = %d, want 429; body=%s", blockedRecorder.Code, blockedRecorder.Body.String())
	}
	if retryAfter := blockedRecorder.Header().Get("Retry-After"); retryAfter == "" {
		t.Fatal("rate limited response missing Retry-After")
	}

	requestResetRecorder := httptest.NewRecorder()
	handler.ServeHTTP(requestResetRecorder, pbTestRequest(http.MethodPost, "/pb/api/collections/users/request-password-reset", `{"email":"bob@example.test"}`, "198.51.100.77:12345"))
	if requestResetRecorder.Code != http.StatusTooManyRequests {
		t.Fatalf("request-password-reset status = %d, want 429; body=%s", requestResetRecorder.Code, requestResetRecorder.Body.String())
	}

	otherClientRecorder := httptest.NewRecorder()
	handler.ServeHTTP(otherClientRecorder, pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password", loginBody, "198.51.100.78:12345"))
	if otherClientRecorder.Code == http.StatusTooManyRequests {
		t.Fatal("different client IP was rate limited")
	}

	oversizedBody := `{"identity":"bob","password":"` + strings.Repeat("x", 5000) + `"}`
	oversizedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(oversizedRecorder, pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password", oversizedBody, "198.51.100.79:12345"))
	if oversizedRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized pb auth status = %d, want 413; body=%s", oversizedRecorder.Code, oversizedRecorder.Body.String())
	}
}

func TestPBRealtimeRevocation(t *testing.T) {
	srv, store := newPBTestServer(t)
	record := createPBUserRecord(t, store, "carol", "carol@example.test", "correct-horse-battery")
	handler := srv.Handler()
	oldToken := mustAuthToken(t, store, record.Id)

	client := registerPBRealtimeClient(store, record)
	if store.SubscriptionsBroker().TotalClients() != 1 {
		t.Fatalf("broker clients = %d, want 1", store.SubscriptionsBroker().TotalClients())
	}
	if err := srv.RevokePBUserSessions(record.Id); err != nil {
		t.Fatalf("RevokePBUserSessions: %v", err)
	}
	if store.SubscriptionsBroker().TotalClients() != 0 || !client.IsDiscarded() {
		t.Fatal("realtime client was not unregistered immediately")
	}
	if _, err := srv.pb.verifyUsersToken(oldToken); err == nil {
		t.Fatal("token issued before revocation still verified")
	}

	reloaded, err := store.FindRecordById("users", record.Id)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	client = registerPBRealtimeClient(store, reloaded)
	passwordToken := mustAuthToken(t, store, reloaded.Id)
	reloaded.Set("password", "another-correct-password")
	if err := store.Save(reloaded); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if store.SubscriptionsBroker().TotalClients() != 0 || !client.IsDiscarded() {
		t.Fatal("realtime client survived password change")
	}
	if _, err := srv.pb.verifyUsersToken(passwordToken); err == nil {
		t.Fatal("token issued before password change still verified")
	}

	client = registerPBRealtimeClient(store, reloaded)
	reloaded.Set("disabled_at", time.Now().UTC().Format(time.RFC3339Nano))
	if err := store.Save(reloaded); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if store.SubscriptionsBroker().TotalClients() != 0 || !client.IsDiscarded() {
		t.Fatal("realtime client survived disable")
	}

	loginRecorder := httptest.NewRecorder()
	handler.ServeHTTP(loginRecorder, pbTestRequest(http.MethodPost, "/pb/api/collections/users/auth-with-password",
		`{"identity":"carol","password":"another-correct-password"}`, "203.0.113.60:1111"))
	if loginRecorder.Code != http.StatusForbidden {
		t.Fatalf("disabled user login after password change status = %d, want 403; body=%s", loginRecorder.Code, loginRecorder.Body.String())
	}
}

func mustAuthToken(t *testing.T, store *db.Store, userID string) string {
	t.Helper()
	record, err := store.FindRecordById("users", userID)
	if err != nil {
		t.Fatalf("find user %s: %v", userID, err)
	}
	token, err := record.NewAuthToken()
	if err != nil {
		t.Fatalf("new auth token: %v", err)
	}
	return token
}

func TestPBRealtimeSweepUnregistersStaleClients(t *testing.T) {
	if pbRealtimeSweepInterval != 10*time.Second {
		t.Fatalf("pbRealtimeSweepInterval = %s, want 10s", pbRealtimeSweepInterval)
	}
	srv, store := newPBTestServer(t)
	record := createPBUserRecord(t, store, "dave", "dave@example.test", "correct-horse-battery")
	client := registerPBRealtimeClient(store, record)

	_, err := store.NonconcurrentDB().NewQuery(`UPDATE users SET disabled_at = {:disabledAt} WHERE id = {:id}`).
		Bind(dbx.Params{"disabledAt": time.Now().UTC().Format(time.RFC3339Nano), "id": record.Id}).Execute()
	if err != nil {
		t.Fatalf("out-of-band disable user: %v", err)
	}
	srv.pb.sweepRealtimeClients()
	if store.SubscriptionsBroker().TotalClients() != 0 || !client.IsDiscarded() {
		t.Fatalf("sweep did not unregister stale client: clients=%d discarded=%v", store.SubscriptionsBroker().TotalClients(), client.IsDiscarded())
	}
}

func TestPBRealtimeStreamClosesOnDisable(t *testing.T) {
	srv, store := newPBTestServer(t)
	record := createPBUserRecord(t, store, "frank", "frank@example.test", "correct-horse-battery")
	handler := srv.Handler()
	token := loginPBUser(t, handler, "frank", "correct-horse-battery")

	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/pb/api/realtime", nil)
	if err != nil {
		t.Fatalf("new realtime request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("connect realtime: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("realtime status = %d, want 200", response.StatusCode)
	}
	reader := bufio.NewReader(response.Body)
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatalf("read realtime connect event: %v", readErr)
		}
		if strings.HasPrefix(line, "event:PB_CONNECT") {
			break
		}
	}

	loaded, err := store.FindRecordById("users", record.Id)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	loaded.Set("disabled_at", time.Now().UTC().Format(time.RFC3339Nano))
	if err := store.Save(loaded); err != nil {
		t.Fatalf("disable user: %v", err)
	}

	closed := make(chan error, 1)
	go func() {
		for {
			_, readErr := reader.ReadString('\n')
			if readErr != nil {
				closed <- readErr
				return
			}
		}
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("realtime stream stayed open after user disable")
	}
}

func TestPBLogoutRevokesSessions(t *testing.T) {
	srv, store := newPBTestServer(t)
	record := createPBUserRecord(t, store, "erin", "erin@example.test", "correct-horse-battery")
	handler := srv.Handler()
	token := loginPBUser(t, handler, "erin", "correct-horse-battery")
	client := registerPBRealtimeClient(store, record)

	request := pbTestRequest(http.MethodPost, "/api/auth/logout", "", "203.0.113.70:1111")
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d, want 204; body=%s", recorder.Code, recorder.Body.String())
	}
	if store.SubscriptionsBroker().TotalClients() != 0 || !client.IsDiscarded() {
		t.Fatal("logout did not unregister realtime client")
	}
	meRequest := pbTestRequest(http.MethodGet, "/api/me", "", "203.0.113.70:1111")
	meRequest.Header.Set("Authorization", "Bearer "+token)
	meRecorder := httptest.NewRecorder()
	handler.ServeHTTP(meRecorder, meRequest)
	if meRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("old token after logout status = %d, want 401; body=%s", meRecorder.Code, meRecorder.Body.String())
	}
}
