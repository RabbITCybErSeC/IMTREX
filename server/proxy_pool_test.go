package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/egress"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

type proxyPoolTestAPI struct {
	server *Server
	engine http.Handler
}

type proxyPoolTestResponse struct {
	status int
	body   map[string]any
	raw    string
}

func init() {
	// Server.New scrubs startup credentials from the process environment; tests
	// call it repeatedly and still need the PostgreSQL DSN for later cases.
	kept := startupSecretEnvVars[:0]
	for _, name := range startupSecretEnvVars {
		if name != "IMTREX_PG_DSN" && name != "IMTREX_PG_PASSWORD" {
			kept = append(kept, name)
		}
	}
	startupSecretEnvVars = kept
}

func newProxyPoolTestAPI(t *testing.T) (*proxyPoolTestAPI, *Manager, string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	dir := t.TempDir()
	server := New(context.Background(), m, dir, dir, dir)
	engine := api.NewEngine()
	server.registerAPIHandlers(engine)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	saveSettingRaw := func(key string) (string, bool) {
		var raw string
		err := m.pg.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
		if err != nil {
			return "", false
		}
		return raw, true
	}
	restoreSettingRaw := func(key, raw string, existed bool) {
		if existed {
			_, _ = m.pg.Exec(`UPDATE settings SET value=$2, updated_at=now() WHERE key=$1`, key, raw)
			return
		}
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
	}
	globalProxyRaw, hadGlobalProxy := saveSettingRaw("global_proxy")
	checkURLRaw, hadCheckURL := saveSettingRaw("proxy_check_url")
	var browserMCP *db.MCPServer
	if servers, malformed := m.pg.ListMCP(); malformed == nil {
		for _, srv := range servers {
			if srv.Name == browserMCPName {
				copied := *srv
				browserMCP = &copied
				break
			}
		}
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE $1`, "pp-srv-test-%"+suffix+"%")
		restoreSettingRaw("global_proxy", globalProxyRaw, hadGlobalProxy)
		restoreSettingRaw("proxy_check_url", checkURLRaw, hadCheckURL)
		if browserMCP != nil {
			_, _ = m.pg.SaveMCP(browserMCP)
		}
	})
	return &proxyPoolTestAPI{server: server, engine: engine}, m, suffix
}

func (api *proxyPoolTestAPI) do(t *testing.T, method, target string, body any) proxyPoolTestResponse {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	api.engine.ServeHTTP(rec, req)
	raw := rec.Body.String()
	payload := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &payload)
	return proxyPoolTestResponse{status: rec.Code, body: payload, raw: raw}
}

func proxyPoolResponseID(t *testing.T, resp proxyPoolTestResponse) int64 {
	t.Helper()
	value, ok := resp.body["id"].(float64)
	if !ok || value <= 0 {
		t.Fatalf("missing id in response: %s", resp.raw)
	}
	return int64(value)
}

func TestProxyPoolCRUDAndActivationAPI(t *testing.T) {
	api, manager, suffix := newProxyPoolTestAPI(t)
	labelA := "pp-srv-test-a-" + suffix
	labelB := "pp-srv-test-b-" + suffix

	createdA := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   labelA,
		"address": "HTTP://ProxyA.Example/path?x=1",
	})
	if createdA.status != http.StatusOK {
		t.Fatalf("create A status=%d body=%s", createdA.status, createdA.raw)
	}
	idA := proxyPoolResponseID(t, createdA)
	if createdA.body["address"] != db.MaskedProxyAddress || createdA.body["address_set"] != true {
		t.Fatalf("create A mask payload: %s", createdA.raw)
	}
	if strings.Contains(createdA.raw, "proxya.example") {
		t.Fatalf("create A leaked plaintext address: %s", createdA.raw)
	}

	duplicate := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   labelA + "-dup",
		"address": "http://proxya.example:80/other",
	})
	if duplicate.status != http.StatusConflict {
		t.Fatalf("duplicate status=%d body=%s", duplicate.status, duplicate.raw)
	}

	createdB := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   labelB,
		"address": "socks5://user:topsecret@ProxyB.Example",
	})
	if createdB.status != http.StatusOK {
		t.Fatalf("create B status=%d body=%s", createdB.status, createdB.raw)
	}
	idB := proxyPoolResponseID(t, createdB)
	if strings.Contains(createdB.raw, "topsecret") || strings.Contains(createdB.raw, "proxyb.example") {
		t.Fatalf("create B leaked credentials or address: %s", createdB.raw)
	}

	listed := api.do(t, http.MethodGet, "/api/proxy-pool", nil)
	if listed.status != http.StatusOK || strings.Contains(listed.raw, "topsecret") || strings.Contains(listed.raw, "proxyb.example") {
		t.Fatalf("list status=%d body=%s", listed.status, listed.raw)
	}
	if _, ok := listed.body["proxies"].([]any); !ok {
		t.Fatalf("list missing proxies array: %s", listed.raw)
	}

	renamed := api.do(t, http.MethodPatch, fmt.Sprintf("/api/proxy-pool/%d", idA), map[string]any{"label": labelA + "-renamed"})
	if renamed.status != http.StatusOK || renamed.body["label"] != labelA+"-renamed" {
		t.Fatalf("rename status=%d body=%s", renamed.status, renamed.raw)
	}

	activatedA := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/activate", idA), nil)
	if activatedA.status != http.StatusOK {
		t.Fatalf("activate A status=%d body=%s", activatedA.status, activatedA.raw)
	}
	for _, field := range []string{"saved", "recorder", "browser_sync", "agents"} {
		if activatedA.body[field] != true {
			t.Fatalf("activate A report field %s=%v body=%s", field, activatedA.body[field], activatedA.raw)
		}
	}
	if got := manager.GlobalProxy(); got != "http://proxya.example:80" {
		t.Fatalf("manager global proxy = %q", got)
	}
	if got, ok, err := manager.pg.GetSetting("global_proxy"); err != nil || !ok || got != "http://proxya.example:80" {
		t.Fatalf("stored global_proxy = %q, ok=%v, err=%v", got, ok, err)
	}
	if servers, err := manager.pg.ListMCP(); err == nil {
		for _, srv := range servers {
			if srv.Name != browserMCPName {
				continue
			}
			args := decodeStrSlice(srv.Args)
			found := false
			for index := 0; index+1 < len(args); index++ {
				if args[index] == "--proxy-server" && args[index+1] == "http://proxya.example:80" {
					found = true
				}
			}
			if !found {
				t.Fatalf("browser MCP args not updated: %v", args)
			}
		}
	}

	disableActive := api.do(t, http.MethodPatch, fmt.Sprintf("/api/proxy-pool/%d", idA), map[string]any{"enabled": false})
	if disableActive.status != http.StatusConflict {
		t.Fatalf("disable active status=%d body=%s", disableActive.status, disableActive.raw)
	}
	deleteActive := api.do(t, http.MethodDelete, fmt.Sprintf("/api/proxy-pool/%d", idA), nil)
	if deleteActive.status != http.StatusConflict {
		t.Fatalf("delete active status=%d body=%s", deleteActive.status, deleteActive.raw)
	}

	activatedB := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/activate", idB), nil)
	if activatedB.status != http.StatusOK {
		t.Fatalf("activate B status=%d body=%s", activatedB.status, activatedB.raw)
	}
	if got := manager.GlobalProxy(); got != "socks5://user:topsecret@proxyb.example:1080" {
		t.Fatalf("manager global proxy after B = %q", got)
	}
	if servers, err := manager.pg.ListMCP(); err == nil {
		for _, srv := range servers {
			if srv.Name != browserMCPName {
				continue
			}
			args := decodeStrSlice(srv.Args)
			found := false
			for index := 0; index+1 < len(args); index++ {
				if args[index] == "--proxy-server" && args[index+1] == "socks5://user:topsecret@proxyb.example:1080" {
					found = true
				}
			}
			if !found {
				t.Fatalf("browser MCP args not updated for B: %v", args)
			}
		}
	}

	manual := api.do(t, http.MethodPut, "/api/settings", map[string]any{"global_proxy": "http://manual.example:8080"})
	if manual.status != http.StatusOK {
		t.Fatalf("manual settings status=%d body=%s", manual.status, manual.raw)
	}
	if got := manager.GlobalProxy(); got != "http://manual.example:8080" {
		t.Fatalf("manual global proxy = %q", got)
	}
	listedAfterManual := api.do(t, http.MethodGet, "/api/proxy-pool", nil)
	if !strings.Contains(listedAfterManual.raw, `"active":false`) {
		t.Fatalf("manual proxy did not deactivate pool: %s", listedAfterManual.raw)
	}
	if _, err := manager.pg.Exec(`UPDATE proxy_pool SET last_check_at=now(), last_check_ok=true, egress_ip='203.0.113.4' WHERE id=$1`, idB); err != nil {
		t.Fatal(err)
	}
	changedAddress := api.do(t, http.MethodPatch, fmt.Sprintf("/api/proxy-pool/%d", idB), map[string]any{
		"address": "https://ProxyC.Example",
	})
	if changedAddress.status != http.StatusOK {
		t.Fatalf("address patch status=%d body=%s", changedAddress.status, changedAddress.raw)
	}
	if strings.Contains(changedAddress.raw, "egress_ip") || strings.Contains(changedAddress.raw, "last_check") || strings.Contains(changedAddress.raw, "proxyc.example") {
		t.Fatalf("address change did not clear check fields or leaked address: %s", changedAddress.raw)
	}
	disabledB := api.do(t, http.MethodPatch, fmt.Sprintf("/api/proxy-pool/%d", idB), map[string]any{"enabled": false})
	if disabledB.status != http.StatusOK || disabledB.body["enabled"] != false {
		t.Fatalf("disable inactive status=%d body=%s", disabledB.status, disabledB.raw)
	}
	if resp := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/activate", idB), nil); resp.status != http.StatusConflict {
		t.Fatalf("activate disabled status=%d body=%s", resp.status, resp.raw)
	}
	if resp := api.do(t, http.MethodDelete, fmt.Sprintf("/api/proxy-pool/%d", idA), nil); resp.status != http.StatusOK {
		t.Fatalf("delete A status=%d body=%s", resp.status, resp.raw)
	}
	if resp := api.do(t, http.MethodDelete, fmt.Sprintf("/api/proxy-pool/%d", idB), nil); resp.status != http.StatusOK {
		t.Fatalf("delete B status=%d body=%s", resp.status, resp.raw)
	}
}

func TestProxyPoolCheckHandshakeAuthAndConcurrency(t *testing.T) {
	api, manager, suffix := newProxyPoolTestAPI(t)
	if proxyCheckTimeout != 15*time.Second {
		t.Fatalf("proxy check timeout = %s, want 15s", proxyCheckTimeout)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	offeredMethods := make(chan []byte, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		header := make([]byte, 2)
		if _, readErr := io.ReadFull(conn, header); readErr != nil {
			return
		}
		methods := make([]byte, int(header[1]))
		if _, readErr := io.ReadFull(conn, methods); readErr != nil {
			return
		}
		offeredMethods <- methods
		_, _ = conn.Write([]byte{0x05, 0x02})
		authHeader := make([]byte, 2)
		if _, readErr := io.ReadFull(conn, authHeader); readErr != nil {
			return
		}
		username := make([]byte, int(authHeader[1]))
		if _, readErr := io.ReadFull(conn, username); readErr != nil {
			return
		}
		passwordLen := make([]byte, 1)
		if _, readErr := io.ReadFull(conn, passwordLen); readErr != nil {
			return
		}
		password := make([]byte, int(passwordLen[0]))
		if _, readErr := io.ReadFull(conn, password); readErr != nil {
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x01})
	}()
	badAuthAddress := "socks5://user:wrong-secret-password@" + listener.Addr().String()
	badEntry := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   "pp-srv-test-badauth-" + suffix,
		"address": badAuthAddress,
	})
	if badEntry.status != http.StatusOK {
		t.Fatalf("create bad auth entry status=%d body=%s", badEntry.status, badEntry.raw)
	}
	badID := proxyPoolResponseID(t, badEntry)
	badCheck := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", badID), nil)
	if badCheck.status != http.StatusOK || badCheck.body["ok"] != false || badCheck.body["error"] != errProxyCheckAuth.Error() {
		t.Fatalf("bad auth check status=%d body=%s", badCheck.status, badCheck.raw)
	}
	if strings.Contains(badCheck.raw, "wrong-secret-password") || strings.Contains(badCheck.raw, listener.Addr().String()) || strings.Contains(badCheck.raw, "user") {
		t.Fatalf("bad auth check leaked credentials or proxy address: %s", badCheck.raw)
	}
	select {
	case methods := <-offeredMethods:
		if len(methods) != 1 || methods[0] != 0x02 {
			t.Fatalf("SOCKS5 offered methods = %v, want only username/password (0x02)", methods)
		}
	default:
		t.Fatal("SOCKS5 server did not observe offered methods")
	}
	storedBad, err := manager.pg.GetProxyPoolEntry(context.Background(), badID)
	if err != nil || storedBad == nil || storedBad.LastCheckOK == nil || *storedBad.LastCheckOK || storedBad.EgressIP != "" {
		t.Fatalf("bad auth persisted check = %+v, %v", storedBad, err)
	}

	okListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = okListener.Close() })
	go func() {
		conn, acceptErr := okListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		header := make([]byte, 2)
		if _, readErr := io.ReadFull(conn, header); readErr != nil {
			return
		}
		methods := make([]byte, int(header[1]))
		if _, readErr := io.ReadFull(conn, methods); readErr != nil {
			return
		}
		if len(methods) == 0 || methods[0] != 0x00 {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})
	}()
	okEntry := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   "pp-srv-test-ok-" + suffix,
		"address": "socks5://" + okListener.Addr().String(),
	})
	if okEntry.status != http.StatusOK {
		t.Fatalf("create ok entry status=%d body=%s", okEntry.status, okEntry.raw)
	}
	okID := proxyPoolResponseID(t, okEntry)
	okCheck := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", okID), nil)
	if okCheck.status != http.StatusOK || okCheck.body["ok"] != true {
		t.Fatalf("ok handshake check status=%d body=%s", okCheck.status, okCheck.raw)
	}
	storedOK, err := manager.pg.GetProxyPoolEntry(context.Background(), okID)
	if err != nil || storedOK == nil || storedOK.LastCheckOK == nil || !*storedOK.LastCheckOK || storedOK.LastCheckAt == nil {
		t.Fatalf("ok check persisted = %+v, %v", storedOK, err)
	}

	slowListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slowListener.Close() })
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	go func() {
		for {
			conn, acceptErr := slowListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buffer := make([]byte, 8)
				_, _ = c.Read(buffer)
				started <- struct{}{}
				<-release
			}(conn)
		}
	}()
	slowEntry := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   "pp-srv-test-slow-" + suffix,
		"address": "socks5://" + slowListener.Addr().String(),
	})
	if slowEntry.status != http.StatusOK {
		t.Fatalf("create slow entry status=%d body=%s", slowEntry.status, slowEntry.raw)
	}
	slowID := proxyPoolResponseID(t, slowEntry)
	firstResult := make(chan proxyPoolTestResponse, 1)
	go func() {
		firstResult <- api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", slowID), nil)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("slow check did not connect")
	}
	concurrent := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", slowID), nil)
	if concurrent.status != http.StatusConflict {
		t.Fatalf("concurrent check status=%d body=%s", concurrent.status, concurrent.raw)
	}
	close(release)
	first := <-firstResult
	if first.status != http.StatusOK || first.body["ok"] != false {
		t.Fatalf("first slow check status=%d body=%s", first.status, first.raw)
	}

	editListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = editListener.Close() })
	editStarted := make(chan struct{}, 1)
	editRelease := make(chan struct{})
	go func() {
		conn, acceptErr := editListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buffer := make([]byte, 8)
		_, _ = conn.Read(buffer)
		editStarted <- struct{}{}
		<-editRelease
	}()
	editEntry := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   "pp-srv-test-edit-" + suffix,
		"address": "socks5://" + editListener.Addr().String(),
	})
	if editEntry.status != http.StatusOK {
		t.Fatalf("create edit entry status=%d body=%s", editEntry.status, editEntry.raw)
	}
	editID := proxyPoolResponseID(t, editEntry)
	editResult := make(chan proxyPoolTestResponse, 1)
	go func() {
		editResult <- api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", editID), nil)
	}()
	select {
	case <-editStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("edit check did not connect")
	}
	patchDuringCheck := api.do(t, http.MethodPatch, fmt.Sprintf("/api/proxy-pool/%d", editID), map[string]any{"label": "pp-srv-test-edit-renamed-" + suffix})
	if patchDuringCheck.status != http.StatusOK {
		t.Fatalf("patch during check status=%d body=%s", patchDuringCheck.status, patchDuringCheck.raw)
	}
	close(editRelease)
	editedCheck := <-editResult
	if editedCheck.status != http.StatusConflict {
		t.Fatalf("mid-check edit status=%d body=%s", editedCheck.status, editedCheck.raw)
	}

	timeoutListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = timeoutListener.Close() })
	go func() {
		conn, acceptErr := timeoutListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		time.Sleep(2 * time.Second)
	}()
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	timed := runProxyPoolCheck(timeoutCtx, "socks5://"+timeoutListener.Addr().String(), "")
	if timed.OK || timed.Error != errProxyCheckTimeout.Error() {
		t.Fatalf("timeout check = %+v, want timeout error", timed)
	}
}

func TestProxyPoolCheckExitIPProbe(t *testing.T) {
	api, manager, suffix := newProxyPoolTestAPI(t)
	oldProfile := egress.ActiveProfile().Name
	t.Cleanup(func() { egress.SetActiveProfile(oldProfile) })
	egress.SetActiveProfile("quiet")

	var proxyHits atomic.Int32
	var redirectHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		redirectHits.Add(1)
		_, _ = io.WriteString(writer, "203.0.113.99")
	}))
	t.Cleanup(target.Close)
	proxyServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		proxyHits.Add(1)
		switch {
		case strings.HasSuffix(request.URL.Path, "/exit-ip"):
			_, _ = io.WriteString(writer, "203.0.113.42\n")
		case strings.HasSuffix(request.URL.Path, "/redirect"):
			http.Redirect(writer, request, target.URL+"/hit", http.StatusFound)
		case strings.HasSuffix(request.URL.Path, "/bad"):
			_, _ = io.WriteString(writer, "not-an-ip")
		case strings.HasSuffix(request.URL.Path, "/large"):
			_, _ = writer.Write(bytes.Repeat([]byte("a"), 65*1024))
		default:
			http.Error(writer, "not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(proxyServer.Close)

	entry := api.do(t, http.MethodPost, "/api/proxy-pool", map[string]any{
		"label":   "pp-srv-test-probe-" + suffix,
		"address": proxyServer.URL,
	})
	if entry.status != http.StatusOK {
		t.Fatalf("create probe entry status=%d body=%s", entry.status, entry.raw)
	}
	entryID := proxyPoolResponseID(t, entry)
	if err := manager.pg.SetProxyCheckURL("http://exit.test/exit-ip"); err != nil {
		t.Fatal(err)
	}
	checked := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", entryID), nil)
	if checked.status != http.StatusOK || checked.body["ok"] != true || checked.body["egress_ip"] != "203.0.113.42" {
		t.Fatalf("exit ip check status=%d body=%s", checked.status, checked.raw)
	}
	if proxyHits.Load() == 0 {
		t.Fatal("check request did not go through the configured proxy")
	}
	stored, err := manager.pg.GetProxyPoolEntry(context.Background(), entryID)
	if err != nil || stored == nil || stored.EgressIP != "203.0.113.42" || stored.LastCheckOK == nil || !*stored.LastCheckOK {
		t.Fatalf("stored exit ip check = %+v, %v", stored, err)
	}
	stats := egress.Default().Stats()
	governed := false
	for _, stat := range stats {
		if stat.Host == "http://exit.test:80" && stat.Requests > 0 {
			governed = true
		}
	}
	if !governed {
		t.Fatalf("exit ip probe was not paced by egress governor: %+v", stats)
	}

	if err := manager.pg.SetProxyCheckURL("http://exit.test/redirect"); err != nil {
		t.Fatal(err)
	}
	redirected := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", entryID), nil)
	if redirected.status != http.StatusOK || redirected.body["ok"] != false || redirected.body["error"] != errProxyCheckRedirect.Error() {
		t.Fatalf("redirect check status=%d body=%s", redirected.status, redirected.raw)
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("redirect target was followed %d times", redirectHits.Load())
	}

	if err := manager.pg.SetProxyCheckURL("http://user:secret@exit.test/exit-ip"); err != nil {
		t.Fatal(err)
	}
	credentials := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", entryID), nil)
	if credentials.status != http.StatusOK || credentials.body["ok"] != false || credentials.body["error"] != errProxyCheckInvalidURL.Error() {
		t.Fatalf("credential check URL status=%d body=%s", credentials.status, credentials.raw)
	}
	if strings.Contains(credentials.raw, "secret") || strings.Contains(credentials.raw, "exit.test") {
		t.Fatalf("credential check leaked config: %s", credentials.raw)
	}

	if err := manager.pg.SetProxyCheckURL("http://exit.test/large"); err != nil {
		t.Fatal(err)
	}
	large := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", entryID), nil)
	if large.status != http.StatusOK || large.body["ok"] != false || large.body["error"] != errProxyCheckTooLarge.Error() {
		t.Fatalf("large response check status=%d body=%s", large.status, large.raw)
	}

	if err := manager.pg.SetProxyCheckURL("http://exit.test/bad"); err != nil {
		t.Fatal(err)
	}
	bad := api.do(t, http.MethodPost, fmt.Sprintf("/api/proxy-pool/%d/check", entryID), nil)
	if bad.status != http.StatusOK || bad.body["ok"] != false || bad.body["error"] != errProxyCheckResponse.Error() {
		t.Fatalf("bad body check status=%d body=%s", bad.status, bad.raw)
	}
}
