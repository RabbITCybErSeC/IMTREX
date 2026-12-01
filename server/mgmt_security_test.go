package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/notify"
)

func TestMCPEnvMaskingAndMerge(t *testing.T) {
	storedRaw := json.RawMessage(`{
		"Authorization": "Bearer super-secret-jwt-999999",
		"X-API-Key": "sk-live-1234567890",
		"API_TOKEN": "tok-abcdef123456",
		"CUSTOM_HEADER": "Basic dXNlcjpwYXNz",
		"LOG_LEVEL": "debug",
		"EMPTY_KEY": ""
	}`)

	maskedRaw := maskMCPEnv(storedRaw)
	var masked map[string]string
	if err := json.Unmarshal(maskedRaw, &masked); err != nil {
		t.Fatalf("unmarshal masked env: %v", err)
	}

	for _, secretKey := range []string{"Authorization", "X-API-Key", "API_TOKEN", "CUSTOM_HEADER"} {
		if !notify.IsMasked(masked[secretKey]) {
			t.Errorf("expected %s to be masked, got %q", secretKey, masked[secretKey])
		}
	}
	if masked["LOG_LEVEL"] != "debug" {
		t.Errorf("expected non-secret LOG_LEVEL to stay unchanged, got %q", masked["LOG_LEVEL"])
	}
	if masked["EMPTY_KEY"] != "" {
		t.Errorf("expected empty secret key to stay empty, got %q", masked["EMPTY_KEY"])
	}

	// Simulate UI edit: send masked values back, rotate X-API-Key, update LOG_LEVEL,
	// and send an unknown masked placeholder that must not be persisted verbatim.
	incomingMap := map[string]string{
		"Authorization": masked["Authorization"],
		"X-API-Key":     "sk-live-rotated-new",
		"API_TOKEN":     masked["API_TOKEN"],
		"CUSTOM_HEADER": masked["CUSTOM_HEADER"],
		"LOG_LEVEL":     "info",
		"UNKNOWN_KEY":   notify.MaskedPrefix,
	}
	incomingRaw, err := json.Marshal(incomingMap)
	if err != nil {
		t.Fatalf("marshal incoming: %v", err)
	}

	mergedRaw := mergeMCPEnv(storedRaw, incomingRaw)
	var merged map[string]string
	if err := json.Unmarshal(mergedRaw, &merged); err != nil {
		t.Fatalf("unmarshal merged env: %v", err)
	}

	if merged["Authorization"] != "Bearer super-secret-jwt-999999" {
		t.Errorf("Authorization was not restored: got %q", merged["Authorization"])
	}
	if merged["API_TOKEN"] != "tok-abcdef123456" {
		t.Errorf("API_TOKEN was not restored: got %q", merged["API_TOKEN"])
	}
	if merged["CUSTOM_HEADER"] != "Basic dXNlcjpwYXNz" {
		t.Errorf("CUSTOM_HEADER was not restored: got %q", merged["CUSTOM_HEADER"])
	}
	if merged["X-API-Key"] != "sk-live-rotated-new" {
		t.Errorf("X-API-Key was not updated: got %q", merged["X-API-Key"])
	}
	if merged["LOG_LEVEL"] != "info" {
		t.Errorf("LOG_LEVEL was not updated: got %q", merged["LOG_LEVEL"])
	}
	if _, exists := merged["UNKNOWN_KEY"]; exists {
		t.Errorf("unknown masked placeholder should be dropped, got %q", merged["UNKNOWN_KEY"])
	}
}

func TestSkillSymlinkEscapeAndNormalIO(t *testing.T) {
	rootDir := t.TempDir()
	skillDir := filepath.Join(rootDir, "skills")
	outsideDir := filepath.Join(rootDir, "outside")
	demoDir := filepath.Join(skillDir, "demo-skill")

	if err := os.MkdirAll(demoDir, 0o755); err != nil {
		t.Fatalf("mkdir demo skill: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(demoDir, "SKILL.md"), []byte("# demo"), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}

	if err := os.Symlink(outsideFile, filepath.Join(demoDir, "leak.txt")); err != nil {
		t.Fatalf("symlink leak.txt: %v", err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "dangling.txt"), filepath.Join(demoDir, "dangling.txt")); err != nil {
		t.Fatalf("symlink dangling.txt: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(demoDir, "escape-dir")); err != nil {
		t.Fatalf("symlink escape-dir: %v", err)
	}

	srv := &Server{skillDir: skillDir}

	// 1. fsListFiles skips symlinks pointing outside the skill root and dangling symlinks.
	listReq := httptest.NewRequest(http.MethodGet, "/api/skills/demo-skill/files", nil)
	listReq.SetPathValue("name", "demo-skill")
	listRec := httptest.NewRecorder()
	srv.fsListFiles(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("fsListFiles status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode fsListFiles: %v", err)
	}
	for _, entry := range listResp.Files {
		if entry == "leak.txt" || entry == "dangling.txt" || strings.HasPrefix(entry, "escape-dir") {
			t.Errorf("fsListFiles leaked external symlink %q", entry)
		}
	}

	// 2. fsReadFile rejects external, dangling, and parent-dir symlinks.
	for _, badFile := range []string{"leak.txt", "dangling.txt", "escape-dir/secret.txt"} {
		req := httptest.NewRequest(http.MethodGet, "/api/skills/demo-skill/files/"+badFile, nil)
		req.SetPathValue("name", "demo-skill")
		req.SetPathValue("file", badFile)
		rec := httptest.NewRecorder()
		srv.fsReadFile(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("fsReadFile(%q) status = %d, want 400; body = %s", badFile, rec.Code, rec.Body.String())
		}
	}

	// 3. fsWriteFile rejects external, dangling, and parent-dir symlinks.
	for _, badFile := range []string{"leak.txt", "dangling.txt", "escape-dir/pwn.txt"} {
		req := httptest.NewRequest(http.MethodPut, "/api/skills/demo-skill/files/"+badFile, strings.NewReader(`{"content":"pwned"}`))
		req.SetPathValue("name", "demo-skill")
		req.SetPathValue("file", badFile)
		rec := httptest.NewRecorder()
		srv.fsWriteFile(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("fsWriteFile(%q) status = %d, want 400; body = %s", badFile, rec.Code, rec.Body.String())
		}
	}
	gotOutside, err := os.ReadFile(outsideFile)
	if err != nil || string(gotOutside) != "top-secret" {
		t.Fatalf("outside file was modified: content=%q err=%v", string(gotOutside), err)
	}

	// 4. fsDeletePath rejects external and dangling symlinks.
	for _, badFile := range []string{"leak.txt", "dangling.txt", "escape-dir/secret.txt"} {
		req := httptest.NewRequest(http.MethodDelete, "/api/skills/demo-skill/files/"+badFile, nil)
		req.SetPathValue("name", "demo-skill")
		req.SetPathValue("file", badFile)
		rec := httptest.NewRecorder()
		srv.fsDeletePath(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("fsDeletePath(%q) status = %d, want 400; body = %s", badFile, rec.Code, rec.Body.String())
		}
	}

	// 5. Normal write, read, and delete inside the skill directory succeed.
	writeReq := httptest.NewRequest(http.MethodPut, "/api/skills/demo-skill/files/scripts/run.sh", strings.NewReader(`{"content":"echo ok"}`))
	writeReq.SetPathValue("name", "demo-skill")
	writeReq.SetPathValue("file", "scripts/run.sh")
	writeRec := httptest.NewRecorder()
	srv.fsWriteFile(writeRec, writeReq)
	if writeRec.Code != http.StatusOK {
		t.Fatalf("normal fsWriteFile status = %d, body = %s", writeRec.Code, writeRec.Body.String())
	}

	readReq := httptest.NewRequest(http.MethodGet, "/api/skills/demo-skill/files/scripts/run.sh", nil)
	readReq.SetPathValue("name", "demo-skill")
	readReq.SetPathValue("file", "scripts/run.sh")
	readRec := httptest.NewRecorder()
	srv.fsReadFile(readRec, readReq)
	if readRec.Code != http.StatusOK {
		t.Fatalf("normal fsReadFile status = %d, body = %s", readRec.Code, readRec.Body.String())
	}
	if !strings.Contains(readRec.Body.String(), "echo ok") {
		t.Errorf("normal fsReadFile body = %s, want echo ok", readRec.Body.String())
	}

	// 6. Oversized fsWriteFile (>2 MiB) is rejected.
	oversizePayload := `{"content":"` + strings.Repeat("a", maxSkillFileWrite+1024) + `"}`
	bigReq := httptest.NewRequest(http.MethodPut, "/api/skills/demo-skill/files/big.txt", strings.NewReader(oversizePayload))
	bigReq.SetPathValue("name", "demo-skill")
	bigReq.SetPathValue("file", "big.txt")
	bigRec := httptest.NewRecorder()
	srv.fsWriteFile(bigRec, bigReq)
	if bigRec.Code != http.StatusBadRequest {
		t.Errorf("oversized fsWriteFile status = %d, want 400", bigRec.Code)
	}

	// 7. 500 errors do not leak host skillDir path (reading a directory triggers an OS error).
	dirReadReq := httptest.NewRequest(http.MethodGet, "/api/skills/demo-skill/files/scripts", nil)
	dirReadReq.SetPathValue("name", "demo-skill")
	dirReadReq.SetPathValue("file", "scripts")
	dirReadRec := httptest.NewRecorder()
	srv.fsReadFile(dirReadRec, dirReadReq)
	if dirReadRec.Code != http.StatusInternalServerError {
		t.Errorf("fsReadFile on directory status = %d, want 500", dirReadRec.Code)
	}
	if strings.Contains(dirReadRec.Body.String(), skillDir) {
		t.Errorf("fsReadFile 500 leaked skillDir path: %s", dirReadRec.Body.String())
	}

	// 8. Normal delete succeeds.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/skills/demo-skill/files/scripts/run.sh", nil)
	delReq.SetPathValue("name", "demo-skill")
	delReq.SetPathValue("file", "scripts/run.sh")
	delRec := httptest.NewRecorder()
	srv.fsDeletePath(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("normal fsDeletePath status = %d, body = %s", delRec.Code, delRec.Body.String())
	}
}

func TestListModelsSSRFAndSchemeGuards(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "")
	srv := &Server{}

	t.Run("rejects non-http schemes", func(t *testing.T) {
		for _, badURL := range []string{"file:///etc/passwd", "ftp://example.com/v1", "gopher://127.0.0.1:6379"} {
			body, _ := json.Marshal(map[string]any{
				"provider": "openai",
				"base_url": badURL,
				"api_key":  "sk-test-key",
			})
			req := httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			srv.pgListModels(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("base_url %q: status = %d, want 400; body = %s", badURL, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("blocks loopback target", func(t *testing.T) {
		hit := false
		localServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hit = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[{"id":"leaked"}]}`))
		}))
		defer localServer.Close()

		body, _ := json.Marshal(map[string]any{
			"provider": "openai",
			"base_url": localServer.URL,
			"api_key":  "sk-test-key",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.pgListModels(rec, req)

		if hit {
			t.Fatalf("SSRF guard failed: loopback server was contacted")
		}
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.OK {
			t.Fatalf("expected ok=false for loopback target")
		}
		if !strings.Contains(resp.Error, "loopback/link-local") {
			t.Errorf("expected loopback/link-local block message, got %q", resp.Error)
		}
	})

	t.Run("blocks link-local metadata target", func(t *testing.T) {
		body, _ := json.Marshal(map[string]any{
			"provider": "openai",
			"base_url": "http://169.254.169.254/latest/meta-data",
			"api_key":  "sk-test-key",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.pgListModels(rec, req)

		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.OK {
			t.Fatalf("expected ok=false for metadata target")
		}
		if !strings.Contains(resp.Error, "loopback/link-local") {
			t.Errorf("expected loopback/link-local block message, got %q", resp.Error)
		}
	})

	t.Run("proxyMatchesRedacted checks host match", func(t *testing.T) {
		stored := "http://alice:secret@proxy.internal:8080"
		if !proxyMatchesRedacted("http://alice:***@proxy.internal:8080", stored) {
			t.Errorf("expected redacted proxy with same host to match")
		}
		if proxyMatchesRedacted("http://***@evil.example:8080", stored) {
			t.Errorf("expected redacted proxy with different host to be rejected")
		}
	})
}
