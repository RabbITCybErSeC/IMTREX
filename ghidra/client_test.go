package ghidra

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGhidraClientNotConfigured(t *testing.T) {
	client, err := NewClient(Config{})
	if err != nil {
		t.Fatalf("NewClient(empty): %v", err)
	}
	if client.IsConfigured() {
		t.Fatal("empty client must not be configured")
	}
	ctx := context.Background()
	if _, err := client.UploadBinary(ctx, t.TempDir(), "sample.bin"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("UploadBinary error = %v, want ErrNotConfigured", err)
	}
	if _, err := client.Analyze(ctx, "bin-1"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Analyze error = %v, want ErrNotConfigured", err)
	}
	if _, err := client.Decompile(ctx, "bin-1", "main"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Decompile error = %v, want ErrNotConfigured", err)
	}
	if _, err := client.Strings(ctx, "bin-1", 4, 10); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Strings error = %v, want ErrNotConfigured", err)
	}
	if _, err := client.Imports(ctx, "bin-1"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Imports error = %v, want ErrNotConfigured", err)
	}
	if _, err := client.Functions(ctx, "bin-1", 10); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Functions error = %v, want ErrNotConfigured", err)
	}
	if !strings.Contains(ErrNotConfigured.Error(), "Ghidra is not configured") {
		t.Fatalf("ErrNotConfigured text = %q", ErrNotConfigured.Error())
	}

	t.Setenv(BaseURLEnvironment, "")
	t.Setenv(APITokenEnvironment, "")
	envClient, err := NewClientFromEnv()
	if err != nil {
		t.Fatalf("NewClientFromEnv: %v", err)
	}
	if _, err := envClient.Analyze(ctx, "bin-1"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("env Analyze error = %v, want ErrNotConfigured", err)
	}
}

func TestGhidraClientRejectsUnsafeURLs(t *testing.T) {
	unsafeURLs := []string{
		"ftp://127.0.0.1:8080",
		"file:///etc/passwd",
		"http://user:secret@127.0.0.1:8080",
		"http://127.0.0.1:8080?token=1",
		"http://127.0.0.1:8080#fragment",
		"http://169.254.169.254/latest/meta-data",
		"http://[fe80::1]:8080",
		"http://0.0.0.0:8080",
		"http://metadata.google.internal:8080",
		"http://100.100.100.200/latest",
		"http://127.0.0.1:99999",
	}
	for _, rawURL := range unsafeURLs {
		if _, err := NewClient(Config{BaseURL: rawURL}); err == nil {
			t.Errorf("NewClient(%q) unexpectedly succeeded", rawURL)
		}
	}
	safeURLs := []string{
		"http://127.0.0.1:8080",
		"http://localhost:8080/base/",
		"http://10.0.0.5:8080",
		"https://ghidra.internal:8443",
	}
	for _, rawURL := range safeURLs {
		if _, err := NewClient(Config{BaseURL: rawURL}); err != nil {
			t.Errorf("NewClient(%q): %v", rawURL, err)
		}
	}
}

func TestGhidraClientRefusesRedirects(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer server.Close()
	client, err := NewClient(Config{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Analyze(context.Background(), "bin-1"); err == nil || !strings.Contains(err.Error(), "refuses redirects") {
		t.Fatalf("Analyze redirect error = %v, want redirect refusal", err)
	}
}

type recordedUpload struct {
	authorization string
	filename      string
	content       string
}

func TestGhidraClientUploadRejectsSymlinkEscape(t *testing.T) {
	runDirectory := t.TempDir()
	insidePath := filepath.Join(runDirectory, "inside.bin")
	if err := os.WriteFile(insidePath, []byte("ELF-inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideDirectory := t.TempDir()
	outsidePath := filepath.Join(outsideDirectory, "outside.bin")
	if err := os.WriteFile(outsidePath, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePath, filepath.Join(runDirectory, "escape.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDirectory, filepath.Join(runDirectory, "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDirectory, "large.bin"), make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}

	recorded := make(chan recordedUpload, 1)
	var requestCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != uploadPath {
			http.Error(w, "unexpected route", http.StatusNotFound)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		recorded <- recordedUpload{
			authorization: r.Header.Get("Authorization"),
			filename:      header.Filename,
			content:       string(data),
		}
		sum := sha256.Sum256(data)
		_ = json.NewEncoder(w).Encode(UploadResponse{
			BinaryID: "bin-1",
			Name:     header.Filename,
			SHA256:   hex.EncodeToString(sum[:]),
			Size:     int64(len(data)),
		})
	}))
	defer server.Close()

	client, err := NewClient(Config{
		BaseURL:        server.URL,
		APIToken:       "secret-token",
		MaxUploadBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	response, err := client.UploadBinary(ctx, runDirectory, "inside.bin")
	if err != nil {
		t.Fatalf("UploadBinary: %v", err)
	}
	if response.BinaryID != "bin-1" || response.Size != int64(len("ELF-inside")) {
		t.Fatalf("upload response = %+v", response)
	}
	upload := <-recorded
	if upload.authorization != "Bearer secret-token" {
		t.Fatalf("Authorization = %q", upload.authorization)
	}
	if upload.filename != "inside.bin" || upload.content != "ELF-inside" {
		t.Fatalf("uploaded file = %q %q", upload.filename, upload.content)
	}

	rejectedPaths := []struct {
		path    string
		message string
	}{
		{"../outside.bin", "illegal component"},
		{outsidePath, "relative"},
		{"escape.bin", "symlink"},
		{"escape-dir/outside.bin", "symlink"},
		{"missing.bin", "inspect Ghidra upload path"},
		{"large.bin", "exceeds"},
	}
	for _, testCase := range rejectedPaths {
		_, err := client.UploadBinary(ctx, runDirectory, testCase.path)
		if err == nil || !strings.Contains(err.Error(), testCase.message) {
			t.Errorf("UploadBinary(%q) error = %v, want message containing %q", testCase.path, err, testCase.message)
		}
	}
	if count := requestCount.Load(); count != 1 {
		t.Fatalf("HTTP request count = %d, want 1 (rejected uploads must not reach the sidecar)", count)
	}
}

func TestGhidraClientAnalyzePollsUntilCompleted(t *testing.T) {
	var pollCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == analyzePath:
			var request AnalyzeRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.BinaryID != "bin-1" {
				http.Error(w, "bad analyze request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(AnalysisStatus{BinaryID: "bin-1", Status: AnalysisRunning})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/binaries/bin-1/analysis":
			if pollCount.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(AnalysisStatus{BinaryID: "bin-1", Status: AnalysisQueued})
				return
			}
			_ = json.NewEncoder(w).Encode(AnalysisStatus{
				BinaryID:  "bin-1",
				Status:    AnalysisCompleted,
				Functions: 12,
				Imports:   4,
				Strings:   30,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(Config{
		BaseURL:      server.URL,
		PollInterval: time.Millisecond,
		Timeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	status, err := client.Analyze(context.Background(), "bin-1")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if status.Status != AnalysisCompleted || status.Functions != 12 || status.Imports != 4 || status.Strings != 30 {
		t.Fatalf("status = %+v", status)
	}
	if polls := pollCount.Load(); polls != 2 {
		t.Fatalf("poll count = %d, want 2", polls)
	}
}

func TestGhidraClientAnalyzeFailureReturnsError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(AnalysisStatus{
			BinaryID: "bin-bad",
			Status:   AnalysisFailed,
			Message:  "unsupported architecture",
		})
	}))
	defer server.Close()
	client, err := NewClient(Config{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.Analyze(context.Background(), "bin-bad")
	if err == nil || !strings.Contains(err.Error(), "unsupported architecture") {
		t.Fatalf("Analyze error = %v, want failure message", err)
	}
}

func TestGhidraClientDecompileStringsImportsFunctions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "expected POST", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case decompilePath:
			var request DecompileRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.BinaryID != "bin-1" || request.Function != "main" {
				http.Error(w, "bad decompile request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(DecompileResponse{
				BinaryID:  "bin-1",
				Function:  "main",
				Address:   "0x401000",
				Signature: "int main(int argc, char **argv)",
				Code:      "return 0;",
			})
		case stringsPath:
			var request StringsRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.BinaryID != "bin-1" || request.MinLength != 5 || request.Limit != 10 {
				http.Error(w, "bad strings request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(StringsResponse{BinaryID: "bin-1", Strings: []string{"https://example.test", "password"}})
		case importsPath:
			var request ImportsRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.BinaryID != "bin-1" {
				http.Error(w, "bad imports request", http.StatusBadRequest)
				return
			}
			if r.Header.Get("Authorization") != "Bearer sidecar-token" {
				http.Error(w, "missing bearer token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(ImportsResponse{BinaryID: "bin-1", Imports: []ImportEntry{{Name: "socket", Library: "libc.so.6"}}})
		case functionsPath:
			var request FunctionsRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.BinaryID != "bin-1" || request.Limit != 500 {
				http.Error(w, "bad functions request", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(FunctionsResponse{BinaryID: "bin-1", Functions: []FunctionEntry{{Name: "main", Address: "0x401000"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := NewClient(Config{BaseURL: server.URL, APIToken: "sidecar-token"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	decompiled, err := client.Decompile(ctx, "bin-1", "main")
	if err != nil {
		t.Fatalf("Decompile: %v", err)
	}
	if decompiled.Code != "return 0;" || decompiled.Address != "0x401000" {
		t.Fatalf("decompile response = %+v", decompiled)
	}
	stringsResponse, err := client.Strings(ctx, "bin-1", 5, 10)
	if err != nil {
		t.Fatalf("Strings: %v", err)
	}
	if len(stringsResponse.Strings) != 2 || stringsResponse.Strings[0] != "https://example.test" {
		t.Fatalf("strings response = %+v", stringsResponse)
	}
	importsResponse, err := client.Imports(ctx, "bin-1")
	if err != nil {
		t.Fatalf("Imports: %v", err)
	}
	if len(importsResponse.Imports) != 1 || importsResponse.Imports[0].Name != "socket" {
		t.Fatalf("imports response = %+v", importsResponse)
	}
	functionsResponse, err := client.Functions(ctx, "bin-1", 0)
	if err != nil {
		t.Fatalf("Functions: %v", err)
	}
	if len(functionsResponse.Functions) != 1 || functionsResponse.Functions[0].Name != "main" {
		t.Fatalf("functions response = %+v", functionsResponse)
	}
}

func TestGhidraClientBoundsResponseSizeAndTimeout(t *testing.T) {
	oversized := strings.Repeat("x", 4096)
	oversizedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(oversized))
	}))
	defer oversizedServer.Close()
	sizeClient, err := NewClient(Config{BaseURL: oversizedServer.URL, MaxResponseBytes: 128})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := sizeClient.Imports(context.Background(), "bin-1"); err == nil || !strings.Contains(err.Error(), "exceeds 128 bytes") {
		t.Fatalf("oversized response error = %v, want size limit", err)
	}

	slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer slowServer.Close()
	timeoutClient, err := NewClient(Config{BaseURL: slowServer.URL, Timeout: 25 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := timeoutClient.Imports(context.Background(), "bin-1"); err == nil || !strings.Contains(err.Error(), "Ghidra request failed") {
		t.Fatalf("timeout error = %v, want request failure", err)
	}
}

func TestGhidraClientReportsSidecarError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"token denied"}`))
	}))
	defer server.Close()
	client, err := NewClient(Config{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.Imports(context.Background(), "bin-1"); err == nil || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "token denied") {
		t.Fatalf("sidecar error = %v", err)
	}
}
