package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type stubWorkspaceService struct {
	listFn       func(ctx context.Context, relPath string) (WorkspaceListResult, error)
	readFn       func(ctx context.Context, relPath string) (WorkspaceReadResult, error)
	writeFn      func(ctx context.Context, relPath, content string) (string, error)
	mkdirFn      func(ctx context.Context, relPath string) (string, error)
	deleteFn     func(ctx context.Context, relPath string) error
	downloadFn   func(ctx context.Context, relPath string) (WorkspaceDownload, error)
	uploadFn     func(ctx context.Context, relDir string, readFiles UploadReader) (int, error)
	uploadChatFn func(ctx context.Context, scope, id string, readFiles UploadReader) ([]ChatAttachment, error)
}

func (stub *stubWorkspaceService) List(ctx context.Context, relPath string) (WorkspaceListResult, error) {
	return stub.listFn(ctx, relPath)
}

func (stub *stubWorkspaceService) Read(ctx context.Context, relPath string) (WorkspaceReadResult, error) {
	return stub.readFn(ctx, relPath)
}

func (stub *stubWorkspaceService) Write(ctx context.Context, relPath, content string) (string, error) {
	return stub.writeFn(ctx, relPath, content)
}

func (stub *stubWorkspaceService) Mkdir(ctx context.Context, relPath string) (string, error) {
	return stub.mkdirFn(ctx, relPath)
}

func (stub *stubWorkspaceService) Delete(ctx context.Context, relPath string) error {
	return stub.deleteFn(ctx, relPath)
}

func (stub *stubWorkspaceService) ResolveDownload(ctx context.Context, relPath string) (WorkspaceDownload, error) {
	return stub.downloadFn(ctx, relPath)
}

func (stub *stubWorkspaceService) Upload(ctx context.Context, relDir string, readFiles UploadReader) (int, error) {
	return stub.uploadFn(ctx, relDir, readFiles)
}

func (stub *stubWorkspaceService) UploadChat(ctx context.Context, scope, id string, readFiles UploadReader) ([]ChatAttachment, error) {
	return stub.uploadChatFn(ctx, scope, id, readFiles)
}

type workspaceAuthStub struct{}

func (workspaceAuthStub) VerifyToken(token string) bool {
	return token == "test-token"
}

func newWorkspaceTestEngine(handler *WorkspaceHandler) *gin.Engine {
	engine := NewRouter(RouterConfig{AuthVerifier: workspaceAuthStub{}})
	handler.RegisterRoutes(engine)
	return engine
}

func buildMultipartBody(t *testing.T, fieldName, filename, content string) (string, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	if fieldName != "" {
		part, err := writer.CreateFormFile(fieldName, filename)
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		if _, err := io.WriteString(part, content); err != nil {
			t.Fatalf("write form file: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	return writer.FormDataContentType(), &buf
}

func TestWorkspaceCRUDAndWriteCap(t *testing.T) {
	var gotListPath, gotReadPath, gotWritePath, gotWriteContent, gotMkdirPath, gotDeletePath string

	handler := NewWorkspaceHandler(&stubWorkspaceService{
		listFn: func(_ context.Context, relPath string) (WorkspaceListResult, error) {
			gotListPath = relPath
			return WorkspaceListResult{
				Path:    relPath,
				Entries: []WorkspaceEntry{{Name: "notes.txt", Path: "notes.txt", Size: 2}},
			}, nil
		},
		readFn: func(_ context.Context, relPath string) (WorkspaceReadResult, error) {
			gotReadPath = relPath
			if relPath == "secret" {
				return WorkspaceReadResult{}, &ServiceError{Message: "failed to read file", Cause: errors.New("/abs/secret/path")}
			}
			content := "hello"
			return WorkspaceReadResult{Path: relPath, Size: 5, Binary: false, Content: &content}, nil
		},
		writeFn: func(_ context.Context, relPath, content string) (string, error) {
			gotWritePath = relPath
			gotWriteContent = content
			return relPath, nil
		},
		mkdirFn: func(_ context.Context, relPath string) (string, error) {
			gotMkdirPath = relPath
			return relPath, nil
		},
		deleteFn: func(_ context.Context, relPath string) error {
			gotDeletePath = relPath
			if relPath == "missing" {
				return &ServiceError{Kind: ErrNotFound, Message: "the path does not exist"}
			}
			return nil
		},
	})
	handler.maxWriteBytes = 64
	engine := newWorkspaceTestEngine(handler)

	cases := []struct {
		name           string
		method         string
		target         string
		body           string
		wantStatus     int
		wantContain    string
		wantNotContain string
	}{
		{
			name:        "list directory",
			method:      http.MethodGet,
			target:      "/api/workspace/list?path=docs",
			wantStatus:  http.StatusOK,
			wantContain: `"notes.txt"`,
		},
		{
			name:        "read text file",
			method:      http.MethodGet,
			target:      "/api/workspace/read?path=notes.txt",
			wantStatus:  http.StatusOK,
			wantContain: `"content":"hello"`,
		},
		{
			name:           "read 500 redacts cause",
			method:         http.MethodGet,
			target:         "/api/workspace/read?path=secret",
			wantStatus:     http.StatusInternalServerError,
			wantContain:    `"failed to read file"`,
			wantNotContain: "/abs/secret/path",
		},
		{
			name:        "write file",
			method:      http.MethodPost,
			target:      "/api/workspace/write",
			body:        `{"path":"out.txt","content":"abc"}`,
			wantStatus:  http.StatusOK,
			wantContain: `"path":"out.txt"`,
		},
		{
			name:       "write oversized body returns 413",
			method:     http.MethodPost,
			target:     "/api/workspace/write",
			body:       `{"path":"out.txt","content":"` + strings.Repeat("a", 128) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:        "mkdir",
			method:      http.MethodPost,
			target:      "/api/workspace/mkdir",
			body:        `{"path":"reports"}`,
			wantStatus:  http.StatusOK,
			wantContain: `"path":"reports"`,
		},
		{
			name:        "delete missing returns 404",
			method:      http.MethodDelete,
			target:      "/api/workspace/delete?path=missing",
			wantStatus:  http.StatusNotFound,
			wantContain: `"the path does not exist"`,
		},
		{
			name:        "delete existing",
			method:      http.MethodDelete,
			target:      "/api/workspace/delete?path=old.txt",
			wantStatus:  http.StatusOK,
			wantContain: `"ok":true`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var bodyReader io.Reader
			if testCase.body != "" {
				bodyReader = strings.NewReader(testCase.body)
			}
			req := httptest.NewRequest(testCase.method, testCase.target, bodyReader)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if testCase.wantContain != "" && !strings.Contains(rec.Body.String(), testCase.wantContain) {
				t.Fatalf("body = %s, want contain %s", rec.Body.String(), testCase.wantContain)
			}
			if testCase.wantNotContain != "" && strings.Contains(rec.Body.String(), testCase.wantNotContain) {
				t.Fatalf("body leaked %q: %s", testCase.wantNotContain, rec.Body.String())
			}
		})
	}

	if gotListPath != "docs" || gotReadPath != "secret" || gotWritePath != "out.txt" || gotWriteContent != "abc" || gotMkdirPath != "reports" || gotDeletePath != "old.txt" {
		t.Fatalf("unexpected service arguments: list=%q read=%q write=(%q,%q) mkdir=%q delete=%q",
			gotListPath, gotReadPath, gotWritePath, gotWriteContent, gotMkdirPath, gotDeletePath)
	}
}

func TestWorkspaceDownloadHeadersAndStreaming(t *testing.T) {
	tempDir := t.TempDir()
	samplePath := filepath.Join(tempDir, `report "q1".txt`)
	if err := os.WriteFile(samplePath, []byte("report-bytes"), 0o644); err != nil {
		t.Fatalf("write sample file: %v", err)
	}

	handler := NewWorkspaceHandler(&stubWorkspaceService{
		downloadFn: func(_ context.Context, relPath string) (WorkspaceDownload, error) {
			if relPath == "missing.txt" {
				return WorkspaceDownload{}, &ServiceError{Kind: ErrNotFound, Message: "the file does not exist"}
			}
			return WorkspaceDownload{
				AbsPath:  samplePath,
				Filename: `report "q1".txt`,
			}, nil
		},
	})
	engine := newWorkspaceTestEngine(handler)

	cases := []struct {
		name            string
		path            string
		wantStatus      int
		wantDisposition string
		wantBody        string
	}{
		{
			name:            "valid download sets sanitized attachment header and streams bytes",
			path:            "/api/workspace/download?path=report.txt",
			wantStatus:      http.StatusOK,
			wantDisposition: `attachment; filename="report q1.txt"; filename*=UTF-8''report%20%22q1%22.txt`,
			wantBody:        "report-bytes",
		},
		{
			name:       "missing download returns 404",
			path:       "/api/workspace/download?path=missing.txt",
			wantStatus: http.StatusNotFound,
			wantBody:   `"the file does not exist"`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if testCase.wantDisposition != "" && rec.Header().Get("Content-Disposition") != testCase.wantDisposition {
				t.Fatalf("Content-Disposition = %q, want %q", rec.Header().Get("Content-Disposition"), testCase.wantDisposition)
			}
			if !strings.Contains(rec.Body.String(), testCase.wantBody) {
				t.Fatalf("body = %q, want %q", rec.Body.String(), testCase.wantBody)
			}
		})
	}
}

func TestWorkspaceUploadCapsAndValidation(t *testing.T) {
	if MaxWorkspaceUploadBytes != 512<<20 {
		t.Fatalf("MaxWorkspaceUploadBytes = %d, want %d", MaxWorkspaceUploadBytes, 512<<20)
	}

	handler := NewWorkspaceHandler(&stubWorkspaceService{
		uploadFn: func(_ context.Context, relDir string, readFiles UploadReader) (int, error) {
			if relDir == "bad" {
				return 0, &ServiceError{Kind: ErrValidation, Message: "illegal path"}
			}
			files, err := readFiles()
			if err != nil {
				return 0, err
			}
			return len(files), nil
		},
	})
	handler.maxUploadBytes = 256
	engine := newWorkspaceTestEngine(handler)

	cases := []struct {
		name       string
		target     string
		fieldName  string
		filename   string
		content    string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "valid upload",
			target:     "/api/workspace/upload?path=docs",
			fieldName:  "file",
			filename:   "hello.txt",
			content:    "hello",
			wantStatus: http.StatusOK,
			wantBody:   `"uploaded":1`,
		},
		{
			name:       "missing file form field rejected",
			target:     "/api/workspace/upload?path=docs",
			fieldName:  "other",
			filename:   "hello.txt",
			content:    "hello",
			wantStatus: http.StatusBadRequest,
			wantBody:   `"the uploaded file is missing (form field file)"`,
		},
		{
			name:       "oversized upload exceeds configured cap",
			target:     "/api/workspace/upload?path=docs",
			fieldName:  "file",
			filename:   "big.bin",
			content:    strings.Repeat("x", 512),
			wantStatus: http.StatusBadRequest,
			wantBody:   "exceeds the size limit",
		},
		{
			name:       "bad path rejected before reading multipart",
			target:     "/api/workspace/upload?path=bad",
			wantStatus: http.StatusBadRequest,
			wantBody:   `"illegal path"`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var req *http.Request
			if testCase.fieldName != "" {
				contentType, body := buildMultipartBody(t, testCase.fieldName, testCase.filename, testCase.content)
				req = httptest.NewRequest(http.MethodPost, testCase.target, body)
				req.Header.Set("Content-Type", contentType)
			} else {
				req = httptest.NewRequest(http.MethodPost, testCase.target, nil)
			}
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), testCase.wantBody) {
				t.Fatalf("body = %s, want contain %s", rec.Body.String(), testCase.wantBody)
			}
		})
	}
}

func TestChatUploadScopesAndCaps(t *testing.T) {
	if MaxChatUploadBytes != 128<<20 {
		t.Fatalf("MaxChatUploadBytes = %d, want %d", MaxChatUploadBytes, 128<<20)
	}

	handler := NewWorkspaceHandler(&stubWorkspaceService{
		uploadChatFn: func(_ context.Context, scope, id string, readFiles UploadReader) ([]ChatAttachment, error) {
			if scope == "task" && id == "deleting" {
				return nil, &ServiceError{Kind: ErrConflict, Message: "the task is being deleted, so an attachment cannot be uploaded"}
			}
			files, err := readFiles()
			if err != nil {
				return nil, err
			}
			attachments := make([]ChatAttachment, 0, len(files))
			for _, file := range files {
				attachment := ChatAttachment{
					Name: file.Filename,
					Path: "uploads/" + file.Filename,
					Size: file.Size,
				}
				if scope == "staging" {
					attachment.Abs = "/work/drafts/" + id + "/uploads/" + file.Filename
				}
				attachments = append(attachments, attachment)
			}
			return attachments, nil
		},
	})
	handler.maxChatUploadBytes = 256
	engine := newWorkspaceTestEngine(handler)

	cases := []struct {
		name       string
		target     string
		fieldName  string
		filename   string
		content    string
		wantStatus int
		wantAbs    bool
		wantBody   string
	}{
		{
			name:       "task scope omits abs",
			target:     "/api/chat/upload?scope=task&id=7",
			fieldName:  "file",
			filename:   "note.txt",
			content:    "hi",
			wantStatus: http.StatusOK,
			wantAbs:    false,
		},
		{
			name:       "session scope omits abs",
			target:     "/api/chat/upload?scope=session&id=s1",
			fieldName:  "file",
			filename:   "note.txt",
			content:    "hi",
			wantStatus: http.StatusOK,
			wantAbs:    false,
		},
		{
			name:       "staging scope includes abs",
			target:     "/api/chat/upload?scope=staging&id=draft1",
			fieldName:  "file",
			filename:   "note.txt",
			content:    "hi",
			wantStatus: http.StatusOK,
			wantAbs:    true,
		},
		{
			name:       "delete barrier returns 409 before multipart parse",
			target:     "/api/chat/upload?scope=task&id=deleting",
			wantStatus: http.StatusConflict,
			wantBody:   "being deleted",
		},
		{
			name:       "oversized chat upload rejected",
			target:     "/api/chat/upload?scope=session&id=s1",
			fieldName:  "file",
			filename:   "big.bin",
			content:    strings.Repeat("x", 512),
			wantStatus: http.StatusBadRequest,
			wantBody:   "exceeds the size limit",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var req *http.Request
			if testCase.fieldName != "" {
				contentType, body := buildMultipartBody(t, testCase.fieldName, testCase.filename, testCase.content)
				req = httptest.NewRequest(http.MethodPost, testCase.target, body)
				req.Header.Set("Content-Type", contentType)
			} else {
				req = httptest.NewRequest(http.MethodPost, testCase.target, nil)
			}
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if testCase.wantBody != "" {
				if !strings.Contains(rec.Body.String(), testCase.wantBody) {
					t.Fatalf("body = %s, want contain %s", rec.Body.String(), testCase.wantBody)
				}
				return
			}

			var payload struct {
				Attachments []map[string]any `json:"attachments"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode attachments: %v", err)
			}
			if len(payload.Attachments) != 1 {
				t.Fatalf("attachments count = %d, want 1", len(payload.Attachments))
			}
			_, hasAbs := payload.Attachments[0]["abs"]
			if hasAbs != testCase.wantAbs {
				t.Fatalf("has abs = %v, want %v; payload=%s", hasAbs, testCase.wantAbs, rec.Body.String())
			}
		})
	}
}
