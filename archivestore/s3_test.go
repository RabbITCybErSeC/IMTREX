package archivestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type mockS3Object struct {
	body []byte
	etag string
}

type mockS3Server struct {
	mu          sync.Mutex
	objects     map[string]mockS3Object
	authHeaders []string
	server      *httptest.Server
}

func newMockS3Server(t *testing.T) *mockS3Server {
	t.Helper()
	mock := &mockS3Server{objects: map[string]mockS3Object{}}
	mock.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if auth := request.Header.Get("Authorization"); !strings.HasPrefix(auth, s3Algorithm+" ") {
			http.Error(writer, "missing SigV4 authorization", http.StatusForbidden)
			return
		}
		payloadHash := request.Header.Get("X-Amz-Content-Sha256")
		if payloadHash == "" {
			http.Error(writer, "missing payload hash", http.StatusBadRequest)
			return
		}
		switch request.Method {
		case http.MethodPut:
			body, err := io.ReadAll(request.Body)
			if err != nil {
				http.Error(writer, err.Error(), http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256(body)
			if hex.EncodeToString(digest[:]) != payloadHash {
				http.Error(writer, "payload hash mismatch", http.StatusBadRequest)
				return
			}
			mock.mu.Lock()
			mock.objects[request.URL.Path] = mockS3Object{body: body, etag: `"mock-etag"`}
			mock.authHeaders = append(mock.authHeaders, request.Header.Get("Authorization"))
			mock.mu.Unlock()
			writer.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mock.mu.Lock()
			object, ok := mock.objects[request.URL.Path]
			mock.authHeaders = append(mock.authHeaders, request.Header.Get("Authorization"))
			mock.mu.Unlock()
			if !ok {
				http.Error(writer, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
				return
			}
			writer.Header().Set("Content-Length", strconv.Itoa(len(object.body)))
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(object.body)
		case http.MethodHead:
			mock.mu.Lock()
			object, ok := mock.objects[request.URL.Path]
			mock.authHeaders = append(mock.authHeaders, request.Header.Get("Authorization"))
			mock.mu.Unlock()
			if !ok {
				writer.WriteHeader(http.StatusNotFound)
				return
			}
			writer.Header().Set("Content-Length", strconv.Itoa(len(object.body)))
			writer.Header().Set("ETag", object.etag)
			writer.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			mock.mu.Lock()
			delete(mock.objects, request.URL.Path)
			mock.authHeaders = append(mock.authHeaders, request.Header.Get("Authorization"))
			mock.mu.Unlock()
			writer.WriteHeader(http.StatusNoContent)
		default:
			http.Error(writer, "unsupported method", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(mock.server.Close)
	return mock
}

func (mock *mockS3Server) storedBody(path string) ([]byte, bool) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	object, ok := mock.objects[path]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), object.body...), true
}

func (mock *mockS3Server) replaceBody(path string, body []byte) {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	object := mock.objects[path]
	object.body = append([]byte(nil), body...)
	mock.objects[path] = object
}

func (mock *mockS3Server) objectCount() int {
	mock.mu.Lock()
	defer mock.mu.Unlock()
	return len(mock.objects)
}

func testS3Config(mock *mockS3Server) S3Config {
	return S3Config{
		Endpoint:  mock.server.URL,
		Region:    "us-east-1",
		Bucket:    "test-bucket",
		Prefix:    "archives",
		AccessKey: "test-access",
		SecretKey: "test-secret",
	}
}

func TestS3PutGetEncryptedRoundTrip(t *testing.T) {
	t.Setenv("IMTREX_SECRET_KEY", "archive-test-secret")
	mock := newMockS3Server(t)
	store, err := NewS3Store(testS3Config(mock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key := "task-42-7.tar.zst"
	plaintext := bytes.Repeat([]byte("marker-archive-plaintext-block;"), 5000)
	if err := store.Put(ctx, key, bytes.NewReader(plaintext), int64(len(plaintext))); err != nil {
		t.Fatalf("Put: %v", err)
	}
	objectPath := "/test-bucket/archives/" + key
	stored, ok := mock.storedBody(objectPath)
	if !ok {
		t.Fatalf("object not stored at %s", objectPath)
	}
	if bytes.Equal(stored, plaintext) {
		t.Fatal("stored object equals plaintext; archive was not encrypted")
	}
	if bytes.Contains(stored, []byte("marker-archive-plaintext-block")) {
		t.Fatal("stored object contains plaintext bytes")
	}
	if len(stored) <= len(plaintext) {
		t.Fatalf("encrypted object length %d is not larger than plaintext %d", len(stored), len(plaintext))
	}
	exists, err := store.Exists(ctx, key)
	if err != nil || !exists {
		t.Fatalf("Exists = %v, %v; want true, nil", exists, err)
	}
	meta, err := store.Head(ctx, key)
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	if meta.Key != key || meta.Size != int64(len(stored)) || meta.ETag != "mock-etag" {
		t.Fatalf("Head meta = %+v", meta)
	}
	reader, err := store.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	decrypted, err := io.ReadAll(reader)
	closeErr := reader.Close()
	if err := errors.Join(err, closeErr); err != nil {
		t.Fatalf("read decrypted payload: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted payload mismatch: got %d bytes, want %d", len(decrypted), len(plaintext))
	}
	mock.mu.Lock()
	authHeaders := append([]string(nil), mock.authHeaders...)
	mock.mu.Unlock()
	if len(authHeaders) == 0 {
		t.Fatal("no signed requests observed")
	}
	for _, header := range authHeaders {
		if !strings.HasPrefix(header, "AWS4-HMAC-SHA256 Credential=test-access/") || !strings.Contains(header, "SignedHeaders=host;x-amz-content-sha256;x-amz-date") {
			t.Fatalf("unexpected Authorization header %q", header)
		}
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if mock.objectCount() != 0 {
		t.Fatal("object still present after Delete")
	}
	exists, err = store.Exists(ctx, key)
	if err != nil || exists {
		t.Fatalf("Exists after delete = %v, %v; want false, nil", exists, err)
	}
	if _, err := store.Get(ctx, key); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("Get after delete error = %v, want ErrObjectNotFound", err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("idempotent Delete: %v", err)
	}
}

func TestS3EmptyPayloadRoundTrip(t *testing.T) {
	t.Setenv("IMTREX_SECRET_KEY", "empty-archive-secret")
	mock := newMockS3Server(t)
	store, err := NewS3Store(testS3Config(mock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.Put(ctx, "empty.tar.zst", bytes.NewReader(nil), 0); err != nil {
		t.Fatalf("Put empty: %v", err)
	}
	reader, err := store.Get(ctx, "empty.tar.zst")
	if err != nil {
		t.Fatalf("Get empty: %v", err)
	}
	body, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if err := errors.Join(readErr, closeErr); err != nil || len(body) != 0 {
		t.Fatalf("empty round trip body=%q err=%v", body, err)
	}
}

func TestS3TamperedBytesFailClosed(t *testing.T) {
	t.Setenv("IMTREX_SECRET_KEY", "tamper-test-secret")
	mock := newMockS3Server(t)
	store, err := NewS3Store(testS3Config(mock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	key := "task-1-1.tar.zst"
	plaintext := []byte("archive payload that must stay authenticated")
	if err := store.Put(ctx, key, bytes.NewReader(plaintext), int64(len(plaintext))); err != nil {
		t.Fatalf("Put: %v", err)
	}
	objectPath := "/test-bucket/archives/" + key
	stored, ok := mock.storedBody(objectPath)
	if !ok {
		t.Fatal("object missing")
	}
	tampered := append([]byte(nil), stored...)
	tampered[len(tampered)-1] ^= 0xff
	mock.replaceBody(objectPath, tampered)
	reader, err := store.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get only reads the header before decrypting: %v", err)
	}
	_, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if readErr == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
	headerTampered := append([]byte(nil), stored...)
	headerTampered[0] ^= 0xff
	mock.replaceBody(objectPath, headerTampered)
	if _, err := store.Get(ctx, key); err == nil {
		t.Fatal("tampered archive header was accepted")
	}
	truncated := stored[:len(stored)-3]
	mock.replaceBody(objectPath, truncated)
	reader, err = store.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get truncated: %v", err)
	}
	_, readErr = io.ReadAll(reader)
	_ = reader.Close()
	if readErr == nil {
		t.Fatal("truncated ciphertext was accepted")
	}
}

func TestS3WrongKeyFailsClosed(t *testing.T) {
	t.Setenv("IMTREX_SECRET_KEY", "first-archive-secret")
	mock := newMockS3Server(t)
	writer, err := NewS3Store(testS3Config(mock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	plaintext := []byte("secret workspace archive bytes")
	if err := writer.Put(ctx, "task-2-3.tar.zst", bytes.NewReader(plaintext), int64(len(plaintext))); err != nil {
		t.Fatalf("Put: %v", err)
	}
	t.Setenv("IMTREX_SECRET_KEY", "different-archive-secret")
	readerStore, err := NewS3Store(testS3Config(mock))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := readerStore.Get(ctx, "task-2-3.tar.zst")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if readErr == nil {
		t.Fatal("archive decrypted with the wrong key")
	}
}

func TestS3ConfigAndSizeValidation(t *testing.T) {
	t.Setenv("IMTREX_SECRET_KEY", "")
	if _, err := NewS3Store(S3Config{}); err == nil {
		t.Fatal("empty bucket was accepted")
	}
	t.Setenv("IMTREX_SECRET_KEY", "validation-secret")
	mock := newMockS3Server(t)
	if _, err := NewS3Store(S3Config{Bucket: "b", Region: "us-east-1", AccessKey: "a"}); err == nil {
		t.Fatal("missing secret key was accepted")
	}
	store, err := NewS3Store(testS3Config(mock))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put(context.Background(), "task-3-4.tar.zst", bytes.NewReader([]byte("short")), 100); err == nil {
		t.Fatal("payload shorter than declared size was accepted")
	}
	if err := store.Put(context.Background(), "task-3-4.tar.zst", bytes.NewReader([]byte("longer payload")), 2); err == nil {
		t.Fatal("payload longer than declared size was accepted")
	}
	if mock.objectCount() != 0 {
		t.Fatal("failed Put uploaded an object")
	}
}
