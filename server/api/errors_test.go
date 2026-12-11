package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.ReleaseMode)
}

func TestWriteErrorMapsSentinelsAndRedacts5xx(t *testing.T) {
	cases := []struct {
		name           string
		err            error
		wantStatus     int
		wantError      string
		wantNotContain string
		wantRetryAfter string
	}{
		{
			name:       "validation sentinel",
			err:        &ServiceError{Kind: ErrValidation, Message: "invalid id"},
			wantStatus: http.StatusBadRequest,
			wantError:  "invalid id",
		},
		{
			name:       "wrapped unauthorized sentinel",
			err:        fmt.Errorf("missing credentials: %w", ErrUnauthorized),
			wantStatus: http.StatusUnauthorized,
			wantError:  "missing credentials: unauthorized",
		},
		{
			name:       "forbidden",
			err:        &ServiceError{Kind: ErrForbidden, Message: "already set"},
			wantStatus: http.StatusForbidden,
			wantError:  "already set",
		},
		{
			name:       "not found",
			err:        &ServiceError{Kind: ErrNotFound, Message: "task not found"},
			wantStatus: http.StatusNotFound,
			wantError:  "task not found",
		},
		{
			name:       "conflict",
			err:        &ServiceError{Kind: ErrConflict, Message: "task is deleting"},
			wantStatus: http.StatusConflict,
			wantError:  "task is deleting",
		},
		{
			name:       "too large",
			err:        &ServiceError{Kind: ErrTooLarge, Message: "the request body is too large"},
			wantStatus: http.StatusRequestEntityTooLarge,
			wantError:  "the request body is too large",
		},
		{
			name:       "unprocessable",
			err:        &ServiceError{Kind: ErrUnprocessable, Message: "cannot bind"},
			wantStatus: http.StatusUnprocessableEntity,
			wantError:  "cannot bind",
		},
		{
			name:           "rate limited sets retry-after",
			err:            &ServiceError{Kind: ErrRateLimited, Message: "slow down", RetryAfterSeconds: 42},
			wantStatus:     http.StatusTooManyRequests,
			wantError:      "slow down",
			wantRetryAfter: "42",
		},
		{
			name:           "untyped internal error redacts raw cause",
			err:            errors.New("pq: password authentication failed for user postgres"),
			wantStatus:     http.StatusInternalServerError,
			wantError:      "internal server error",
			wantNotContain: "postgres",
		},
		{
			name:           "unavailable with cause redacts cause and keeps safe message",
			err:            &ServiceError{Kind: ErrUnavailable, Message: "Data source temporarily unavailable.", Cause: errors.New("dial tcp 10.0.0.5:5432")},
			wantStatus:     http.StatusServiceUnavailable,
			wantError:      "Data source temporarily unavailable.",
			wantNotContain: "5432",
		},
		{
			name:           "upstream error without explicit message redacts cause",
			err:            fmt.Errorf("dial upstream 192.168.1.1: %w", ErrUpstream),
			wantStatus:     http.StatusBadGateway,
			wantError:      "upstream service error",
			wantNotContain: "192.168.1.1",
		},
	}

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			logBuf.Reset()
			recorder := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(recorder)
			ginCtx.Request = httptest.NewRequest(http.MethodPost, "/api/test", nil)

			WriteError(ginCtx, testCase.err)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			var payload map[string]string
			if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode error JSON: %v", err)
			}
			if payload["error"] != testCase.wantError {
				t.Fatalf("error = %q, want %q", payload["error"], testCase.wantError)
			}
			if testCase.wantNotContain != "" && strings.Contains(recorder.Body.String(), testCase.wantNotContain) {
				t.Fatalf("response leaked %q: %s", testCase.wantNotContain, recorder.Body.String())
			}
			if testCase.wantRetryAfter != "" && recorder.Header().Get("Retry-After") != testCase.wantRetryAfter {
				t.Fatalf("Retry-After = %q, want %q", recorder.Header().Get("Retry-After"), testCase.wantRetryAfter)
			}
			if testCase.wantStatus >= 500 && logBuf.Len() == 0 {
				t.Fatalf("expected 5xx error to be logged server-side")
			}
		})
	}
}

func TestServiceErrorUnwrapSupportsIsAndAs(t *testing.T) {
	cause := errors.New("disk full")
	err := fmt.Errorf("wrap: %w", &ServiceError{
		Kind:    ErrConflict,
		Message: "conflict occurred",
		Cause:   cause,
	})

	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected errors.Is(err, ErrConflict) to be true")
	}
	if !errors.Is(err, cause) {
		t.Fatalf("expected errors.Is(err, cause) to be true")
	}
	var serviceErr *ServiceError
	if !errors.As(err, &serviceErr) || serviceErr.Message != "conflict occurred" {
		t.Fatalf("expected errors.As to extract ServiceError")
	}
}

func TestBindJSON(t *testing.T) {
	type sampleRequest struct {
		Name string `json:"name"`
	}

	cases := []struct {
		name     string
		body     string
		maxBytes int64
		wantErr  error
		wantName string
	}{
		{
			name:     "valid json",
			body:     `{"name":"alpha"}`,
			maxBytes: 1024,
			wantName: "alpha",
		},
		{
			name:     "empty body returns validation error",
			body:     "",
			maxBytes: 1024,
			wantErr:  ErrValidation,
		},
		{
			name:     "trailing json value rejected",
			body:     `{"name":"alpha"}{"name":"beta"}`,
			maxBytes: 1024,
			wantErr:  ErrValidation,
		},
		{
			name:     "oversized body returns ErrTooLarge",
			body:     `{"name":"` + strings.Repeat("x", 128) + `"}`,
			maxBytes: 32,
			wantErr:  ErrTooLarge,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(recorder)
			ginCtx.Request = httptest.NewRequest(http.MethodPost, "/api/test", strings.NewReader(testCase.body))

			var req sampleRequest
			err := BindJSON(ginCtx, testCase.maxBytes, &req)
			if testCase.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if req.Name != testCase.wantName {
					t.Fatalf("Name = %q, want %q", req.Name, testCase.wantName)
				}
				return
			}
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("err = %v, want errors.Is(_, %v)", err, testCase.wantErr)
			}
		})
	}
}
