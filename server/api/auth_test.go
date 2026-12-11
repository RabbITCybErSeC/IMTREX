package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubAuthService struct {
	statusFn         func() (bool, error)
	checkRateLimitFn func(clientIP string) error
	initFn           func(password string) (string, error)
	loginFn          func(username string, password string) (string, error)
	changePasswordFn func(oldPassword string, newPassword string) error
}

func (stub *stubAuthService) Status() (bool, error) {
	if stub.statusFn != nil {
		return stub.statusFn()
	}
	return false, nil
}

func (stub *stubAuthService) CheckRateLimit(clientIP string) error {
	if stub.checkRateLimitFn != nil {
		return stub.checkRateLimitFn(clientIP)
	}
	return nil
}

func (stub *stubAuthService) Init(password string) (string, error) {
	if stub.initFn != nil {
		return stub.initFn(password)
	}
	return "init-token", nil
}

func (stub *stubAuthService) Login(username string, password string) (string, error) {
	if stub.loginFn != nil {
		return stub.loginFn(username, password)
	}
	return "login-token", nil
}

func (stub *stubAuthService) ChangePassword(oldPassword string, newPassword string) error {
	if stub.changePasswordFn != nil {
		return stub.changePasswordFn(oldPassword, newPassword)
	}
	return nil
}

func newTestAuthRouter(service AuthService, verifier AuthVerifier) http.Handler {
	engine := NewRouter(RouterConfig{AuthVerifier: verifier})
	NewAuthHandler(service).RegisterRoutes(engine)
	return engine
}

func TestAuthStatusHandler(t *testing.T) {
	cases := []struct {
		name            string
		statusFn        func() (bool, error)
		wantStatus      int
		wantInitialized *bool
		wantError       string
	}{
		{
			name: "initialized false",
			statusFn: func() (bool, error) {
				return false, nil
			},
			wantStatus:      http.StatusOK,
			wantInitialized: new(false),
		},
		{
			name: "initialized true",
			statusFn: func() (bool, error) {
				return true, nil
			},
			wantStatus:      http.StatusOK,
			wantInitialized: new(true),
		},
		{
			name: "data source unavailable",
			statusFn: func() (bool, error) {
				return false, &ServiceError{Kind: ErrUnavailable, Message: "Data source temporarily unavailable. Please try again later."}
			},
			wantStatus: http.StatusServiceUnavailable,
			wantError:  "Data source temporarily unavailable. Please try again later.",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router := newTestAuthRouter(&stubAuthService{statusFn: testCase.statusFn}, nil)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/auth/status", nil))

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantInitialized != nil {
				var payload struct {
					Initialized bool `json:"initialized"`
				}
				if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if payload.Initialized != *testCase.wantInitialized {
					t.Fatalf("initialized = %v, want %v", payload.Initialized, *testCase.wantInitialized)
				}
			}
			if testCase.wantError != "" {
				var errPayload map[string]string
				if err := json.Unmarshal(recorder.Body.Bytes(), &errPayload); err != nil {
					t.Fatalf("decode error: %v", err)
				}
				if errPayload["error"] != testCase.wantError {
					t.Fatalf("error = %q, want %q", errPayload["error"], testCase.wantError)
				}
			}
		})
	}
}

func TestAuthInitAndLoginHandlers(t *testing.T) {
	oversizedBody := `{"password":"` + strings.Repeat("a", int(maxAuthBodyBytes)+64) + `"}`

	cases := []struct {
		name           string
		path           string
		body           string
		remoteAddr     string
		forwardedFor   string
		service        *stubAuthService
		wantStatus     int
		wantRetryAfter string
		wantToken      string
		wantError      string
	}{
		{
			name:         "init rate limited returns 429 and ignores X-Forwarded-For",
			path:         "/api/auth/init",
			body:         `{"password":"correct-password"}`,
			remoteAddr:   "203.0.113.10:1234",
			forwardedFor: "198.51.100.1",
			service: &stubAuthService{
				checkRateLimitFn: func(clientIP string) error {
					if clientIP != "203.0.113.10" {
						t.Fatalf("clientIP = %q, want 203.0.113.10", clientIP)
					}
					return &ServiceError{
						Kind:              ErrRateLimited,
						Message:           "Too many authentication attempts. Please try again later.",
						RetryAfterSeconds: 42,
					}
				},
			},
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: "42",
			wantError:      "Too many authentication attempts. Please try again later.",
		},
		{
			name:       "init rejects body exceeding 4 KiB with 400",
			path:       "/api/auth/init",
			body:       oversizedBody,
			remoteAddr: "203.0.113.11:1234",
			service:    &stubAuthService{},
			wantStatus: http.StatusBadRequest,
			wantError:  "Password cannot be empty",
		},
		{
			name:       "init rejects malformed json with 400",
			path:       "/api/auth/init",
			body:       `{"password":`,
			remoteAddr: "203.0.113.11:1234",
			service:    &stubAuthService{},
			wantStatus: http.StatusBadRequest,
			wantError:  "Password cannot be empty",
		},
		{
			name:       "init forbidden when already initialized",
			path:       "/api/auth/init",
			body:       `{"password":"correct-password"}`,
			remoteAddr: "203.0.113.11:1234",
			service: &stubAuthService{
				initFn: func(password string) (string, error) {
					return "", &ServiceError{Kind: ErrForbidden, Message: "Password has already been set"}
				},
			},
			wantStatus: http.StatusForbidden,
			wantError:  "Password has already been set",
		},
		{
			name:       "init returns 503 when data source unavailable",
			path:       "/api/auth/init",
			body:       `{}`,
			remoteAddr: "203.0.113.11:1234",
			service: &stubAuthService{
				initFn: func(password string) (string, error) {
					return "", &ServiceError{Kind: ErrUnavailable, Message: "Data source temporarily unavailable. Please try again later."}
				},
			},
			wantStatus: http.StatusServiceUnavailable,
			wantError:  "Data source temporarily unavailable. Please try again later.",
		},
		{
			name:       "init succeeds",
			path:       "/api/auth/init",
			body:       `{"password":"correct-password"}`,
			remoteAddr: "203.0.113.11:1234",
			service: &stubAuthService{
				initFn: func(password string) (string, error) {
					if password != "correct-password" {
						t.Fatalf("password = %q, want correct-password", password)
					}
					return "jwt-init", nil
				},
			},
			wantStatus: http.StatusOK,
			wantToken:  "jwt-init",
		},
		{
			name:       "login rate limited returns 429 with Retry-After",
			path:       "/api/auth/login",
			body:       `{"username":"IMTREX","password":"secret"}`,
			remoteAddr: "203.0.113.20:5555",
			service: &stubAuthService{
				checkRateLimitFn: func(clientIP string) error {
					if clientIP != "203.0.113.20" {
						t.Fatalf("clientIP = %q, want 203.0.113.20", clientIP)
					}
					return &ServiceError{
						Kind:              ErrRateLimited,
						Message:           "Too many authentication attempts. Please try again later.",
						RetryAfterSeconds: 15,
					}
				},
			},
			wantStatus:     http.StatusTooManyRequests,
			wantRetryAfter: "15",
		},
		{
			name:       "login rejects body exceeding 4 KiB with 400",
			path:       "/api/auth/login",
			body:       oversizedBody,
			remoteAddr: "203.0.113.21:5555",
			service:    &stubAuthService{},
			wantStatus: http.StatusBadRequest,
			wantError:  "Invalid request format",
		},
		{
			name:       "login unauthorized on invalid credentials",
			path:       "/api/auth/login",
			body:       `{"username":"IMTREX","password":"wrong"}`,
			remoteAddr: "203.0.113.21:5555",
			service: &stubAuthService{
				loginFn: func(username string, password string) (string, error) {
					return "", &ServiceError{Kind: ErrUnauthorized, Message: "Incorrect username or password"}
				},
			},
			wantStatus: http.StatusUnauthorized,
			wantError:  "Incorrect username or password",
		},
		{
			name:       "login succeeds",
			path:       "/api/auth/login",
			body:       `{"username":"IMTREX","password":"correct-password"}`,
			remoteAddr: "203.0.113.21:5555",
			service: &stubAuthService{
				loginFn: func(username string, password string) (string, error) {
					if username != "IMTREX" || password != "correct-password" {
						t.Fatalf("unexpected credentials: %q / %q", username, password)
					}
					return "jwt-login", nil
				},
			},
			wantStatus: http.StatusOK,
			wantToken:  "jwt-login",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router := newTestAuthRouter(testCase.service, nil)
			req := httptest.NewRequest(http.MethodPost, testCase.path, strings.NewReader(testCase.body))
			req.RemoteAddr = testCase.remoteAddr
			if testCase.forwardedFor != "" {
				req.Header.Set("X-Forwarded-For", testCase.forwardedFor)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantRetryAfter != "" && recorder.Header().Get("Retry-After") != testCase.wantRetryAfter {
				t.Fatalf("Retry-After = %q, want %q", recorder.Header().Get("Retry-After"), testCase.wantRetryAfter)
			}
			if testCase.wantToken != "" {
				var payload map[string]string
				if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if payload["token"] != testCase.wantToken {
					t.Fatalf("token = %q, want %q", payload["token"], testCase.wantToken)
				}
			}
			if testCase.wantError != "" {
				var errPayload map[string]string
				if err := json.Unmarshal(recorder.Body.Bytes(), &errPayload); err != nil {
					t.Fatalf("decode error: %v", err)
				}
				if errPayload["error"] != testCase.wantError {
					t.Fatalf("error = %q, want %q", errPayload["error"], testCase.wantError)
				}
			}
		})
	}
}

func TestAuthChangePasswordHandler(t *testing.T) {
	oversizedBody := `{"old_password":"old","new_password":"` + strings.Repeat("b", int(maxAuthBodyBytes)+64) + `"}`
	verifier := stubAuthVerifier{validToken: "good-token"}

	cases := []struct {
		name       string
		authHeader string
		body       string
		changeFn   func(oldPassword string, newPassword string) error
		wantStatus int
		wantError  string
		wantOK     bool
	}{
		{
			name:       "missing token rejected with 401",
			body:       `{"old_password":"old","new_password":"new-password"}`,
			wantStatus: http.StatusUnauthorized,
			wantError:  "Unauthorized",
		},
		{
			name:       "oversized body rejected with 400",
			authHeader: "Bearer good-token",
			body:       oversizedBody,
			wantStatus: http.StatusBadRequest,
			wantError:  "Invalid request format",
		},
		{
			name:       "validation error returns 400",
			authHeader: "Bearer good-token",
			body:       `{"old_password":"old","new_password":"short"}`,
			changeFn: func(oldPassword string, newPassword string) error {
				return &ServiceError{Kind: ErrValidation, Message: "Password must be at least 8 characters"}
			},
			wantStatus: http.StatusBadRequest,
			wantError:  "Password must be at least 8 characters",
		},
		{
			name:       "wrong current password returns 401",
			authHeader: "Bearer good-token",
			body:       `{"old_password":"wrong","new_password":"new-password"}`,
			changeFn: func(oldPassword string, newPassword string) error {
				return &ServiceError{Kind: ErrUnauthorized, Message: "Current password is incorrect"}
			},
			wantStatus: http.StatusUnauthorized,
			wantError:  "Current password is incorrect",
		},
		{
			name:       "uninitialized password returns 403",
			authHeader: "Bearer good-token",
			body:       `{"old_password":"old","new_password":"new-password"}`,
			changeFn: func(oldPassword string, newPassword string) error {
				return &ServiceError{Kind: ErrForbidden, Message: "Password not initialized. Set a password first."}
			},
			wantStatus: http.StatusForbidden,
			wantError:  "Password not initialized. Set a password first.",
		},
		{
			name:       "save error returns 500",
			authHeader: "Bearer good-token",
			body:       `{"old_password":"old","new_password":"new-password"}`,
			changeFn: func(oldPassword string, newPassword string) error {
				return &ServiceError{Message: "Failed to save password"}
			},
			wantStatus: http.StatusInternalServerError,
			wantError:  "Failed to save password",
		},
		{
			name:       "data source unavailable returns 503",
			authHeader: "Bearer good-token",
			body:       `{"old_password":"old","new_password":"new-password"}`,
			changeFn: func(oldPassword string, newPassword string) error {
				return &ServiceError{Kind: ErrUnavailable, Message: "Data source temporarily unavailable. Please try again later."}
			},
			wantStatus: http.StatusServiceUnavailable,
			wantError:  "Data source temporarily unavailable. Please try again later.",
		},
		{
			name:       "valid password change returns 200 ok",
			authHeader: "Bearer good-token",
			body:       `{"old_password":"old-password","new_password":"new-password"}`,
			changeFn: func(oldPassword string, newPassword string) error {
				if oldPassword != "old-password" || newPassword != "new-password" {
					t.Fatalf("unexpected args: %q / %q", oldPassword, newPassword)
				}
				return nil
			},
			wantStatus: http.StatusOK,
			wantOK:     true,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router := newTestAuthRouter(&stubAuthService{changePasswordFn: testCase.changeFn}, verifier)
			req := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", strings.NewReader(testCase.body))
			if testCase.authHeader != "" {
				req.Header.Set("Authorization", testCase.authHeader)
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			if testCase.wantOK {
				var payload map[string]bool
				if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil || !payload["ok"] {
					t.Fatalf("unexpected ok response: %s", recorder.Body.String())
				}
			}
			if testCase.wantError != "" {
				var errPayload map[string]string
				if err := json.Unmarshal(recorder.Body.Bytes(), &errPayload); err != nil {
					t.Fatalf("decode error: %v", err)
				}
				if errPayload["error"] != testCase.wantError {
					t.Fatalf("error = %q, want %q", errPayload["error"], testCase.wantError)
				}
			}
		})
	}
}
