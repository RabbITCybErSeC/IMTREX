package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func TestAuthRateLimitReturns429WithRetryAfter(t *testing.T) {
	defaultAuthLimiter.reset()
	t.Cleanup(defaultAuthLimiter.reset)

	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	handler := srv.Handler()

	cases := []struct {
		name     string
		path     string
		clientIP string
	}{
		{name: "login", path: "/api/auth/login", clientIP: "203.0.113.10"},
		{name: "init", path: "/api/auth/init", clientIP: "203.0.113.11"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			for attempt := 0; attempt < authRateLimit; attempt++ {
				request := httptest.NewRequest(http.MethodPost, testCase.path, strings.NewReader(`{}`))
				request.RemoteAddr = testCase.clientIP + ":" + strconv.Itoa(10000+attempt)
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, request)
				if recorder.Code == http.StatusTooManyRequests {
					t.Fatalf("attempt %d unexpectedly rate-limited", attempt+1)
				}
			}

			blocked := httptest.NewRequest(http.MethodPost, testCase.path, strings.NewReader(`{}`))
			blocked.RemoteAddr = testCase.clientIP + ":19999"
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, blocked)

			if recorder.Code != http.StatusTooManyRequests {
				t.Fatalf("status = %d, want 429; body=%s", recorder.Code, recorder.Body.String())
			}
			retryAfter, err := strconv.Atoi(recorder.Header().Get("Retry-After"))
			if err != nil || retryAfter < 1 {
				t.Fatalf("Retry-After = %q, want positive integer seconds", recorder.Header().Get("Retry-After"))
			}

			otherClient := httptest.NewRequest(http.MethodPost, testCase.path, strings.NewReader(`{}`))
			otherClient.RemoteAddr = "203.0.113.99:4000"
			otherRecorder := httptest.NewRecorder()
			handler.ServeHTTP(otherRecorder, otherClient)
			if otherRecorder.Code == http.StatusTooManyRequests {
				t.Fatalf("different client IP was unexpectedly rate-limited")
			}
		})
	}
}

func TestAuthRateLimiterBoundsKeyCount(t *testing.T) {
	limiter := newAuthRateLimiter(2, time.Minute, 3)
	now := time.Now()
	for index := 0; index < 10; index++ {
		clientIP := "198.51.100." + strconv.Itoa(index+1)
		allowed, _ := limiter.allow(clientIP, now.Add(time.Duration(index)*time.Second))
		if !allowed {
			t.Fatalf("first attempt for %s was unexpectedly denied", clientIP)
		}
	}
	if len(limiter.attempts) > 3 {
		t.Fatalf("tracked keys = %d, want <= 3", len(limiter.attempts))
	}
}

func TestAuthQueryTokenRestrictedToSSERoutes(t *testing.T) {
	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	token, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	gin.SetMode(gin.ReleaseMode)
	protected := gin.New()
	protected.Use(api.RequireAuth(srv))
	protected.Any("/*path", func(ginCtx *gin.Context) {
		ginCtx.Status(http.StatusOK)
	})

	cases := []struct {
		name       string
		path       string
		authHeader string
		cookieVal  string
		queryToken string
		wantStatus int
	}{
		{name: "logs SSE rejects query token", path: "/api/logs/stream", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "update SSE rejects query token", path: "/api/update/stream", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "activity SSE rejects query token", path: "/api/exploration/activity/stream", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "side-questions SSE rejects query token", path: "/api/side-questions/req-123/events", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "logs SSE accepts bearer header", path: "/api/logs/stream", authHeader: "Bearer " + token, wantStatus: http.StatusOK},
		{name: "REST tasks rejects query token", path: "/api/tasks", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "side-questions missing id rejects query token", path: "/api/side-questions/events", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "side-questions nested path rejects query token", path: "/api/side-questions/a/b/events", queryToken: token, wantStatus: http.StatusUnauthorized},
		{name: "REST tasks accepts bearer header", path: "/api/tasks", authHeader: "Bearer " + token, wantStatus: http.StatusOK},
		{name: "REST tasks accepts cookie", path: "/api/tasks", cookieVal: token, wantStatus: http.StatusOK},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			target := testCase.path
			if testCase.queryToken != "" {
				target += "?token=" + testCase.queryToken
			}
			request := httptest.NewRequest(http.MethodGet, target, nil)
			if testCase.authHeader != "" {
				request.Header.Set("Authorization", testCase.authHeader)
			}
			if testCase.cookieVal != "" {
				request.AddCookie(&http.Cookie{Name: "imtrex_token", Value: testCase.cookieVal})
			}
			recorder := httptest.NewRecorder()
			protected.ServeHTTP(recorder, request)
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
		})
	}
}

func TestAuthTokenVersionRevokesOldTokens(t *testing.T) {
	srv := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	t.Cleanup(func() { defaultTokenVersions.delete(srv) })

	gin.SetMode(gin.ReleaseMode)
	protected := gin.New()
	protected.Use(api.RequireAuth(srv))
	protected.Any("/*path", func(ginCtx *gin.Context) {
		ginCtx.Status(http.StatusOK)
	})

	tokenV0, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatalf("sign v0 jwt: %v", err)
	}
	tokenV1, err := signJWTForVersion(srv.jwtKey, 1)
	if err != nil {
		t.Fatalf("sign v1 jwt: %v", err)
	}
	badVersionToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		ID:        "not-a-number",
		Subject:   "IMTREX",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(srv.jwtKey)
	if err != nil {
		t.Fatalf("sign malformed jti jwt: %v", err)
	}

	assertStatus := func(token string, wantStatus int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		recorder := httptest.NewRecorder()
		protected.ServeHTTP(recorder, request)
		if recorder.Code != wantStatus {
			t.Fatalf("status = %d, want %d; body=%s", recorder.Code, wantStatus, recorder.Body.String())
		}
	}

	assertStatus(tokenV0, http.StatusOK)
	assertStatus(tokenV1, http.StatusUnauthorized)
	assertStatus(badVersionToken, http.StatusUnauthorized)

	// Simulate password change incrementing auth.token_version from 0 to 1.
	defaultTokenVersions.set(srv, 1)

	assertStatus(tokenV0, http.StatusUnauthorized)
	assertStatus(tokenV1, http.StatusOK)
}
