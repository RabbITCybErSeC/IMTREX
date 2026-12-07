package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// SecurityHeaders attaches baseline response hardening headers globally and
// sets Cache-Control: no-store on /api/* paths unless overridden by SSE.
func SecurityHeaders() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		ginCtx.Header("X-Content-Type-Options", "nosniff")
		ginCtx.Header("X-Frame-Options", "DENY")
		ginCtx.Header("Referrer-Policy", "no-referrer")
		if ginCtx.Request != nil && strings.HasPrefix(ginCtx.Request.URL.Path, "/api/") {
			ginCtx.Header("Cache-Control", "no-store")
		}
		ginCtx.Next()
	}
}

// CORSMiddleware enforces the allowed-origin policy and answers OPTIONS
// preflight requests with 204 No Content before authentication runs.
func CORSMiddleware(isAllowedOrigin func(origin string) bool) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		if applyCORS(ginCtx, isAllowedOrigin) {
			return
		}
		ginCtx.Next()
	}
}

// RequireAuth validates JWT tokens on every API route outside the public
// allowlist, restricting ?token= query authentication to SSE routes only.
func RequireAuth(authVerifier AuthVerifier) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		if !authorizeAPIRequest(ginCtx, authVerifier) {
			return
		}
		ginCtx.Next()
	}
}

// APIPrefixMiddleware applies CORS and JWT authentication at the engine level
// for all /api/* paths so unauthenticated misses return 401 before NoRoute.
func APIPrefixMiddleware(isAllowedOrigin func(origin string) bool, authVerifier AuthVerifier) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		if ginCtx.Request == nil || !strings.HasPrefix(ginCtx.Request.URL.Path, "/api/") {
			ginCtx.Next()
			return
		}
		if applyCORS(ginCtx, isAllowedOrigin) {
			return
		}
		if !authorizeAPIRequest(ginCtx, authVerifier) {
			return
		}
		ginCtx.Next()
	}
}

// IsPublicAPIRoute reports whether path is exempt from JWT enforcement.
func IsPublicAPIRoute(path string) bool {
	switch path {
	case "/api/health", "/api/auth/status", "/api/auth/init", "/api/auth/login":
		return true
	default:
		return false
	}
}

// IsSSERoute reports whether path is one of the four SSE endpoints permitted to
// authenticate via the ?token= query parameter for EventSource compatibility.
func IsSSERoute(path string) bool {
	switch path {
	case "/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream":
		return true
	}
	const sidePrefix = "/api/side-questions/"
	const sideSuffix = "/events"
	if len(path) <= len(sidePrefix)+len(sideSuffix) {
		return false
	}
	if !strings.HasPrefix(path, sidePrefix) || !strings.HasSuffix(path, sideSuffix) {
		return false
	}
	requestID := path[len(sidePrefix) : len(path)-len(sideSuffix)]
	return !strings.Contains(requestID, "/")
}

// ExtractToken reads the JWT from the Authorization header, imtrex_token
// cookie, or ?token= query parameter on SSE routes.
func ExtractToken(request *http.Request) string {
	if request == nil {
		return ""
	}
	if header := request.Header.Get("Authorization"); strings.HasPrefix(header, "Bearer ") {
		return strings.TrimPrefix(header, "Bearer ")
	}
	if cookie, err := request.Cookie("imtrex_token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	if IsSSERoute(request.URL.Path) {
		return request.URL.Query().Get("token")
	}
	return ""
}

func applyCORS(ginCtx *gin.Context, isAllowedOrigin func(origin string) bool) bool {
	origin := strings.TrimSpace(ginCtx.GetHeader("Origin"))
	if isAllowedOrigin != nil && isAllowedOrigin(origin) {
		ginCtx.Header("Access-Control-Allow-Origin", origin)
		ginCtx.Writer.Header().Add("Vary", "Origin")
	}
	ginCtx.Header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
	ginCtx.Header("Access-Control-Allow-Headers", "Content-Type,Authorization")
	if ginCtx.Request != nil && ginCtx.Request.Method == http.MethodOptions {
		ginCtx.AbortWithStatus(http.StatusNoContent)
		return true
	}
	return false
}

func authorizeAPIRequest(ginCtx *gin.Context, authVerifier AuthVerifier) bool {
	if ginCtx.Request == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Unauthorized"})
		ginCtx.Abort()
		return false
	}
	if IsPublicAPIRoute(ginCtx.Request.URL.Path) {
		return true
	}
	token := ExtractToken(ginCtx.Request)
	if token == "" {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Unauthorized"})
		ginCtx.Abort()
		return false
	}
	if authVerifier == nil || !authVerifier.VerifyToken(token) {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Token is invalid or expired"})
		ginCtx.Abort()
		return false
	}
	return true
}
