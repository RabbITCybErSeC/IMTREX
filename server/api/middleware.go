package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const contentSecurityPolicy = "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'"

const principalContextKey = "imtrex.principal"

// Principal is the authenticated identity attached to the Gin context by auth
// middleware. SessionID is internal and never serialized to API responses.
type Principal struct {
	UserID          string    `json:"user_id"`
	Username        string    `json:"username"`
	AuthMethod      string    `json:"auth_method"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	SessionID       uuid.UUID `json:"-"`
	PasswordVersion int64     `json:"-"`
	Legacy          bool      `json:"-"`
}

// SessionAuthenticator verifies a token and returns its principal. Services
// that only implement AuthVerifier remain supported for simple test stubs.
type SessionAuthenticator interface {
	AuthenticateToken(token string) (Principal, error)
}

// PrincipalFromContext returns the principal attached by auth middleware.
func PrincipalFromContext(ginCtx *gin.Context) (Principal, bool) {
	if ginCtx == nil {
		return Principal{}, false
	}
	value, exists := ginCtx.Get(principalContextKey)
	if !exists {
		return Principal{}, false
	}
	principal, ok := value.(Principal)
	return principal, ok
}

var sseSessionRecheckInterval = 10 * time.Second

var streamingSessions = newStreamingRegistry()

type streamingRegistry struct {
	mu        sync.Mutex
	bySession map[uuid.UUID]map[uint64]context.CancelFunc
	byUser    map[string]map[uint64]context.CancelFunc
	nextID    uint64
}

func newStreamingRegistry() *streamingRegistry {
	return &streamingRegistry{
		bySession: map[uuid.UUID]map[uint64]context.CancelFunc{},
		byUser:    map[string]map[uint64]context.CancelFunc{},
	}
}

func (registry *streamingRegistry) register(principal Principal, cancel context.CancelFunc) func() {
	registry.mu.Lock()
	registry.nextID++
	id := registry.nextID
	if principal.SessionID != uuid.Nil {
		if registry.bySession[principal.SessionID] == nil {
			registry.bySession[principal.SessionID] = map[uint64]context.CancelFunc{}
		}
		registry.bySession[principal.SessionID][id] = cancel
	}
	if principal.UserID != "" {
		if registry.byUser[principal.UserID] == nil {
			registry.byUser[principal.UserID] = map[uint64]context.CancelFunc{}
		}
		registry.byUser[principal.UserID][id] = cancel
	}
	registry.mu.Unlock()
	return func() {
		registry.mu.Lock()
		delete(registry.bySession[principal.SessionID], id)
		if len(registry.bySession[principal.SessionID]) == 0 {
			delete(registry.bySession, principal.SessionID)
		}
		delete(registry.byUser[principal.UserID], id)
		if len(registry.byUser[principal.UserID]) == 0 {
			delete(registry.byUser, principal.UserID)
		}
		registry.mu.Unlock()
	}
}

// CloseSessionStreams cancels active SSE requests bound to sessionID.
func CloseSessionStreams(sessionID uuid.UUID) {
	if sessionID == uuid.Nil {
		return
	}
	streamingSessions.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(streamingSessions.bySession[sessionID]))
	for _, cancel := range streamingSessions.bySession[sessionID] {
		cancels = append(cancels, cancel)
	}
	streamingSessions.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// CloseUserStreams cancels active SSE requests bound to userID.
func CloseUserStreams(userID string) {
	if userID == "" {
		return
	}
	streamingSessions.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(streamingSessions.byUser[userID]))
	for _, cancel := range streamingSessions.byUser[userID] {
		cancels = append(cancels, cancel)
	}
	streamingSessions.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// CloseAllStreams cancels every active SSE request; used when a PocketBase
// user revocation must cover string-ID streams that predate the ID cutover.
func CloseAllStreams() {
	streamingSessions.mu.Lock()
	var cancels []context.CancelFunc
	for _, entries := range streamingSessions.bySession {
		for _, cancel := range entries {
			cancels = append(cancels, cancel)
		}
	}
	for _, entries := range streamingSessions.byUser {
		for _, cancel := range entries {
			cancels = append(cancels, cancel)
		}
	}
	streamingSessions.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// SecurityHeaders attaches baseline response hardening headers globally and
// sets Cache-Control: no-store on /api/* paths unless overridden by SSE.
func SecurityHeaders() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		header := ginCtx.Writer.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "SAMEORIGIN")
		header.Set("Referrer-Policy", "same-origin")
		header.Set("Content-Security-Policy", contentSecurityPolicy)
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		if isHTTPSRequest(ginCtx.Request) {
			header.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if ginCtx.Request != nil && ginCtx.Request.URL != nil {
			path := ginCtx.Request.URL.Path
			if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/pb/api/") {
				header.Set("Cache-Control", "no-store")
			}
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

// CSRFProtection rejects state-changing cookie-authenticated API requests that
// do not prove a same-origin browser context via Origin or Sec-Fetch-Site.
func CSRFProtection() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request == nil || !strings.HasPrefix(request.URL.Path, "/api/") ||
			!isUnsafeMethod(request.Method) || !usesCookieAuth(request) {
			ginCtx.Next()
			return
		}
		if !isSameOriginWrite(request) {
			WriteError(ginCtx, &ServiceError{Kind: ErrForbidden, Message: "cross-site request rejected"})
			ginCtx.Abort()
			return
		}
		ginCtx.Next()
	}
}

const (
	// MaxJSONBodyBytes caps ordinary JSON/API request bodies.
	MaxJSONBodyBytes int64 = 32 << 20
	// MaxMultipartBodyBytes caps multipart uploads (workspace file uploads
	// apply their own tighter per-file limits below this ceiling).
	MaxMultipartBodyBytes int64 = 512 << 20
)

// RequestSizeLimit caps request bodies by media type before handlers read them.
func RequestSizeLimit() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request == nil || request.Body == nil {
			ginCtx.Next()
			return
		}
		limit := MaxJSONBodyBytes
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ginCtx.ContentType())), "multipart/form-data") {
			limit = MaxMultipartBodyBytes
		}
		if request.ContentLength > limit {
			WriteError(ginCtx, &ServiceError{Kind: ErrTooLarge, Message: "the request body is too large"})
			ginCtx.Abort()
			return
		}
		request.Body = http.MaxBytesReader(ginCtx.Writer, request.Body, limit)
		ginCtx.Next()
	}
}

// RequireAuth validates JWT tokens on every API route outside the public
// allowlist. Tokens come only from the Authorization header or auth cookie.
func RequireAuth(authVerifier AuthVerifier) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		token, ok := authorizeAPIRequest(ginCtx, authVerifier)
		if !ok {
			return
		}
		if cleanup := watchSessionStream(ginCtx, authVerifier, token); cleanup != nil {
			defer cleanup()
		}
		ginCtx.Next()
	}
}

// APIPrefixMiddleware applies CORS and JWT authentication at the engine level
// for all /api/* paths so unauthenticated misses return 401 before NoRoute.
// /pb/* paths share the same strict CORS policy but authenticate inside PocketBase.
func APIPrefixMiddleware(isAllowedOrigin func(origin string) bool, authVerifier AuthVerifier) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request == nil || request.URL == nil {
			ginCtx.Next()
			return
		}
		path := request.URL.Path
		isAPI := strings.HasPrefix(path, "/api/")
		isPB := strings.HasPrefix(path, "/pb/")
		if !isAPI && !isPB {
			ginCtx.Next()
			return
		}
		if applyCORS(ginCtx, isAllowedOrigin) {
			return
		}
		if isPB {
			ginCtx.Next()
			return
		}
		token, ok := authorizeAPIRequest(ginCtx, authVerifier)
		if !ok {
			return
		}
		if cleanup := watchSessionStream(ginCtx, authVerifier, token); cleanup != nil {
			defer cleanup()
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

// IsSSERoute reports whether path is one of the SSE endpoints. Query tokens are
// no longer accepted; these clients must send a Bearer header.
func IsSSERoute(path string) bool {
	switch path {
	case "/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream":
		return true
	}
	for _, pattern := range [][2]string{
		{"/api/side-questions/", "/events"},
		{"/api/tasks/", "/stream"},
		{"/api/conversations/", "/stream"},
	} {
		prefix, suffix := pattern[0], pattern[1]
		if len(path) <= len(prefix)+len(suffix) {
			continue
		}
		if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
			continue
		}
		id := path[len(prefix) : len(path)-len(suffix)]
		if id != "" && !strings.Contains(id, "/") {
			return true
		}
	}
	return false
}

func extractBearerToken(request *http.Request) string {
	if request == nil {
		return ""
	}
	header := strings.TrimSpace(request.Header.Get("Authorization"))
	if len(header) < len("Bearer ") || !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[len("Bearer "):])
}

// ExtractToken reads the JWT from the Authorization header or imtrex_token
// cookie. Query-string tokens are intentionally unsupported.
func ExtractToken(request *http.Request) string {
	if request == nil {
		return ""
	}
	header := strings.TrimSpace(request.Header.Get("Authorization"))
	if header != "" {
		if len(header) >= len("Bearer ") && strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
			return strings.TrimSpace(header[len("Bearer "):])
		}
		// PocketBase clients send the raw JWT in the Authorization header.
		if !strings.Contains(header, " ") {
			return header
		}
	}
	if cookie, err := request.Cookie("imtrex_token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	return ""
}

func applyCORS(ginCtx *gin.Context, isAllowedOrigin func(origin string) bool) bool {
	origin := strings.TrimSpace(ginCtx.GetHeader("Origin"))
	if origin != "" && originAllowedForRequest(origin, ginCtx.Request, isAllowedOrigin) {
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

// originAllowedForRequest reflects an exact allowlisted origin, plus
// loopback-to-loopback origins for local development.
func originAllowedForRequest(origin string, request *http.Request, isAllowedOrigin func(string) bool) bool {
	if isAllowedOrigin != nil && isAllowedOrigin(origin) {
		return true
	}
	return isLoopbackOrigin(origin) && request != nil && isLoopbackHost(requestRemoteHost(request.Host))
}

func isLoopbackOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	return isLoopbackHost(parsed.Hostname())
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	default:
		return true
	}
}

func usesCookieAuth(request *http.Request) bool {
	if strings.HasPrefix(request.Header.Get("Authorization"), "Bearer ") {
		return false
	}
	cookie, err := request.Cookie("imtrex_token")
	return err == nil && cookie.Value != ""
}

func isSameOriginWrite(request *http.Request) bool {
	origin := strings.TrimSpace(request.Header.Get("Origin"))
	if origin == "" {
		return strings.EqualFold(strings.TrimSpace(request.Header.Get("Sec-Fetch-Site")), "same-origin")
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	originScheme := strings.ToLower(parsed.Scheme)
	if originScheme != requestScheme(request) {
		return false
	}
	requestHost, requestPort, err := net.SplitHostPort(request.Host)
	if err != nil {
		requestHost = strings.Trim(request.Host, "[]")
		requestPort = defaultSchemePort(originScheme)
	}
	originPort := parsed.Port()
	if originPort == "" {
		originPort = defaultSchemePort(originScheme)
	}
	return strings.EqualFold(parsed.Hostname(), requestHost) && originPort == requestPort
}

func defaultSchemePort(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

func requestScheme(request *http.Request) string {
	if isHTTPSRequest(request) {
		return "https"
	}
	return "http"
}

func isHTTPSRequest(request *http.Request) bool {
	if request == nil {
		return false
	}
	if request.TLS != nil {
		return true
	}
	if !isTrustedProxyIP(requestRemoteHost(request.RemoteAddr)) {
		return false
	}
	proto := request.Header.Get("X-Forwarded-Proto")
	if index := strings.LastIndex(proto, ","); index >= 0 {
		proto = proto[index+1:]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

func watchSessionStream(ginCtx *gin.Context, authVerifier AuthVerifier, token string) func() {
	if ginCtx.Request == nil || !IsSSERoute(ginCtx.Request.URL.Path) {
		return nil
	}
	principal, ok := PrincipalFromContext(ginCtx)
	if !ok {
		return nil
	}
	authenticator, ok := authVerifier.(SessionAuthenticator)
	if !ok || authenticator == nil {
		return nil
	}
	parent := ginCtx.Request.Context()
	ctx, cancel := context.WithCancel(parent)
	ginCtx.Request = ginCtx.Request.WithContext(ctx)
	release := streamingSessions.register(principal, cancel)
	go func() {
		ticker := time.NewTicker(sseSessionRecheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := authenticator.AuthenticateToken(token); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return func() {
		release()
		cancel()
	}
}

func authorizeAPIRequest(ginCtx *gin.Context, authVerifier AuthVerifier) (string, bool) {
	if ginCtx.Request == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Unauthorized"})
		ginCtx.Abort()
		return "", false
	}
	if IsPublicAPIRoute(ginCtx.Request.URL.Path) {
		return "", true
	}
	token := ExtractToken(ginCtx.Request)
	if IsSSERoute(ginCtx.Request.URL.Path) {
		token = extractBearerToken(ginCtx.Request)
	}
	if token == "" {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Unauthorized"})
		ginCtx.Abort()
		return "", false
	}
	if authenticator, ok := authVerifier.(SessionAuthenticator); ok && authenticator != nil {
		principal, err := authenticator.AuthenticateToken(token)
		if err != nil {
			WriteError(ginCtx, err)
			ginCtx.Abort()
			return "", false
		}
		ginCtx.Set(principalContextKey, principal)
		return token, true
	}
	if authVerifier == nil || !authVerifier.VerifyToken(token) {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Token is invalid or expired"})
		ginCtx.Abort()
		return "", false
	}
	now := time.Now().UTC()
	ginCtx.Set(principalContextKey, Principal{
		UserID:     "IMTREX",
		Username:   "IMTREX",
		AuthMethod: "legacy",
		IssuedAt:   now,
		ExpiresAt:  now.Add(7 * 24 * time.Hour),
		Legacy:     true,
	})
	return token, true
}
