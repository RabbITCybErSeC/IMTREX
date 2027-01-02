package api

import (
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

const maxAuthBodyBytes int64 = 4 << 10

// AuthService defines authentication, initialization, and password-rotation operations.
type AuthService interface {
	Status() (bool, error)
	CheckRateLimit(clientIP string) error
	Init(password string) (string, error)
	Login(username string, password string) (string, error)
	ChangePassword(oldPassword string, newPassword string) error
}

// SetupTokenVerifier is implemented by auth services that gate first-run setup
// with a one-time token. Services without it (test stubs) are not checked here.
type SetupTokenVerifier interface {
	VerifySetupToken(token string) bool
}

// ChangePasswordRateLimiter is implemented by auth services that bound password
// changes by both client IP and session token.
type ChangePasswordRateLimiter interface {
	CheckChangePasswordRateLimit(clientIP string, sessionToken string) error
}

// SessionRevoker is implemented by auth services that can revoke the current session.
type SessionRevoker interface {
	Logout(principal Principal) error
}

// PrincipalPasswordChanger is implemented by auth services that change the
// password of the authenticated principal rather than a fixed admin user.
type PrincipalPasswordChanger interface {
	ChangePasswordForPrincipal(principal Principal, oldPassword string, newPassword string) error
}

type authInitRequest struct {
	Password   string `json:"password"`
	SetupToken string `json:"setup_token"`
}

type authLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type authChangePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// AuthHandler adapts Gin authentication requests to AuthService.
type AuthHandler struct {
	service AuthService
}

// NewAuthHandler constructs an AuthHandler backed by service.
func NewAuthHandler(service AuthService) *AuthHandler {
	return &AuthHandler{service: service}
}

// RegisterRoutes mounts the /api/auth/* routes and GET /api/me onto engine.
func (handler *AuthHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/auth/status", handler.status)
	engine.POST("/api/auth/init", handler.init)
	engine.POST("/api/auth/login", handler.login)
	engine.POST("/api/auth/change-password", handler.changePassword)
	engine.POST("/api/auth/logout", handler.logout)
	engine.GET("/api/me", handler.me)
}

func (handler *AuthHandler) status(ginCtx *gin.Context) {
	initialized, err := handler.service.Status()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"initialized": initialized})
}

func (handler *AuthHandler) init(ginCtx *gin.Context) {
	if err := handler.service.CheckRateLimit(RemoteClientIP(ginCtx.Request)); err != nil {
		WriteError(ginCtx, err)
		return
	}
	initialized, err := handler.service.Status()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if initialized {
		WriteError(ginCtx, &ServiceError{Kind: ErrForbidden, Message: "Password has already been set"})
		return
	}
	var req authInitRequest
	if err := BindJSON(ginCtx, maxAuthBodyBytes, &req); err != nil {
		// Preserve legacy 400 status and message on invalid or oversized setup bodies.
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "Password cannot be empty", Cause: err})
		return
	}
	if verifier, ok := handler.service.(SetupTokenVerifier); ok && !verifier.VerifySetupToken(req.SetupToken) {
		WriteError(ginCtx, &ServiceError{Kind: ErrForbidden, Message: "a valid setup token is required"})
		return
	}
	token, err := handler.service.Init(req.Password)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"token": token})
}

func (handler *AuthHandler) login(ginCtx *gin.Context) {
	if err := handler.service.CheckRateLimit(RemoteClientIP(ginCtx.Request)); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var req authLoginRequest
	if err := BindJSON(ginCtx, maxAuthBodyBytes, &req); err != nil {
		// Preserve legacy 400 status on malformed or oversized login payloads.
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "Invalid request format", Cause: err})
		return
	}
	token, err := handler.service.Login(req.Username, req.Password)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"token": token})
}

func (handler *AuthHandler) changePassword(ginCtx *gin.Context) {
	clientIP := RemoteClientIP(ginCtx.Request)
	if rateLimiter, ok := handler.service.(ChangePasswordRateLimiter); ok {
		if err := rateLimiter.CheckChangePasswordRateLimit(clientIP, ExtractToken(ginCtx.Request)); err != nil {
			WriteError(ginCtx, err)
			return
		}
	} else if err := handler.service.CheckRateLimit(clientIP); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var req authChangePasswordRequest
	if err := BindJSON(ginCtx, maxAuthBodyBytes, &req); err != nil {
		// Preserve legacy 400 status on malformed or oversized password-change payloads.
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "Invalid request format", Cause: err})
		return
	}
	if err := handler.changePasswordForRequest(ginCtx, req.OldPassword, req.NewPassword); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (handler *AuthHandler) changePasswordForRequest(ginCtx *gin.Context, oldPassword string, newPassword string) error {
	if changer, ok := handler.service.(PrincipalPasswordChanger); ok {
		principal, _ := PrincipalFromContext(ginCtx)
		return changer.ChangePasswordForPrincipal(principal, oldPassword, newPassword)
	}
	return handler.service.ChangePassword(oldPassword, newPassword)
}

func (handler *AuthHandler) logout(ginCtx *gin.Context) {
	principal, ok := PrincipalFromContext(ginCtx)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Unauthorized"})
		return
	}
	if revoker, ok := handler.service.(SessionRevoker); ok {
		if err := revoker.Logout(principal); err != nil {
			WriteError(ginCtx, err)
			return
		}
	}
	ginCtx.Status(http.StatusNoContent)
}

func (handler *AuthHandler) me(ginCtx *gin.Context) {
	principal, ok := PrincipalFromContext(ginCtx)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnauthorized, Message: "Unauthorized"})
		return
	}
	WriteJSON(ginCtx, http.StatusOK, principal)
}

// RemoteClientIP resolves the client address. Direct peers are taken from
// RemoteAddr; X-Forwarded-For is only consulted when that peer is inside one of
// the IMTREX_TRUSTED_PROXIES CIDRs, walking right-to-left and skipping our own
// trusted proxies. Otherwise the header is ignored.
func RemoteClientIP(request *http.Request) string {
	if request == nil {
		return ""
	}
	peer := requestRemoteHost(request.RemoteAddr)
	if peer == "" {
		return ""
	}
	if !isTrustedProxyIP(peer) {
		return peer
	}
	parts := strings.Split(request.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if candidate == "" {
			continue
		}
		host := requestRemoteHost(candidate)
		if net.ParseIP(host) == nil {
			continue
		}
		if isTrustedProxyIP(host) {
			continue
		}
		return host
	}
	return peer
}

func requestRemoteHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(trimmed, "[]")
}

// trustedProxyPrefixes parses IMTREX_TRUSTED_PROXIES (comma-separated CIDRs or
// bare IPs).
func trustedProxyPrefixes() []net.IPNet {
	var prefixes []net.IPNet
	for _, entry := range strings.Split(os.Getenv("IMTREX_TRUSTED_PROXIES"), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if ip := net.ParseIP(entry); ip != nil {
				bits := 128
				if ip.To4() != nil {
					ip = ip.To4()
					bits = 32
				}
				prefixes = append(prefixes, net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			prefixes = append(prefixes, *network)
		}
	}
	return prefixes
}

func isTrustedProxyIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, prefix := range trustedProxyPrefixes() {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
