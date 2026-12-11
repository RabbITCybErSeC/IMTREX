package api

import (
	"net"
	"net/http"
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

type authInitRequest struct {
	Password string `json:"password"`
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

// RegisterRoutes mounts the four /api/auth/* routes onto engine.
func (handler *AuthHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/auth/status", handler.status)
	engine.POST("/api/auth/init", handler.init)
	engine.POST("/api/auth/login", handler.login)
	engine.POST("/api/auth/change-password", handler.changePassword)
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
	if err := handler.service.CheckRateLimit(remoteClientIP(ginCtx.Request)); err != nil {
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
	token, err := handler.service.Init(req.Password)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"token": token})
}

func (handler *AuthHandler) login(ginCtx *gin.Context) {
	if err := handler.service.CheckRateLimit(remoteClientIP(ginCtx.Request)); err != nil {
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
	var req authChangePasswordRequest
	if err := BindJSON(ginCtx, maxAuthBodyBytes, &req); err != nil {
		// Preserve legacy 400 status on malformed or oversized password-change payloads.
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "Invalid request format", Cause: err})
		return
	}
	if err := handler.service.ChangePassword(req.OldPassword, req.NewPassword); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

// remoteClientIP extracts the socket peer IP without trusting X-Forwarded-For,
// matching the in-memory rate limiter's trust boundary.
func remoteClientIP(request *http.Request) string {
	if request == nil {
		return ""
	}
	remoteAddr := strings.TrimSpace(request.RemoteAddr)
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	return remoteAddr
}
