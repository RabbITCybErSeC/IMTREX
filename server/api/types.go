package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// AuthVerifier validates bearer, cookie, or SSE query JWT tokens.
type AuthVerifier interface {
	VerifyToken(token string) bool
}

// RouterConfig configures the Gin API router and its global middleware.
type RouterConfig struct {
	AuthVerifier    AuthVerifier
	IsAllowedOrigin func(origin string) bool
	WebUIHandler    http.Handler
	PBHandler       gin.HandlerFunc
}
