package api

import "net/http"

// AuthVerifier validates bearer, cookie, or SSE query JWT tokens.
type AuthVerifier interface {
	VerifyToken(token string) bool
}

// LegacyRoute describes a not-yet-migrated net/http handler mounted on Gin.
type LegacyRoute struct {
	Method  string
	Path    string
	Handler http.HandlerFunc
}

// RouterConfig configures the Gin API router and its global middleware.
type RouterConfig struct {
	AuthVerifier    AuthVerifier
	IsAllowedOrigin func(origin string) bool
	WebUIHandler    http.Handler
	LegacyRoutes    []LegacyRoute
}
