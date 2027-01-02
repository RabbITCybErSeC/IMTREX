package api

import (
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

var setGinModeOnce sync.Once

// NewEngine constructs a bare Gin engine with IMTREX's path-decoding parity
// flags and panic recovery, but no security/auth middleware.
func NewEngine() *gin.Engine {
	setGinModeOnce.Do(func() {
		gin.SetMode(gin.ReleaseMode)
	})

	engine := gin.New()
	// Single-pass decoding and verbatim slash preservation match net/http.ServeMux
	// security semantics so %2F stays inside one param and // is not collapsed.
	engine.UseRawPath = true
	engine.UnescapePathValues = true
	engine.RedirectTrailingSlash = false
	engine.RedirectFixedPath = false
	engine.RemoveExtraSlash = false
	engine.HandleMethodNotAllowed = true
	engine.Use(gin.CustomRecovery(recoverPanic))
	return engine
}

// NewRouter extends NewEngine with global security/CORS/auth middleware and
// WebUI isolation.
func NewRouter(config RouterConfig) *gin.Engine {
	engine := NewEngine()
	engine.Use(SecurityHeaders())
	engine.Use(CSRFProtection())
	engine.Use(apiPrefixMiddleware(config.IsAllowedOrigin, config.AuthVerifier))
	engine.Use(RequestSizeLimit())
	engine.NoRoute(noRouteHandler(config.WebUIHandler, config.PBHandler))
	return engine
}

// apiPrefixMiddleware keeps the readiness probe reachable without a token so
// load balancers and orchestrators can use it, while every other /api/* route
// still goes through the normal CORS and JWT enforcement.
func apiPrefixMiddleware(isAllowedOrigin func(string) bool, authVerifier AuthVerifier) gin.HandlerFunc {
	protected := APIPrefixMiddleware(isAllowedOrigin, authVerifier)
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request != nil && request.URL != nil && request.URL.Path == "/api/ready" {
			if applyCORS(ginCtx, isAllowedOrigin) {
				return
			}
			ginCtx.Next()
			return
		}
		protected(ginCtx)
	}
}

func noRouteHandler(webUIHandler http.Handler, pbHandler gin.HandlerFunc) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		path := ""
		if ginCtx.Request != nil && ginCtx.Request.URL != nil {
			path = ginCtx.Request.URL.Path
		}
		if strings.HasPrefix(path, "/api/") {
			ginCtx.String(http.StatusNotFound, "404 page not found\n")
			return
		}
		if path == "/pb" || strings.HasPrefix(path, "/pb/") {
			if pbHandler != nil {
				pbHandler(ginCtx)
				return
			}
			ginCtx.String(http.StatusNotFound, "404 page not found\n")
			return
		}
		if webUIHandler != nil {
			ginCtx.Writer.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
			ginCtx.Writer.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
			webUIHandler.ServeHTTP(ginCtx.Writer, ginCtx.Request)
			return
		}
		http.NotFound(ginCtx.Writer, ginCtx.Request)
	}
}

func recoverPanic(ginCtx *gin.Context, recovered any) {
	method, path := "", ""
	if ginCtx.Request != nil {
		method = ginCtx.Request.Method
		path = ginCtx.Request.URL.Path
	}
	log.Printf("[api] panic recovered %s %s: %v\n%s", method, path, recovered, debug.Stack())
	if !ginCtx.Writer.Written() {
		WriteError(ginCtx, &ServiceError{Message: "internal server error"})
	}
	ginCtx.Abort()
}
