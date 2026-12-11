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
	engine.Use(APIPrefixMiddleware(config.IsAllowedOrigin, config.AuthVerifier))
	engine.NoRoute(noRouteHandler(config.WebUIHandler))
	return engine
}

func noRouteHandler(webUIHandler http.Handler) gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		if ginCtx.Request != nil && strings.HasPrefix(ginCtx.Request.URL.Path, "/api/") {
			ginCtx.String(http.StatusNotFound, "404 page not found\n")
			return
		}
		if webUIHandler != nil {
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
