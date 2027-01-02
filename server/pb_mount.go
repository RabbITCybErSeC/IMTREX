package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/ui"
	"github.com/RabbITCybErSeC/IMTREX/config"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/gin-gonic/gin"
)

const pbPathPrefix = "/pb"

// pbAllowedCollections is the exact non-system collection allowlist served on :8787.
var pbAllowedCollections = map[string]struct{}{
	"users":                        {},
	"companies":                    {},
	"company_scope":                {},
	"assets":                       {},
	"task_categories":              {},
	"task_templates":               {},
	"task_constraints":             {},
	"task_intercept_rules":         {},
	"asset_intercept_rules":        {},
	"intercept_rules":              {},
	"agents":                       {},
	"agent_prompts":                {},
	"agent_visibility":             {},
	"agent_skill_visibility":       {},
	"agent_triggers":               {},
	"llm_profiles":                 {},
	"mcp_servers":                  {},
	"notification_channels":        {},
	"chat_bridges":                 {},
	"task_credentials":             {},
	"traffic_rewrite_rules":        {},
	"lessons":                      {},
	"tasks":                        {},
	"explorations":                 {},
	"exploration_nodes":            {},
	"exploration_edges":            {},
	"exploration_anchors":          {},
	"activity":                     {},
	"main_sessions":                {},
	"conversations":                {},
	"conversation_activities":      {},
	"findings":                     {},
	"finding_retests":              {},
	"traffic_evidence_snapshots":   {},
	"finding_traffic_bindings":     {},
	"intercept_pending":            {},
	"target_pins":                  {},
	"tools":                        {},
	"proxy_pool":                   {},
	"traffic_tamper_hooks":         {},
	"traffic_tamper_hook_versions": {},
	"notification_events":          {},
	"notification_deliveries":      {},
	"llm_profile_health":           {},
	"llm_context":                  {},
	"llm_usage":                    {},
	"llm_records":                  {},
	"skill_usage":                  {},
	"tool_usage":                   {},
	"task_archives":                {},
	"task_asset_links":             {},
	"task_relations":               {},
	"task_llm_profiles":            {},
	"task_scope":                   {},
	"task_scope_egress":            {},
	"task_coverage":                {},
	"coverage_frontier":            {},
	"lesson_evidence":              {},
	"task_dreamer_settings":        {},
	"task_dreamer_batches":         {},
	"side_question_sessions":       {},
	"side_question_requests":       {},
	"chat_bridge_approvals":        {},
	"mcp_tools_cache":              {},
	"agent_prompt_vars":            {},
	"scheduler_state":              {},
	"server_logs":                  {},
}

type pbRuntime struct {
	server *Server
	store  *db.Store
	mux    http.Handler
}

func newPBRuntime(server *Server, store *db.Store) (*pbRuntime, error) {
	if server == nil {
		return nil, errors.New("server is required")
	}
	if store == nil {
		return nil, errors.New("pocketbase store is required")
	}
	pbRouter, err := apis.NewRouter(store)
	if err != nil {
		return nil, fmt.Errorf("build pocketbase router: %w", err)
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		return nil, fmt.Errorf("build pocketbase mux: %w", err)
	}
	runtime := &pbRuntime{server: server, store: store, mux: mux}
	store.SetUserRevocationHook(runtime.revokeClientState)
	runtime.registerHooks()
	runtime.registerCacheInvalidationHooks()
	if err := runtime.ensurePBSetupToken(); err != nil {
		return nil, err
	}
	sweepCtx := server.ctx
	if sweepCtx == nil {
		sweepCtx = context.Background()
	}
	go runtime.runRealtimeSweep(sweepCtx)
	return runtime, nil
}

// AttachPocketBase wires the side-by-side PocketBase runtime into the server.
func (server *Server) AttachPocketBase(store *db.Store) error {
	if server == nil {
		return errors.New("server is required")
	}
	if store == nil {
		return errors.New("pocketbase store is required")
	}
	if server.pb != nil {
		return errors.New("pocketbase is already attached")
	}
	runtime, err := newPBRuntime(server, store)
	if err != nil {
		return err
	}
	server.pb = runtime
	return nil
}

func (server *Server) PocketBaseStore() *db.Store {
	if server == nil || server.pb == nil {
		return nil
	}
	return server.pb.store
}

func (runtime *pbRuntime) handlePrimary(ginCtx *gin.Context) {
	request := ginCtx.Request
	if request == nil || request.URL == nil {
		ginCtx.String(http.StatusNotFound, "404 page not found\n")
		return
	}
	relativePath, ok := canonicalPBAPIPath(request)
	if !ok || !isAllowedPBApiPath(runtime.store, relativePath) {
		ginCtx.String(http.StatusNotFound, "404 page not found\n")
		return
	}
	if isPBAuthPath(relativePath) {
		if err := runtime.applyPBAuthGuards(ginCtx); err != nil {
			api.WriteError(ginCtx, err)
			return
		}
		request = ginCtx.Request
	}
	if token := pbRequestToken(request); token != "" {
		if _, err := runtime.verifyUsersToken(token); err != nil {
			if errors.Is(err, ErrPBSuperuserToken) {
				api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrForbidden, Message: err.Error()})
			} else {
				api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Token is invalid or expired"})
			}
			return
		}
	}
	stripped := request.Clone(request.Context())
	stripped.URL.Path = relativePath
	stripped.URL.RawPath = ""
	stripped.RequestURI = stripped.URL.RequestURI()
	runtime.mux.ServeHTTP(ginCtx.Writer, stripped)
}

func canonicalPBAPIPath(request *http.Request) (string, bool) {
	if request == nil || request.URL == nil {
		return "", false
	}
	rawPath := request.URL.Path
	if !strings.HasPrefix(rawPath, pbPathPrefix+"/") {
		return "", false
	}
	if request.URL.RawPath != "" {
		lowerRaw := strings.ToLower(request.URL.RawPath)
		if strings.Contains(lowerRaw, "%2f") || strings.Contains(lowerRaw, "%5c") || strings.Contains(lowerRaw, "%2e") {
			return "", false
		}
	}
	if strings.ContainsAny(rawPath, "\\\x00") {
		return "", false
	}
	relativePath := strings.TrimPrefix(rawPath, pbPathPrefix)
	if relativePath == "" || path.Clean(relativePath) != relativePath {
		return "", false
	}
	return relativePath, true
}

func isAllowedPBApiPath(app core.App, relativePath string) bool {
	switch relativePath {
	case "/api/health", "/api/realtime":
		return true
	}
	parts := strings.Split(strings.TrimPrefix(relativePath, "/"), "/")
	if len(parts) < 3 || parts[0] != "api" || parts[1] != "collections" {
		return false
	}
	name := parts[2]
	if name == "" || strings.HasPrefix(name, "_") {
		return false
	}
	if _, allowed := pbAllowedCollections[name]; !allowed {
		return false
	}
	collection, err := app.FindCachedCollectionByNameOrId(name)
	if err != nil || collection == nil || collection.System || collection.Name != name {
		return false
	}
	return true
}

func isPBAuthPath(relativePath string) bool {
	parts := strings.Split(strings.TrimPrefix(relativePath, "/"), "/")
	if len(parts) < 4 || parts[0] != "api" || parts[1] != "collections" {
		return false
	}
	action := parts[3]
	return strings.HasPrefix(action, "auth-") ||
		strings.HasPrefix(action, "request-") ||
		strings.HasPrefix(action, "confirm-") ||
		strings.HasPrefix(action, "impersonate")
}

func pbRequestToken(request *http.Request) string {
	if request == nil {
		return ""
	}
	header := strings.TrimSpace(request.Header.Get("Authorization"))
	if header != "" {
		if len(header) >= len("Bearer ") && strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
			return strings.TrimSpace(header[len("Bearer "):])
		}
		return header
	}
	if cookie, err := request.Cookie("imtrex_token"); err == nil {
		return strings.TrimSpace(cookie.Value)
	}
	return ""
}

// ValidatePBAdminListenAddr rejects non-loopback admin binds unless opted in.
func ValidatePBAdminListenAddr(addr string, allowNonLoopback bool) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("pocketbase admin address is empty")
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid pocketbase admin address %q: %w", addr, err)
	}
	if allowNonLoopback || isLoopbackBindHost(host) {
		return nil
	}
	return fmt.Errorf("pocketbase admin address %s is not loopback; set IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK=true to allow it", addr)
}

func isLoopbackBindHost(host string) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NewPBAdminHandler returns the full PocketBase router and Admin UI behind a
// loopback Host header check.
func NewPBAdminHandler(app core.App) (http.Handler, error) {
	if app == nil {
		return nil, errors.New("pocketbase app is required")
	}
	pbRouter, err := apis.NewRouter(app)
	if err != nil {
		return nil, fmt.Errorf("build pocketbase admin router: %w", err)
	}
	if ui.DistDirFS != nil {
		pbRouter.GET("/_/{path...}", apis.Static(ui.DistDirFS, false))
	}
	mux, err := pbRouter.BuildMux()
	if err != nil {
		return nil, fmt.Errorf("build pocketbase admin mux: %w", err)
	}
	return requireLoopbackHost(mux), nil
}

func requireLoopbackHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !isLoopbackHostHeader(request.Host) {
			http.Error(writer, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func isLoopbackHostHeader(host string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = parsedHost
	} else {
		trimmed = strings.Trim(trimmed, "[]")
	}
	switch strings.ToLower(trimmed) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// StartPBAdminListener starts the opt-in :8090 Admin UI listener when enabled.
// It returns nil when IMTREX_PB_ADMIN_UI is unset or false.
func StartPBAdminListener(ctx context.Context, app core.App) (*http.Server, error) {
	if !config.PBAdminUIEnabled() {
		return nil, nil
	}
	server, _, err := listenPBAdmin(ctx, app, config.PBAdminAddr(), config.PBAdminAllowNonLoopback())
	return server, err
}

func (server *Server) StartPBAdminListener(ctx context.Context) (*http.Server, error) {
	if server == nil || server.pb == nil {
		return nil, errors.New("pocketbase is not attached")
	}
	return StartPBAdminListener(ctx, server.pb.store)
}

func listenPBAdmin(ctx context.Context, app core.App, addr string, allowNonLoopback bool) (*http.Server, net.Listener, error) {
	if err := ValidatePBAdminListenAddr(addr, allowNonLoopback); err != nil {
		return nil, nil, err
	}
	handler, err := NewPBAdminHandler(app)
	if err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen pocketbase admin %s: %w", addr, err)
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if serveErr := server.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[pb-admin] serve error: %v", serveErr)
		}
	}()
	if ctx != nil {
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdownCtx)
		}()
	}
	return server, listener, nil
}
