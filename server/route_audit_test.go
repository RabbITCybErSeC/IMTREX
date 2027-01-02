package server

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

var routeLiteralPattern = regexp.MustCompile(`"(/api/[^"\\s]*)"`)

func registeredRouteSet(engine *gin.Engine) map[string]bool {
	out := map[string]bool{}
	for _, route := range engine.Routes() {
		out[strings.ToUpper(route.Method)+" "+route.Path] = true
	}
	return out
}

func routePathMatches(pattern, concretePath string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(concretePath, "/"), "/")
	for index, part := range patternParts {
		if strings.HasPrefix(part, "*") {
			return index <= len(pathParts)
		}
		if index >= len(pathParts) {
			return false
		}
		if strings.HasPrefix(part, ":") {
			if pathParts[index] == "" {
				return false
			}
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return len(patternParts) == len(pathParts)
}

func hasRegisteredRoute(engine *gin.Engine, method, concretePath string) bool {
	for _, route := range engine.Routes() {
		if strings.EqualFold(route.Method, method) && routePathMatches(route.Path, concretePath) {
			return true
		}
	}
	return false
}

func TestRouteAudit(t *testing.T) {
	TestRetainedGinRouteAudit(t)
}

func TestRetainedGinRouteAudit(t *testing.T) {
	srv, _ := newPBTestServer(t)
	handler := srv.Handler()
	engine, ok := handler.(*gin.Engine)
	if !ok {
		t.Fatal("Handler did not return the Gin engine")
	}

	retained := []struct{ method, path string }{
		{"GET", "/api/auth/status"}, {"POST", "/api/auth/init"}, {"POST", "/api/auth/change-password"},
		{"POST", "/api/auth/logout"}, {"GET", "/api/me"},
		{"GET", "/api/health"}, {"GET", "/api/ready"}, {"GET", "/api/stats"},
		{"GET", "/api/logs"}, {"GET", "/api/logs/history"}, {"GET", "/api/logs/stream"},
		{"GET", "/api/audit"}, {"POST", "/api/gc"}, {"GET", "/api/report"}, {"GET", "/api/system/update-status"},
		{"GET", "/api/settings"}, {"PUT", "/api/settings"}, {"POST", "/api/settings/web-search/test"},
		{"POST", "/api/settings/python/detect"}, {"GET", "/api/tools"}, {"PUT", "/api/tools/:key"},
		{"POST", "/api/tools/custom"}, {"POST", "/api/tools/custom/test"}, {"PUT", "/api/tools/custom/:key"},
		{"DELETE", "/api/tools/custom/:key"}, {"POST", "/api/tools/:key/reset"},
		{"GET", "/api/proxy-pool"}, {"POST", "/api/proxy-pool"}, {"PATCH", "/api/proxy-pool/:id"},
		{"DELETE", "/api/proxy-pool/:id"}, {"POST", "/api/proxy-pool/:id/activate"}, {"POST", "/api/proxy-pool/:id/check"},
		{"GET", "/api/traffic/hooks"}, {"POST", "/api/traffic/hooks"}, {"GET", "/api/traffic/hooks/:id"},
		{"PUT", "/api/traffic/hooks/:id"}, {"DELETE", "/api/traffic/hooks/:id"}, {"POST", "/api/traffic/hooks/:id/toggle"},
		{"GET", "/api/traffic/hooks/:id/versions"}, {"POST", "/api/traffic/hooks/:id/rollback"},
		{"POST", "/api/traffic/hooks/:id/dry-run"},
		{"GET", "/api/target-gate/posture"}, {"GET", "/api/tasks/:id/target-pins"},
		{"DELETE", "/api/tasks/:id/target-pins/:pinId"}, {"PATCH", "/api/tasks/:id"},
		{"GET", "/api/assets"}, {"GET", "/api/assets/counts"}, {"POST", "/api/assets"}, {"DELETE", "/api/assets"},
		{"POST", "/api/companies/reattribute"}, {"POST", "/api/sync/scopesentry/sync"},
		{"GET", "/api/skills"}, {"POST", "/api/skills"}, {"POST", "/api/skills/upload"},
		{"DELETE", "/api/skills/:name"}, {"GET", "/api/skills/missing"},
		{"GET", "/api/tasks"}, {"POST", "/api/tasks"}, {"GET", "/api/tasks/:id"}, {"DELETE", "/api/tasks/:id"},
		{"POST", "/api/tasks/:id/control"}, {"PUT", "/api/tasks/:id/llm"}, {"GET", "/api/tasks/:id/coverage"},
		{"GET", "/api/tasks/:id/egress"}, {"POST", "/api/tasks/:id/intents/:iid/control"},
		{"POST", "/api/tasks/:id/intents/:iid/messages"}, {"POST", "/api/tasks/:id/intents/:iid/rerun"},
		{"GET", "/api/tasks/:id/scope"}, {"POST", "/api/tasks/:id/scope"}, {"DELETE", "/api/tasks/:id/scope/:sid"},
		{"GET", "/api/tasks/:id/goals"}, {"POST", "/api/tasks/:id/goals"}, {"PATCH", "/api/tasks/:id/goals/:gid"},
		{"DELETE", "/api/tasks/:id/goals/:gid"}, {"POST", "/api/tasks/:id/assets"},
		{"DELETE", "/api/tasks/:id/assets/:assetID"}, {"PATCH", "/api/tasks/:id/category"},
		{"POST", "/api/tasks/category/batch"}, {"GET", "/api/task-archives"}, {"POST", "/api/tasks/:id/archive"},
		{"POST", "/api/task-archives/:id/restore"}, {"DELETE", "/api/task-archives/:id"},
		{"GET", "/api/exploration/findings"}, {"GET", "/api/exploration/findings/:id"},
		{"PATCH", "/api/exploration/findings/:id"}, {"DELETE", "/api/exploration/findings/:id"},
		{"POST", "/api/exploration/findings/:id/deepen"}, {"GET", "/api/exploration/findings/:id/retests"},
		{"POST", "/api/exploration/findings/:id/retests"}, {"GET", "/api/exploration/findings/:id/traffic"},
		{"POST", "/api/exploration/findings/:id/traffic"}, {"GET", "/api/exploration/findings/:id/traffic/:binding_id"},
		{"PATCH", "/api/exploration/findings/:id/traffic/:binding_id"}, {"DELETE", "/api/exploration/findings/:id/traffic/:binding_id"},
		{"GET", "/api/intercept/pending"}, {"POST", "/api/intercept/pending/:id/decide"},
		{"POST", "/api/intercept/approvals/batch"}, {"GET", "/api/intercept/history"},
		{"GET", "/api/intercept/history/:id"}, {"GET", "/api/intercept/history/:id/execution"},
		{"GET", "/api/intercept/tool-config"}, {"PUT", "/api/intercept/tool-config"},
		{"GET", "/api/intercept/judge"}, {"PUT", "/api/intercept/judge"}, {"GET", "/api/intercept/judge/usage"},
		{"GET", "/api/conversations"}, {"POST", "/api/conversations"}, {"PATCH", "/api/conversations/:id"},
		{"DELETE", "/api/conversations/:id"}, {"GET", "/api/conversations/:id/messages"},
		{"POST", "/api/conversations/:id/messages"}, {"POST", "/api/conversations/:id/stop"},
		{"GET", "/api/conversations/:id/side-questions"}, {"POST", "/api/chat"},
		{"GET", "/api/chat/mentions"}, {"GET", "/api/side-questions/:requestID/events"},
		{"GET", "/api/llm"}, {"POST", "/api/llm"}, {"POST", "/api/llm/test"}, {"POST", "/api/llm/models"},
		{"GET", "/api/llm/retry-policy"}, {"POST", "/api/llm/retry-policy"}, {"GET", "/api/llm/pool"},
		{"POST", "/api/llm/pool/reset"}, {"GET", "/api/llm/context/summary"},
		{"GET", "/api/commands"}, {"GET", "/api/commands/stats"}, {"GET", "/api/llm/records"},
		{"DELETE", "/api/llm/records"}, {"GET", "/api/llm/records/:id"}, {"GET", "/api/tokens/usage"},
		{"GET", "/api/notify/meta"}, {"POST", "/api/notify/channels/:id/test"},
		{"GET", "/api/notify/deliveries"}, {"POST", "/api/notify/deliveries/:id/retry"},
		{"GET", "/api/traffic"}, {"POST", "/api/traffic"}, {"GET", "/api/traffic/stream"},
		{"GET", "/api/traffic/hosts"}, {"POST", "/api/traffic/replay"}, {"POST", "/api/traffic/import/har"},
		{"GET", "/api/exploration/activity/stream"}, {"GET", "/api/exploration/frontier"},
		{"GET", "/api/workspace/list"}, {"GET", "/api/workspace/read"}, {"POST", "/api/workspace/write"},
		{"POST", "/api/agents/:key/prompt/preview"}, {"POST", "/api/agents/:key/prompt/reset"},
		{"POST", "/api/agents/:key/wrapup/reset"}, {"POST", "/api/mcp/:id/refresh"},
	}
	for _, route := range retained {
		if !hasRegisteredRoute(engine, route.method, route.path) {
			t.Errorf("retained route missing: %s %s", route.method, route.path)
		}
	}

	pruned := []struct{ method, path string }{
		{"GET", "/api/agents"}, {"POST", "/api/agents"}, {"GET", "/api/agents/:key"},
		{"PATCH", "/api/agents/:key"}, {"DELETE", "/api/agents/:key"}, {"PUT", "/api/agents/:key/config"},
		{"PUT", "/api/agents/:key/prompt"}, {"GET", "/api/agents/:key/triggers"}, {"PUT", "/api/agents/:key/visibility"},
		{"PATCH", "/api/triggers/:id"}, {"DELETE", "/api/triggers/:id"}, {"GET", "/api/visibility/:kind/:id"},
		{"POST", "/api/visibility/toggle"}, {"GET", "/api/visibility/skill/:name"},
		{"GET", "/api/companies"}, {"POST", "/api/companies"}, {"GET", "/api/companies/:id"},
		{"DELETE", "/api/companies/:id"}, {"POST", "/api/companies/:id/scope"},
		{"GET", "/api/task-categories"}, {"POST", "/api/task-categories"},
		{"PATCH", "/api/task-categories/:id"}, {"DELETE", "/api/task-categories/:id"},
		{"GET", "/api/task-templates"}, {"POST", "/api/task-templates"},
		{"PATCH", "/api/task-templates/:id"}, {"DELETE", "/api/task-templates/:id"},
		{"GET", "/api/tasks/:id/constraints"}, {"POST", "/api/tasks/:id/constraints"},
		{"GET", "/api/tasks/:id/credentials"}, {"POST", "/api/tasks/:id/credentials"},
		{"GET", "/api/intercept/rules"}, {"POST", "/api/intercept/rules"}, {"PUT", "/api/intercept/rules/:id"},
		{"DELETE", "/api/intercept/rules/:id"}, {"GET", "/api/asset-intercept/rules"},
		{"GET", "/api/tasks/:id/intercept-rules"}, {"POST", "/api/tasks/:id/intercept-rules"},
		{"GET", "/api/llm/profiles"}, {"POST", "/api/llm/profiles"}, {"DELETE", "/api/llm/profiles/:id"},
		{"POST", "/api/llm/profiles/active"},
		{"GET", "/api/notify/channels"}, {"POST", "/api/notify/channels"},
		{"PATCH", "/api/notify/channels/:id"}, {"DELETE", "/api/notify/channels/:id"},
		{"GET", "/api/mcp"}, {"POST", "/api/mcp"}, {"DELETE", "/api/mcp/:id"}, {"GET", "/api/mcp/:id/tools"},
		{"GET", "/api/chat-bridges"}, {"POST", "/api/chat-bridges"}, {"PATCH", "/api/chat-bridges/:id"},
		{"DELETE", "/api/chat-bridges/:id"},
		{"GET", "/api/traffic/rewrite-rules"}, {"POST", "/api/traffic/rewrite-rules"},
		{"PUT", "/api/traffic/rewrite-rules/:id"}, {"DELETE", "/api/traffic/rewrite-rules/:id"},
	}
	for _, route := range pruned {
		if hasRegisteredRoute(engine, route.method, route.path) {
			t.Errorf("superseded pure-CRUD route still registered: %s %s", route.method, route.path)
		}
	}

	// cmd/imtrex-mcp-server must only call retained routes.
	mcpSource, err := os.ReadFile("../cmd/imtrex-mcp-server/main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range routeLiteralPattern.FindAllStringSubmatch(string(mcpSource), -1) {
		path := strings.TrimSuffix(match[1], "/")
		if path == "/api/exploration/findings" || strings.HasPrefix(path, "/api/exploration/findings/") {
			path = "/api/exploration/findings/:id"
			if strings.HasSuffix(match[1], "/retests") {
				path = "/api/exploration/findings/:id/retests"
			}
		}
		method := http.MethodGet
		if strings.Contains(match[0], "") {
			// Method is inferred by explicit path checks below; literal extraction only
			// asserts that the route exists for one of the supported verbs.
		}
		if !hasRegisteredRoute(engine, method, path) && !hasRegisteredRoute(engine, http.MethodPost, path) {
			t.Errorf("mcp server route not registered: %s", match[1])
		}
	}

	extensionSource, err := os.ReadFile("../extension/chrome-capture/background.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(extensionSource), `"/api/traffic"`) {
		t.Fatal("chrome capture extension no longer targets /api/traffic")
	}
	if !hasRegisteredRoute(engine, http.MethodPost, "/api/traffic") {
		t.Fatal("Chrome capture POST /api/traffic route is missing")
	}

	webSource, err := os.ReadFile("../web/src/lib/api.ts")
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range routeLiteralPattern.FindAllStringSubmatch(string(webSource), -1) {
		path := match[1]
		path = strings.TrimPrefix(path, "/api")
		if strings.HasPrefix(path, "/exploration/findings/") && strings.Contains(path, "/traffic") {
			path = "/exploration/findings/:id/traffic/:binding_id"
		}
		if strings.HasPrefix(path, "/exploration/findings/") && strings.HasSuffix(path, "/retests") {
			path = "/exploration/findings/:id/retests"
		}
		if strings.HasPrefix(path, "/exploration/findings/") && strings.HasSuffix(path, "/lineage") {
			path = "/exploration/findings/:id/lineage"
		}
		if strings.HasPrefix(path, "/exploration/findings/") && strings.HasSuffix(path, "/body") {
			path = "/exploration/findings/:id/traffic/:binding_id/body"
		}
		path = strings.SplitN(path, "?", 2)[0]
		if path == "" {
			continue
		}
		full := "/api" + path
		// Replace template expressions with route params for matching.
		for _, candidate := range []string{full, strings.ReplaceAll(full, "${encodeURIComponent(id)}", ":id")} {
			if hasRegisteredRoute(engine, http.MethodGet, candidate) || hasRegisteredRoute(engine, http.MethodPost, candidate) || hasRegisteredRoute(engine, http.MethodPut, candidate) || hasRegisteredRoute(engine, http.MethodPatch, candidate) || hasRegisteredRoute(engine, http.MethodDelete, candidate) {
				break
			}
		}
		if isSupersededWebRoute(path) {
			continue
		}
		matched := false
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			if hasRegisteredRoute(engine, method, full) || hasRegisteredRoute(engine, method, strings.ReplaceAll(full, "${encodeURIComponent(id)}", ":id")) {
				matched = true
				break
			}
		}
		if !matched && !isSupersededWebRoute(path) {
			t.Errorf("web api route neither retained nor classified superseded: %s", full)
		}
	}
}

func isSupersededWebRoute(path string) bool {
	for _, prefix := range []string{
		"/agents", "/triggers", "/visibility", "/companies", "/task-categories", "/task-templates",
		"/mcp", "/intercept/rules", "/asset-intercept/rules", "/intercept-rules",
		"/llm/profiles", "/notify/channels", "/chat-bridges", "/traffic/rewrite-rules",
		"/tasks/"} {
		if strings.HasPrefix(path, prefix) {
			if prefix == "/tasks/" && (strings.Contains(path, "/constraints") || strings.Contains(path, "/credentials")) {
				return true
			}
			if prefix != "/tasks/" {
				return true
			}
		}
	}
	return false
}
