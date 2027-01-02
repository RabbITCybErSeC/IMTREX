package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/egress"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/internal/urlguard"
)

func (s *Server) targetGateForContext(ctx context.Context) (*intercept.TargetGate, intercept.TargetScope) {
	if gate, scope := intercept.TargetGateFromContext(ctx); gate != nil {
		return gate, scope
	}
	scope := intercept.TargetScope{
		TaskID:         agent.RunInfoFrom(ctx).TaskID,
		ConversationID: intercept.ConvIDFromContext(ctx),
	}
	if s == nil || s.m == nil || s.m.pg == nil || (scope.TaskID == "" && scope.ConversationID == "") {
		return nil, scope
	}
	return intercept.NewTargetGate(s.m.pg, nil), scope
}

func (s *Server) checkTargetGateText(ctx context.Context, text string) error {
	gate, scope := s.targetGateForContext(ctx)
	if gate == nil {
		return nil
	}
	targets := intercept.ExtractTargets(text)
	if len(targets) == 0 {
		return nil
	}
	_, err := gate.CheckTargets(ctx, scope, targets)
	return err
}

// This file implements the custom tool executor (docs/custom-tool-design.md). A tools row with system=false is dispatched by
// kind: command (render the command -> reuse Bash's underlying run), script (Python only; write a temporary file,
// stdin = the arguments JSON + env TOOL_*, using the configured interpreter), http (a native request with an optional proxy). Unlike the traffic/orchestration tools
// these need no seeding (they are already in the tools table); they are injected through hostTools and filtered by binding.

// ---------- custom tool CRUD ----------

var reToolKey = reAgentKey // the same rule as an agent key: a lowercase letter first, then lowercase letters/digits/underscores

// ---------- the Python interpreter (detection + storage + override) ----------

const settingPythonInterp = "python_interpreter"

// detectPython finds a python interpreter absolute path (python3 preferred).
func detectPython() string {
	for _, c := range []string{"python3", "python"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

// pythonInterpreter resolves the interpreter: user-set > stored auto-detect > live
// detect. "" only when truly none found.
func (s *Server) pythonInterpreter() string {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return detectPython()
}

// seedPythonInterpreter stores the auto-detected interpreter on startup if unset
// (never clobbers a user-set value).
func (s *Server) seedPythonInterpreter() {
	if v, ok, _ := s.m.pg.GetSetting(settingPythonInterp); ok && strings.TrimSpace(v) != "" {
		return
	}
	if p := detectPython(); p != "" {
		_ = s.m.pg.SetSetting(settingPythonInterp, p)
		log.Printf("[custom-tool] automatically detected the python interpreter: %s", p)
	}
}

// ---------- the exec spec ----------

type commandExec struct {
	Command   string `json:"command"`
	TimeoutMs int    `json:"timeout_ms"`
}
type scriptExec struct {
	Code      string `json:"code"`
	TimeoutMs int    `json:"timeout_ms"`
}
type httpExec struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	TimeoutMs         int               `json:"timeout_ms"`
	Proxy             string            `json:"proxy"`
	UseRecordingProxy bool              `json:"use_recording_proxy"`
}

func timeoutOr(ms, def int) time.Duration {
	if ms <= 0 {
		return time.Duration(def) * time.Millisecond
	}
	return time.Duration(ms) * time.Millisecond
}

// ---------- generic tool construction ----------

// customTools builds CoreTools for every user-defined (system=false) tool row.
// shell-kind tools are environment hints only — they surface in the Bash tool
// description via ToolResolve and do NOT create callable tool entries here.
func (s *Server) customTools() ([]actool.CoreTool, error) {
	rows, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(rows))
	for _, t := range rows {
		if t.Kind == "shell" {
			continue // shell hints are handled by ToolResolve → Bash description
		}
		out = append(out, s.buildCustomTool(t))
	}
	return out, nil
}

// buildCustomTool turns one custom-tool row into a CoreTool. Empty schema → a thin
// {args:string} (a thin shell tool), so command/http templates can use {args}.
func (s *Server) buildCustomTool(t *db.Tool) actool.CoreTool {
	schema := ensureSchema(t.Schema)
	key, kind, execRaw := t.Key, t.Kind, t.Exec
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var params map[string]any
		if len(in) > 0 {
			_ = json.Unmarshal(in, &params)
		}
		if params == nil {
			params = map[string]any{}
		}
		switch kind {
		case "command":
			return s.runCommandTool(ctx, execRaw, params, tc)
		case "script":
			return s.runScriptTool(ctx, key, execRaw, params, tc)
		case "http":
			return s.runHTTPTool(ctx, execRaw, params, tc)
		default:
			return actool.Errorf("unknown custom tool type: " + kind), nil
		}
	}
	return actool.Build(actool.Spec{
		Name: key, Description: t.Description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// hasSchemaProps reports whether raw is a JSON-Schema object with ≥1 property.
// http tools require an explicit schema (the auto {args} shell can't name the
// {param} placeholders in URL/headers/body), so an empty schema is rejected.
func hasSchemaProps(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	props, _ := m["properties"].(map[string]any)
	return len(props) > 0
}

// ensureSchema returns the tool's schema, or a thin {args:string} when none given.
func ensureSchema(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	props, _ := m["properties"].(map[string]any)
	if len(props) > 0 {
		return m
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"args": map[string]any{"type": "string", "description": "the command/arguments (free text)"},
		},
	}
}

// ---------- command: render the command -> reuse Bash's underlying run ----------

func (s *Server) runCommandTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec commandExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Command) == "" {
		return actool.Errorf("command is empty"), nil
	}
	cmd := renderTemplate(spec.Command, params, shellQuote)
	if err := s.checkTargetGateText(ctx, cmd); err != nil {
		return actool.Errorf(intercept.TargetGateBlockMessage(err)), nil
	}
	// Reuse the same underlying run Bash uses (through Bash CoreTool.Call): it inherits the security floor/timeout/
	// proxy env/output overflow handling automatically. The tool sits alongside Bash and shares the same underlying code, without the model having to go through the Bash tool.
	bashIn, _ := json.Marshal(map[string]any{"command": cmd})
	if spec.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 120000))
		defer cancel()
	}
	return actool.NewBash().Call(ctx, bashIn, tc)
}

// ---------- script (Python only): a temporary file + stdin JSON + env ----------

func (s *Server) runScriptTool(ctx context.Context, key string, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec scriptExec
	_ = json.Unmarshal(execRaw, &spec)
	if strings.TrimSpace(spec.Code) == "" {
		return actool.Errorf("the script code is empty"), nil
	}
	if gate, scope := s.targetGateForContext(ctx); gate != nil {
		paramsJSON, _ := json.Marshal(params)
		targets := intercept.ExtractTargets(spec.Code + "\n" + string(paramsJSON))
		if len(targets) > 0 {
			if _, err := gate.CheckTargets(ctx, scope, targets); err != nil {
				return actool.Errorf(intercept.TargetGateBlockMessage(err)), nil
			}
		}
	}
	interp := s.pythonInterpreter()
	if interp == "" {
		return actool.Errorf("no python interpreter is configured or detected (set one in the system settings)"), nil
	}
	workDir := s.m.dir
	var sessionEnv []string
	if tc != nil {
		if tc.WorkingDir != "" {
			workDir = tc.WorkingDir
		}
		sessionEnv = tc.Env
	}
	body, err := execPython(ctx, interp, key, spec.Code, params, workDir, sessionEnv, timeoutOr(spec.TimeoutMs, 120000))
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(actool.Capture(tc, body)), nil
}

// execPython writes the code to a temp .py under workDir/.tools, runs it via interp
// with the params JSON on stdin + scalar params mirrored to TOOL_<NAME> env, and
// returns combined stdout+stderr (with a timeout/exit note). Standalone + testable.
func execPython(ctx context.Context, interp, key, code string, params map[string]any, workDir string, sessionEnv []string, timeout time.Duration) (string, error) {
	toolsDir := filepath.Join(workDir, ".tools")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(toolsDir, key+"-*.py")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(code); err != nil {
		f.Close()
		return "", err
	}
	f.Close()

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{tmp}
	if pythonSupportsSafePath(interp) {
		// -P keeps the script's directory (and cwd) off sys.path, so files under
		// the workspace cannot shadow the standard library.
		args = []string{"-P", tmp}
	}
	c := exec.CommandContext(runCtx, interp, args...)
	c.Dir = workDir
	c.Env = append(os.Environ(), sessionEnv...) // the session's proxy env
	for k, v := range params {                  // scalar parameters are mirrored into TOOL_<NAME>
		if sv, ok := scalarStr(v); ok {
			c.Env = append(c.Env, "TOOL_"+strings.ToUpper(k)+"="+sv)
		}
	}
	pj, _ := json.Marshal(params)
	c.Stdin = bytes.NewReader(pj) // the arguments JSON goes through stdin
	out, err := c.CombinedOutput()
	body := string(out)
	if runCtx.Err() == context.DeadlineExceeded {
		body += "\n... [terminated on timeout] ..."
	} else if err != nil {
		body += "\n[exit: " + err.Error() + "]"
	}
	return body, nil
}

// pythonSafePathSupport caches whether an interpreter understands -P (3.11+).
var pythonSafePathSupport sync.Map

func pythonSupportsSafePath(interp string) bool {
	if cached, ok := pythonSafePathSupport.Load(interp); ok {
		return cached.(bool)
	}
	supported := false
	if out, err := exec.Command(interp, "--version").CombinedOutput(); err == nil {
		fields := strings.Fields(string(out))
		version := ""
		for index, field := range fields {
			if strings.Contains(strings.ToLower(field), "python") && index+1 < len(fields) {
				version = fields[index+1]
				break
			}
		}
		parts := strings.Split(version, ".")
		if len(parts) >= 2 {
			major, majorErr := strconv.Atoi(parts[0])
			minor, minorErr := strconv.Atoi(parts[1])
			if majorErr == nil && minorErr == nil && (major > 3 || (major == 3 && minor >= 11)) {
				supported = true
			}
		}
	}
	pythonSafePathSupport.Store(interp, supported)
	return supported
}

// ---------- http: a native request + a proxy ----------

func (s *Server) runHTTPTool(ctx context.Context, execRaw json.RawMessage, params map[string]any, tc *actool.ToolContext) (actool.Result, error) {
	var spec httpExec
	_ = json.Unmarshal(execRaw, &spec)
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = "GET"
	}
	rawURL := renderTemplate(spec.URL, params, identity)
	if strings.TrimSpace(rawURL) == "" {
		return actool.Errorf("the http url is empty"), nil
	}
	if err := urlguard.ValidateHTTPToolURL(spec.URL, rawURL, len(spec.Headers) > 0); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	gate, scope := s.targetGateForContext(ctx)
	if gate != nil {
		target, err := intercept.ParseURLTarget(rawURL)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		targets := []intercept.Target{target}
		proxyText := strings.TrimSpace(spec.Proxy)
		if spec.UseRecordingProxy && s.m != nil {
			if address := s.m.ProxyAddr(); address != "" {
				proxyText = "http://" + address
			}
		}
		if proxyText != "" {
			if !strings.Contains(proxyText, "://") {
				proxyText = "http://" + proxyText
			}
			proxyTarget, err := intercept.ParseURLTarget(proxyText)
			if err != nil {
				return actool.Errorf("invalid proxy URL: " + err.Error()), nil
			}
			targets = append(targets, proxyTarget)
		}
		if _, err := gate.CheckTargets(ctx, scope, targets); err != nil {
			return actool.Errorf(intercept.TargetGateBlockMessage(err)), nil
		}
	}
	var bodyReader io.Reader
	if spec.Body != "" {
		bodyReader = strings.NewReader(renderTemplate(spec.Body, params, identity))
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutOr(spec.TimeoutMs, 30000))
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, method, rawURL, bodyReader)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	for k, v := range spec.Headers {
		req.Header.Set(k, renderTemplate(v, params, identity))
	}
	client := &http.Client{
		Timeout:       timeoutOr(spec.TimeoutMs, 30000),
		CheckRedirect: urlguard.CheckSameOriginRedirect,
	}
	tr := s.httpProxyTransport(spec)
	if gate != nil {
		if tr == nil {
			tr = gate.PinnedTransport(scope, nil)
		} else {
			tr.DialContext = (&intercept.PinnedDialer{Gate: gate, Scope: scope}).DialContext
		}
		client.Transport = tr
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := gate.CheckRedirect(scope, req, via); err != nil {
				return err
			}
			return urlguard.CheckSameOriginRedirect(req, via)
		}
	} else if tr != nil {
		client.Transport = tr
	}
	var resp *http.Response
	proxyURL := strings.TrimSpace(spec.Proxy)
	if spec.UseRecordingProxy && s.m != nil {
		if address := s.m.ProxyAddr(); address != "" {
			proxyURL = "http://" + address
		}
	}
	if egress.IsRecordingProxy(proxyURL) {
		egress.MarkPaceRequest(req.Header)
		resp, err = client.Do(req)
	} else {
		resp, err = egress.Default().Do(runCtx, client, req)
	}
	if err != nil {
		return actool.Errorf("the request failed: " + err.Error()), nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := map[string]any{"status": resp.StatusCode, "body": string(respBody)}
	b, _ := json.Marshal(out)
	return actool.Text(actool.Capture(tc, string(b))), nil
}

// httpProxyTransport builds a Transport for the http tool's proxy config, or nil
// (direct). use_recording_proxy routes through the recording proxy + trusts its CA.
func (s *Server) httpProxyTransport(spec httpExec) *http.Transport {
	proxyStr := strings.TrimSpace(spec.Proxy)
	var caFile string
	if spec.UseRecordingProxy {
		if addr := s.m.ProxyAddr(); addr != "" {
			proxyStr = "http://" + addr
			caFile = s.m.ProxyCACert()
		}
	}
	if proxyStr == "" {
		return nil
	}
	pu, err := url.Parse(proxyStr)
	if err != nil {
		return nil
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return tr
}

// ---------- helpers ----------

func identity(s string) string { return s }

// shellQuote single-quotes a value for safe shell interpolation.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// renderTemplate replaces {name} placeholders with each param's rendered value.
func renderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	out := tmpl
	for k, v := range params {
		out = strings.ReplaceAll(out, "{"+k+"}", quote(valToStr(v)))
	}
	return out
}

// valToStr renders a param value: scalars as-is, arrays/objects as compact JSON.
func valToStr(v any) string {
	if sv, ok := scalarStr(v); ok {
		return sv
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scalarStr returns (string, true) for scalar values, ("", false) for arrays/objects.
func scalarStr(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return fmt.Sprintf("%t", x), true
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x)), true
		}
		return fmt.Sprintf("%g", x), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
