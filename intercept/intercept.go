// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID string) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ConvIDKey).(string)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string
// rules) and the argv pattern pre-parsed (nil for non-argv rules).
type compiledRule struct {
	db.InterceptRule
	re          *regexp.Regexp
	argvPattern []string
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[string]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[string]chan bool{}} }

func (p *pendingManager) add(id string) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id string, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id string) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID string, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.Store
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	pending      *pendingManager
	reviewer     Reviewer // nil = LLM fallback judge not wired
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	"ExecuteExtraTool",
}

// persistentChangeTools create or modify platform-persistent configuration.
// Their approvals are built-in hard brakes: Turbo Mode never auto-approves them.
var persistentChangeTools = map[string]bool{
	"create_skill": true, "update_skill_file": true,
	"create_custom_tool": true, "update_custom_tool": true,
	"create_mcp": true, "update_mcp": true,
}

func isPersistentChangeTool(toolName string) bool {
	return persistentChangeTools[toolName]
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.Store) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		switch r.MatchType {
		case "regex":
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				continue // skip rules with bad regex rather than crashing
			}
			cr.re = re
		case "argv":
			pattern := parsePatternWords(r.Pattern)
			if len(pattern) == 0 {
				continue // skip malformed argv rules rather than crashing
			}
			cr.argvPattern = pattern
		}
		out = append(out, cr)
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if json.Unmarshal([]byte(val), &names) != nil {
			i.enabledTools = map[string]bool{}
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	// Deferred custom and MCP tools are invoked through ExecuteExtraTool. Let the
	// wrapper enter the rule path; Match unwraps it to the inner tool and input.
	if name == "ExecuteExtraTool" || isPersistentChangeTool(name) {
		return true
	}
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		_ = i.loadLocked()
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return []string{}, nil
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        string
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           string
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
	// PossibleMatch marks an ask produced from an ambiguous shell match.
	PossibleMatch bool
	// DenyRuleMatch marks an ask where a deny rule also matched (including an
	// ask rule that outranks the deny match). Turbo never auto-approves these.
	DenyRuleMatch bool
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeMode             = "llm_judge_mode"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "allow"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool      `json:"enabled"`
	ProfileID         string    `json:"profile_id"` // empty = follow active/default
	Prompt            string    `json:"prompt"`
	Mode              JudgeMode `json:"mode"` // closed|freeform
	TimeoutSeconds    int       `json:"timeout_seconds"`
	FailAction        string    `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int       `json:"ask_timeout_seconds"`
	AskTimeoutAction  string    `json:"ask_timeout_action"` // allow|deny
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:           i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:         i.getSettingString(settingJudgeProfileID, ""),
		Mode:              JudgeMode(i.getSettingChoice(settingJudgeMode, string(JudgeModeClosed), string(JudgeModeClosed), string(JudgeModeFreeform))),
		TimeoutSeconds:    i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingString(key, def string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return strings.TrimSpace(v)
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, c.ProfileID); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	mode := c.Mode
	if mode != JudgeModeFreeform {
		mode = JudgeModeClosed
	}
	if err := i.db.SetSetting(settingJudgeMode, string(mode)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). On model error or an unparseable reply it
// falls back to the configured FailAction. Ask verdicts carry the human-approval
// timeout so the existing HandleAsk consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := i.judgeConfig()
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}

	mode := cfg.Mode
	if mode != JudgeModeFreeform {
		mode = JudgeModeClosed
	}
	cctx := withJudgeMode(ctx, mode)
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(cctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	tool, arguments = unwrapToolCall(tool, arguments)
	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	if mode == JudgeModeClosed {
		cfg.Prompt = ClosedJudgePrompt
	} else {
		cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	}
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "the review context is incomplete, manual confirmation is required: " + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		out = judgeFailureDecision(mode, cfg.FailAction, out.ProfileID, "model approval failed, applying the failure policy: "+err.Error())
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		failAction := cfg.FailAction
		if mode == JudgeModeClosed && out.Action == "" {
			failAction = "ask"
		}
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: failAction, Message: "the model output could not be parsed, applying the failure policy"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = ""
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != "" {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[model] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[model]") {
		out.Message = "[model] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "allow"
	case "deny":
		return "block"
	case "ask":
		return "escalate to manual approval"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		return Decision{}, false
	}
	if len(rules) == 0 {
		unwrappedTool, _ := unwrapToolCall(toolName, input)
		if isPersistentChangeTool(unwrappedTool) {
			return persistentChangeDecision(), true
		}
		return Decision{}, false
	}
	toolName, input = unwrapToolCall(toolName, input)
	for _, r := range rules {
		outcome := evaluateRule(r, toolName, input)
		if outcome == NoMatch {
			continue
		}
		action := effectiveRuleAction(r, outcome)
		msg := ruleMessage(r, outcome)
		configJSON, _ := json.Marshal(r.InterceptRule)
		decision := Decision{
			RuleName: r.Name, ConfigDigest: digestInput(configJSON),
			Action:         action,
			Message:        msg,
			RuleID:         r.ID,
			TimeoutEnabled: r.TimeoutEnabled,
			TimeoutSeconds: r.TimeoutSeconds,
			TimeoutAction:  r.TimeoutAction,
		}
		applyPossibleMatchSemantics(&decision, r, outcome)
		if action == "ask" {
			decision.PossibleMatch = outcome == PossibleMatch
			decision.DenyRuleMatch = matchedDenyRule(rules, toolName, input)
		}
		return decision, true
	}
	if isPersistentChangeTool(toolName) {
		return persistentChangeDecision(), true
	}
	return Decision{}, false
}

func persistentChangeDecision() Decision {
	return Decision{
		RuleName:       "built-in persistent-change approval",
		Action:         "ask",
		Message:        "creating or modifying custom tools, MCP servers, or skills requires operator approval",
		TimeoutEnabled: false,
	}
}

func matchedDenyRule(rules []compiledRule, toolName string, input []byte) bool {
	for _, r := range rules {
		if r.Action != "deny" {
			continue
		}
		if evaluateRule(r, toolName, input) != NoMatch {
			return true
		}
	}
	return false
}

func evaluateRule(r compiledRule, toolName string, input []byte) MatchOutcome {
	switch r.MatchType {
	case "argv":
		return evaluateArgvRule(r, toolName, input)
	case "regex", "string":
		return evaluateTextRule(r, toolName, input)
	default:
		return NoMatch
	}
}

func evaluateArgvRule(r compiledRule, toolName string, input []byte) MatchOutcome {
	if len(r.argvPattern) == 0 {
		return NoMatch
	}
	// Code-owned denylist: an argv allow rule for an interpreter or scanner that
	// can execute arbitrary code is ignored at match time as well as creation.
	if r.Action == "allow" && db.ArgvProgramDenied(r.argvPattern[0]) {
		return NoMatch
	}
	command, ok := commandFromInput(toolName, input)
	if !ok {
		return NoMatch
	}
	commands, parseOutcome := ParseArgv(command)
	flexible := r.Action != "allow"
	for _, candidate := range commands {
		if argvPrefixMatch(r.argvPattern, candidate, flexible) {
			return Match
		}
	}
	if parseOutcome == PossibleMatch && r.Action != "allow" {
		return PossibleMatch
	}
	return NoMatch
}

func evaluateTextRule(r compiledRule, toolName string, input []byte) MatchOutcome {
	if r.MatchTarget == "tool_name" {
		if textRuleMatches(r, toolName) {
			return Match
		}
		return NoMatch
	}
	if r.MatchTarget != "tool_input" {
		return NoMatch
	}
	command, isShell := commandFromInput(toolName, input)
	if !isShell {
		if textRuleMatches(r, string(input)) {
			return Match
		}
		return NoMatch
	}
	// Allow rules match ONLY the raw command exactly as written; deny and ask
	// rules also inspect the decoded simple-command string so quoting, escapes
	// and wrappers cannot hide the command.
	if r.Action == "allow" {
		if textRuleMatches(r, command) {
			return Match
		}
		return NoMatch
	}
	if textRuleMatches(r, command) {
		return Match
	}
	decoded, _ := DecodeCommand(command)
	if decoded != command && textRuleMatches(r, decoded) {
		return Match
	}
	return NoMatch
}

func textRuleMatches(r compiledRule, subject string) bool {
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

func effectiveRuleAction(r compiledRule, outcome MatchOutcome) string {
	if outcome == PossibleMatch && r.Action == "deny" {
		return "ask"
	}
	return r.Action
}

func ruleMessage(r compiledRule, outcome MatchOutcome) string {
	if outcome == PossibleMatch {
		base := r.Message
		if base == "" {
			base = "interception rule [" + r.Name + "] may match a runtime-computed command"
		}
		return "possible match: " + base
	}
	if r.Message != "" {
		return r.Message
	}
	return defaultMessage(r.Action, r.Name)
}

func applyPossibleMatchSemantics(decision *Decision, r compiledRule, outcome MatchOutcome) {
	if outcome != PossibleMatch {
		return
	}
	decision.TimeoutEnabled = true
	if decision.TimeoutSeconds <= 0 {
		decision.TimeoutSeconds = 60
	}
	if r.Action == "deny" || decision.TimeoutAction == "" {
		decision.TimeoutAction = "deny"
	}
}

func commandFromInput(toolName string, input []byte) (string, bool) {
	var payload struct {
		Command string `json:"command"`
		Text    string `json:"text"`
	}
	switch toolName {
	case "Bash", "shell_open":
		if json.Unmarshal(input, &payload) != nil {
			return "", false
		}
		return payload.Command, true
	case "shell_send":
		if json.Unmarshal(input, &payload) != nil {
			return "", false
		}
		return payload.Text, true
	default:
		return "", false
	}
}

func unwrapToolCall(toolName string, input []byte) (string, []byte) {
	if toolName != "ExecuteExtraTool" {
		return toolName, input
	}
	var payload struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if json.Unmarshal(input, &payload) != nil || payload.ToolName == "" {
		return toolName, input
	}
	params := payload.Params
	if len(params) == 0 {
		params = []byte("{}")
	}
	return payload.ToolName, params
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "interception rule [" + name + "] forbids running this tool"
	case "ask":
		return "interception rule [" + name + "] requires user approval, please wait"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID string, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	risk := string(ScoreRisk(toolName, input))
	id, err := i.db.CreateDecidedInterceptWithMeta(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, decisionDecidedBy(dec), risk, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

func decisionDecidedBy(dec Decision) string {
	if dec.RuleID != "" {
		return "rule"
	}
	if strings.HasPrefix(strings.ToLower(dec.Message), "[model]") {
		return "model"
	}
	return "system"
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID string, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	risk := string(ScoreRisk(toolName, input))
	pendingID, err := i.db.CreateInterceptPendingWithRisk(ruleID, convID, taskID, agentName, toolName, input, dec.Message, risk, audit)
	if err != nil {
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	// Turbo Mode auto-approves routine ask approvals with decided_by="turbo", but
	// it never overrides the three hard brakes:
	//   (a) deny rule matches and possible-match asks, including an ask rule that
	//       outranks a matching deny rule;
	//   (b) tool calls whose target matches a blocked IP or domain;
	//   (c) built-in persistent-change approvals for custom tools, MCP servers
	//       and skills.
	// Any lookup error also skips Turbo so the request waits for a human operator.
	if i.shouldAutoApproveAsk(ctx, taskID, dec, toolName, input) {
		resolved, resolveErr := i.db.ResolveInterceptWithDecidedBy(pendingID, "allowed", "allow", "auto-approved by turbo mode", "turbo")
		if resolveErr != nil || !resolved {
			return false
		}
		return true
	}
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval (#%s)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != "" {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveInterceptWithDecidedBy(pendingID, "denied", "deny", "work cancelled", "system")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveInterceptWithDecidedBy(pendingID, "timeout", action, "approval timed out, applying the timeout policy", "system")
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveInterceptWithDecidedBy(pendingID, "denied", "deny", "work cancelled", "system")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
		return false
	}
}

func (i *Interceptor) shouldAutoApproveAsk(ctx context.Context, taskID string, dec Decision, toolName string, input []byte) bool {
	if dec.Action != "ask" || i.db == nil || strings.TrimSpace(taskID) == "" {
		return false
	}
	toolName, input = unwrapToolCall(toolName, input)
	if isPersistentChangeTool(toolName) {
		return false
	}
	if dec.PossibleMatch || dec.DenyRuleMatch || strings.HasPrefix(strings.ToLower(dec.Message), "possible match:") {
		return false
	}
	turbo, err := i.db.TaskTurboEnabled(ctx, taskID)
	if err != nil || !turbo {
		return false
	}
	return !i.targetsBlocked(ctx, taskID, toolName, input)
}

// targetsBlocked fails closed when block rules cannot be read. It matches only
// the literal targets in the tool call and never resolves a hostname.
func (i *Interceptor) targetsBlocked(ctx context.Context, taskID string, toolName string, input []byte) bool {
	targets := ExtractTargets(toolTargetText(toolName, input))
	if len(targets) == 0 {
		return false
	}
	blockRules, _, err := i.db.TargetAssetRules(ctx, taskID)
	if err != nil {
		return true
	}
	if len(blockRules) == 0 {
		return false
	}
	for _, target := range targets {
		domains, ips, urls := targetCandidates(target)
		if _, _, hit := db.MatchAssetInterceptRules(blockRules, domains, ips, urls); hit {
			return true
		}
	}
	return false
}

func toolTargetText(toolName string, input []byte) string {
	switch toolName {
	case "Bash", "shell_open":
		var payload struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &payload) == nil && payload.Command != "" {
			return payload.Command
		}
	case "shell_send":
		var payload struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(input, &payload) == nil && payload.Text != "" {
			return payload.Text
		}
	case "WebFetch":
		var payload struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &payload) == nil && payload.URL != "" {
			return payload.URL
		}
	}
	return string(input)
}

var ErrAlreadyDecided = errors.New("this approval has already been handled or does not exist, please refresh the records")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID string, allowed bool) error {
	return i.DecideWithNote(pendingID, allowed, "")
}

// DecideWithNote resolves a pending request with an optional human note.
func (i *Interceptor) DecideWithNote(pendingID string, allowed bool, note string) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "denied by a human"
	if allowed {
		action, reason = "allow", "allowed by a human"
	}
	if trimmed := strings.TrimSpace(note); trimmed != "" {
		reason += ": " + trimmed
	}
	resolved, err := i.db.ResolveInterceptWithDecidedBy(pendingID, status, action, reason, "human")
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
