package traffic

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// RewriteRule is one declarative capture-proxy rewrite rule. Rules are stored
// encrypted in PostgreSQL and compiled into an immutable snapshot for the proxy
// hot path.
type RewriteRule struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	Priority  int       `json:"priority"`
	Phase     string    `json:"phase"`
	Matchers  []Matcher `json:"matchers"`
	Actions   []Action  `json:"actions"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// Matcher selects requests or responses. All matchers in a rule must match.
type Matcher struct {
	Type   string `json:"type"`
	Name   string `json:"name,omitempty"`
	Header string `json:"header,omitempty"`
	Value  string `json:"value,omitempty"`
	Regex  bool   `json:"regex,omitempty"`
	Negate bool   `json:"negate,omitempty"`
}

// Action mutates a matched request or response.
type Action struct {
	Type      string `json:"type"`
	Header    string `json:"header,omitempty"`
	Name      string `json:"name,omitempty"`
	Regex     string `json:"regex,omitempty"`
	Value     string `json:"value,omitempty"`
	Sensitive bool   `json:"sensitive,omitempty"`
}

// CompiledRuleSet is the immutable, regex-prepared rule snapshot swapped into
// the proxy with one atomic pointer store.
type CompiledRuleSet struct {
	Request  []compiledRule
	Response []compiledRule
}

type compiledRule struct {
	id       int64
	priority int
	matchers []compiledMatcher
	actions  []compiledAction
}

type compiledMatcher struct {
	matcher Matcher
	pattern *regexp.Regexp
}

type compiledAction struct {
	action  Action
	pattern *regexp.Regexp
}

const (
	RewritePhaseRequest  = "request"
	RewritePhaseResponse = "response"

	MaxRewriteRules        = 100
	MaxEnabledRewriteRules = 50

	MaskedRewriteActionValue = "********"

	MaxRewriteResponseBytes = 5 << 20

	MaxOriginalRewriteSnapshots     = 1024
	MaxOriginalRewriteSnapshotBytes = 64 << 20

	rewriteRedactedValue = "[redacted]"
)

var (
	rewriteMatcherTypes = map[string]bool{
		"host": true, "method": true, "path": true, "header": true, "query": true, "status": true,
	}
	rewriteActionTypes = map[string]bool{
		"set_header": true, "add_header": true, "remove_header": true, "replace_header": true,
		"replace_body": true, "set_query": true, "remove_query": true,
	}
)

func isRewriteHeaderAction(actionType string) bool {
	switch actionType {
	case "set_header", "add_header", "remove_header", "replace_header":
		return true
	default:
		return false
	}
}

func isRewriteQueryAction(actionType string) bool {
	return actionType == "set_query" || actionType == "remove_query"
}

// NormalizeRewriteRule trims identifiers and lower-cases enumerations without
// altering regexes or action values.
func NormalizeRewriteRule(rule RewriteRule) RewriteRule {
	rule.Name = strings.TrimSpace(rule.Name)
	rule.Phase = strings.ToLower(strings.TrimSpace(rule.Phase))
	if rule.Matchers != nil {
		matchers := make([]Matcher, len(rule.Matchers))
		for index, matcher := range rule.Matchers {
			matcher.Type = strings.ToLower(strings.TrimSpace(matcher.Type))
			matcher.Name = strings.TrimSpace(matcher.Name)
			matcher.Header = strings.TrimSpace(matcher.Header)
			if matcher.Name == "" {
				matcher.Name = matcher.Header
			}
			matcher.Header = ""
			matchers[index] = matcher
		}
		rule.Matchers = matchers
	}
	if rule.Actions != nil {
		actions := make([]Action, len(rule.Actions))
		for index, action := range rule.Actions {
			action.Type = strings.ToLower(strings.TrimSpace(action.Type))
			action.Header = strings.TrimSpace(action.Header)
			action.Name = strings.TrimSpace(action.Name)
			if isRewriteHeaderAction(action.Type) && action.Header == "" {
				action.Header = action.Name
			}
			if isRewriteQueryAction(action.Type) && action.Name == "" {
				action.Name = action.Header
			}
			actions[index] = action
		}
		rule.Actions = actions
	}
	return rule
}

// ValidateRewriteRule checks one normalized rule's structure and regexes.
func ValidateRewriteRule(rule RewriteRule) error {
	if rule.Name == "" {
		return errors.New("rewrite rule name is required")
	}
	if len(rule.Name) > 200 {
		return errors.New("rewrite rule name is too long")
	}
	if rule.Phase != RewritePhaseRequest && rule.Phase != RewritePhaseResponse {
		return errors.New("rewrite rule phase must be request or response")
	}
	if len(rule.Matchers) == 0 {
		return errors.New("a rewrite rule needs at least one matcher")
	}
	if len(rule.Actions) == 0 {
		return errors.New("a rewrite rule needs at least one action")
	}
	for index, matcher := range rule.Matchers {
		if err := validateRewriteMatcher(rule.Phase, matcher); err != nil {
			return fmt.Errorf("matcher %d: %w", index+1, err)
		}
	}
	for index, action := range rule.Actions {
		if err := validateRewriteAction(rule.Phase, action); err != nil {
			return fmt.Errorf("action %d: %w", index+1, err)
		}
	}
	return nil
}

func validateRewriteMatcher(phase string, matcher Matcher) error {
	if !rewriteMatcherTypes[matcher.Type] {
		return fmt.Errorf("unsupported matcher type %q", matcher.Type)
	}
	if matcher.Regex && matcher.Value == "" {
		return errors.New("a regex matcher needs a value")
	}
	if matcher.Regex {
		if _, err := regexp.Compile(matcher.Value); err != nil {
			return fmt.Errorf("invalid matcher regex: %w", err)
		}
	}
	switch matcher.Type {
	case "host", "method", "path":
		if matcher.Value == "" {
			return fmt.Errorf("%s matcher needs a value", matcher.Type)
		}
	case "status":
		if phase != RewritePhaseResponse {
			return errors.New("status matcher is only available in the response phase")
		}
		if matcher.Value == "" {
			return errors.New("status matcher needs a value")
		}
		if !matcher.Regex && !validRewriteStatusPattern(matcher.Value) {
			return fmt.Errorf("invalid status matcher value %q", matcher.Value)
		}
	case "header":
		if matcher.Name == "" || !isHTTPToken(matcher.Name) {
			return errors.New("header matcher needs a valid header name")
		}
	case "query":
		if matcher.Name == "" {
			return errors.New("query matcher needs a parameter name")
		}
	}
	return nil
}

func validRewriteStatusPattern(value string) bool {
	if len(value) == 3 && (value[0] >= '1' && value[0] <= '5') && strings.EqualFold(value[1:], "xx") {
		return true
	}
	_, err := strconv.Atoi(value)
	return err == nil
}

func validateRewriteAction(phase string, action Action) error {
	if !rewriteActionTypes[action.Type] {
		return fmt.Errorf("unsupported action type %q", action.Type)
	}
	if isRewriteQueryAction(action.Type) && phase != RewritePhaseRequest {
		return errors.New("query actions are only available in the request phase")
	}
	switch action.Type {
	case "set_header", "add_header", "remove_header":
		if action.Header == "" || !isHTTPToken(action.Header) {
			return errors.New("header action needs a valid header name")
		}
	case "replace_header":
		if action.Header == "" || !isHTTPToken(action.Header) {
			return errors.New("header action needs a valid header name")
		}
		if action.Regex == "" {
			return errors.New("replace_header needs a regex")
		}
	case "replace_body":
		if action.Regex == "" {
			return errors.New("replace_body needs a regex")
		}
	case "set_query", "remove_query":
		if actionName := rewriteQueryActionName(action); actionName == "" {
			return errors.New("query action needs a parameter name")
		}
	}
	if action.Type == "replace_header" || action.Type == "replace_body" {
		if _, err := regexp.Compile(action.Regex); err != nil {
			return fmt.Errorf("invalid action regex: %w", err)
		}
	}
	if action.Sensitive {
		if action.Type == "remove_header" || action.Type == "remove_query" {
			return fmt.Errorf("%s cannot be sensitive", action.Type)
		}
		if action.Value == "" {
			return errors.New("a sensitive action needs a value")
		}
	}
	return nil
}

func rewriteQueryActionName(action Action) string {
	if action.Name != "" {
		return action.Name
	}
	return action.Header
}

// MaskRewriteRule returns a copy whose sensitive action values are replaced by
// the fixed mask so reads never reveal stored secrets.
func MaskRewriteRule(rule RewriteRule) RewriteRule {
	masked := rule
	masked.Matchers = append([]Matcher{}, rule.Matchers...)
	masked.Actions = make([]Action, len(rule.Actions))
	for index, action := range rule.Actions {
		if action.Sensitive {
			action.Value = MaskedRewriteActionValue
		}
		masked.Actions[index] = action
	}
	return masked
}

// ResolveSensitiveActions preserves stored sensitive values when an update
// echoes the mask (or omits the value) for an action with the same type, header
// and regex. Keeping a stored secret while retargeting the host matcher is
// refused so a masked edit can never silently point a credential at a new host.
func ResolveSensitiveActions(incoming, existing RewriteRule) (RewriteRule, error) {
	resolved := incoming
	resolved.Actions = append([]Action{}, incoming.Actions...)
	keptStoredValue := false
	for index := range resolved.Actions {
		action := &resolved.Actions[index]
		if !action.Sensitive {
			continue
		}
		if action.Value != "" && action.Value != MaskedRewriteActionValue {
			continue
		}
		matched := -1
		for previousIndex, previous := range existing.Actions {
			if !previous.Sensitive {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(previous.Type), strings.TrimSpace(action.Type)) &&
				strings.EqualFold(strings.TrimSpace(previous.Header), strings.TrimSpace(action.Header)) &&
				previous.Regex == action.Regex {
				matched = previousIndex
				break
			}
		}
		if matched < 0 {
			return incoming, fmt.Errorf("sensitive action %d needs a value", index+1)
		}
		action.Value = existing.Actions[matched].Value
		keptStoredValue = true
	}
	if keptStoredValue && rewriteHostMatchersFingerprint(incoming.Matchers) != rewriteHostMatchersFingerprint(existing.Matchers) {
		return incoming, errors.New("cannot change the host matcher while keeping a stored sensitive value; provide the value again")
	}
	return resolved, nil
}

func rewriteHostMatchersFingerprint(matchers []Matcher) string {
	var entries []string
	for _, matcher := range matchers {
		if !strings.EqualFold(strings.TrimSpace(matcher.Type), "host") {
			continue
		}
		entries = append(entries, strings.Join([]string{
			strings.TrimSpace(matcher.Value),
			strconv.FormatBool(matcher.Regex),
			strconv.FormatBool(matcher.Negate),
			strings.TrimSpace(matcher.Name),
		}, "\x00"))
	}
	sort.Strings(entries)
	return strings.Join(entries, "\x01")
}

// CompileRuleSet validates every rule and compiles the enabled ones into an
// immutable snapshot. Higher priority rules run first; equal priorities keep
// ascending ID order.
func CompileRuleSet(rules []RewriteRule) (*CompiledRuleSet, error) {
	if len(rules) > MaxRewriteRules {
		return nil, fmt.Errorf("at most %d rewrite rules are allowed", MaxRewriteRules)
	}
	enabled := 0
	for _, rule := range rules {
		if rule.Enabled {
			enabled++
		}
	}
	if enabled > MaxEnabledRewriteRules {
		return nil, fmt.Errorf("at most %d enabled rewrite rules are allowed", MaxEnabledRewriteRules)
	}
	set := &CompiledRuleSet{}
	for _, raw := range rules {
		rule := NormalizeRewriteRule(raw)
		if err := ValidateRewriteRule(rule); err != nil {
			return nil, fmt.Errorf("rewrite rule %q: %w", rule.Name, err)
		}
		if !rule.Enabled {
			continue
		}
		compiled, err := compileRewriteRule(rule)
		if err != nil {
			return nil, err
		}
		if rule.Phase == RewritePhaseRequest {
			set.Request = append(set.Request, compiled)
		} else {
			set.Response = append(set.Response, compiled)
		}
	}
	sortCompiledRules(set.Request)
	sortCompiledRules(set.Response)
	return set, nil
}

func sortCompiledRules(rules []compiledRule) {
	sort.SliceStable(rules, func(first, second int) bool {
		if rules[first].priority != rules[second].priority {
			return rules[first].priority > rules[second].priority
		}
		return rules[first].id < rules[second].id
	})
}

func compileRewriteRule(rule RewriteRule) (compiledRule, error) {
	compiled := compiledRule{id: rule.ID, priority: rule.Priority}
	for _, matcher := range rule.Matchers {
		entry := compiledMatcher{matcher: matcher}
		if matcher.Regex {
			pattern, err := regexp.Compile(matcher.Value)
			if err != nil {
				return compiled, fmt.Errorf("rewrite rule %q matcher: %w", rule.Name, err)
			}
			entry.pattern = pattern
		}
		compiled.matchers = append(compiled.matchers, entry)
	}
	for _, action := range rule.Actions {
		entry := compiledAction{action: action}
		if action.Type == "replace_header" || action.Type == "replace_body" {
			pattern, err := regexp.Compile(action.Regex)
			if err != nil {
				return compiled, fmt.Errorf("rewrite rule %q action: %w", rule.Name, err)
			}
			entry.pattern = pattern
		}
		compiled.actions = append(compiled.actions, entry)
	}
	return compiled, nil
}

// RequestRuleCount reports how many enabled request rules are compiled.
func (set *CompiledRuleSet) RequestRuleCount() int {
	if set == nil {
		return 0
	}
	return len(set.Request)
}

// ResponseRuleCount reports how many enabled response rules are compiled.
func (set *CompiledRuleSet) ResponseRuleCount() int {
	if set == nil {
		return 0
	}
	return len(set.Response)
}

// ApplyRequest runs the compiled request rules against a request. The caller
// receives the applied rule IDs (in execution order), sensitive values written
// by the rules, and whether a body action changed the body.
func (set *CompiledRuleSet) ApplyRequest(method string, targetURL *url.URL, header http.Header, body *[]byte) ([]int64, []string, bool) {
	return set.applyRequest(method, targetURL, header, body, false, nil)
}

// ApplyResponse runs the compiled response rules against a response.
func (set *CompiledRuleSet) ApplyResponse(method string, targetURL *url.URL, status int, header http.Header, body *[]byte) ([]int64, []string, bool) {
	return set.applyResponse(method, targetURL, status, header, body, false)
}

func (set *CompiledRuleSet) applyRequest(method string, targetURL *url.URL, header http.Header, body *[]byte, stream bool, beforeFirstMatch func()) ([]int64, []string, bool) {
	if set == nil || targetURL == nil || header == nil {
		return nil, nil, false
	}
	var applied []int64
	var sensitive []string
	bodyChanged := false
	notified := false
	for _, rule := range set.Request {
		if !rule.matchesRequest(method, targetURL, header) {
			continue
		}
		if beforeFirstMatch != nil && !notified {
			notified = true
			beforeFirstMatch()
		}
		applied = append(applied, rule.id)
		outcome := rule.applyRequestActions(targetURL, header, body, stream)
		if outcome.bodyChanged {
			bodyChanged = true
		}
		sensitive = append(sensitive, outcome.sensitive...)
	}
	return applied, uniqueNonEmptyStrings(sensitive), bodyChanged
}

func (set *CompiledRuleSet) applyResponse(method string, targetURL *url.URL, status int, header http.Header, body *[]byte, stream bool) ([]int64, []string, bool) {
	if set == nil || header == nil {
		return nil, nil, false
	}
	var applied []int64
	var sensitive []string
	bodyChanged := false
	for _, rule := range set.Response {
		if !rule.matchesResponse(method, targetURL, status, header) {
			continue
		}
		applied = append(applied, rule.id)
		outcome := rule.applyResponseActions(header, body, stream)
		if outcome.bodyChanged {
			bodyChanged = true
		}
		sensitive = append(sensitive, outcome.sensitive...)
	}
	return applied, uniqueNonEmptyStrings(sensitive), bodyChanged
}

func (rule compiledRule) matchesRequest(method string, targetURL *url.URL, header http.Header) bool {
	for _, matcher := range rule.matchers {
		if !matchRewriteMatcher(matcher, RewritePhaseRequest, method, targetURL, header, 0) {
			return false
		}
	}
	return true
}

func (rule compiledRule) matchesResponse(method string, targetURL *url.URL, status int, header http.Header) bool {
	for _, matcher := range rule.matchers {
		if !matchRewriteMatcher(matcher, RewritePhaseResponse, method, targetURL, header, status) {
			return false
		}
	}
	return true
}

func matchRewriteMatcher(matcher compiledMatcher, phase, method string, targetURL *url.URL, header http.Header, status int) bool {
	value := matcher.matcher
	matched := false
	switch value.Type {
	case "host":
		host := ""
		if targetURL != nil {
			host = targetURL.Hostname()
		}
		if matcher.pattern != nil {
			matched = matcher.pattern.MatchString(host)
		} else if strings.HasPrefix(value.Value, "*.") {
			matched = strings.HasSuffix(strings.ToLower(host), strings.ToLower(strings.TrimPrefix(value.Value, "*")))
		} else {
			matched = strings.EqualFold(host, value.Value)
		}
	case "method":
		if matcher.pattern != nil {
			matched = matcher.pattern.MatchString(method)
		} else {
			matched = strings.EqualFold(method, value.Value)
		}
	case "path":
		pathValue := ""
		if targetURL != nil {
			pathValue = targetURL.EscapedPath()
			if pathValue == "" {
				pathValue = targetURL.Path
			}
			if pathValue == "" {
				pathValue = "/"
			}
		}
		if matcher.pattern != nil {
			matched = matcher.pattern.MatchString(pathValue)
		} else {
			matched = pathValue == value.Value
		}
	case "status":
		statusText := strconv.Itoa(status)
		if matcher.pattern != nil {
			matched = matcher.pattern.MatchString(statusText)
		} else {
			matched = matchRewriteStatusCycle(value.Value, status)
		}
	case "header":
		if header != nil {
			matched = matchRewriteHeaderValues(matcher, header.Values(value.Name))
		}
	case "query":
		if targetURL != nil {
			matched = matchRewriteHeaderValues(matcher, targetURL.Query()[value.Name])
		}
	}
	if value.Negate {
		return !matched
	}
	return matched
}

func matchRewriteStatusCycle(pattern string, status int) bool {
	trimmed := strings.TrimSpace(pattern)
	if len(trimmed) == 3 && strings.EqualFold(trimmed[1:], "xx") && trimmed[0] >= '1' && trimmed[0] <= '5' {
		base := int(trimmed[0]-'0') * 100
		return status >= base && status < base+100
	}
	parsed, err := strconv.Atoi(trimmed)
	return err == nil && parsed == status
}

func matchRewriteHeaderValues(matcher compiledMatcher, values []string) bool {
	if len(values) == 0 {
		return false
	}
	if matcher.matcher.Value == "" {
		return true
	}
	for _, value := range values {
		if matcher.pattern != nil {
			if matcher.pattern.MatchString(value) {
				return true
			}
		} else if value == matcher.matcher.Value {
			return true
		}
	}
	return false
}

type rewriteActionOutcome struct {
	sensitive   []string
	bodyChanged bool
}

func (rule compiledRule) applyRequestActions(targetURL *url.URL, header http.Header, body *[]byte, stream bool) rewriteActionOutcome {
	var outcome rewriteActionOutcome
	for _, action := range rule.actions {
		switch {
		case isRewriteHeaderAction(action.action.Type):
			outcome.sensitive = append(outcome.sensitive, applyRewriteHeaderAction(action, header)...)
		case isRewriteQueryAction(action.action.Type):
			outcome.sensitive = append(outcome.sensitive, applyRewriteQueryAction(action, targetURL)...)
		case action.action.Type == "replace_body":
			bodyOutcome := applyRewriteBodyAction(action, body, stream)
			if bodyOutcome.bodyChanged {
				outcome.bodyChanged = true
			}
			outcome.sensitive = append(outcome.sensitive, bodyOutcome.sensitive...)
		}
	}
	return outcome
}

func (rule compiledRule) applyResponseActions(header http.Header, body *[]byte, stream bool) rewriteActionOutcome {
	var outcome rewriteActionOutcome
	for _, action := range rule.actions {
		switch action.action.Type {
		case "set_header", "add_header", "remove_header", "replace_header":
			outcome.sensitive = append(outcome.sensitive, applyRewriteHeaderAction(action, header)...)
		case "replace_body":
			bodyOutcome := applyRewriteBodyAction(action, body, stream)
			if bodyOutcome.bodyChanged {
				outcome.bodyChanged = true
			}
			outcome.sensitive = append(outcome.sensitive, bodyOutcome.sensitive...)
		}
	}
	return outcome
}

func applyRewriteHeaderAction(action compiledAction, header http.Header) []string {
	if header == nil {
		return nil
	}
	name := action.action.Header
	before := append([]string(nil), header.Values(name)...)
	switch action.action.Type {
	case "set_header":
		header.Set(name, action.action.Value)
	case "add_header":
		header.Add(name, action.action.Value)
	case "remove_header":
		header.Del(name)
	case "replace_header":
		values := header.Values(name)
		if len(values) == 0 || action.pattern == nil {
			return nil
		}
		updated := make([]string, 0, len(values))
		for _, value := range values {
			updated = append(updated, action.pattern.ReplaceAllString(value, action.action.Value))
		}
		header.Del(name)
		for _, value := range updated {
			header.Add(name, value)
		}
	}
	if !action.action.Sensitive {
		return nil
	}
	var sensitive []string
	if action.action.Type == "set_header" || action.action.Type == "add_header" {
		if action.action.Value != "" {
			sensitive = append(sensitive, action.action.Value)
		}
		return sensitive
	}
	for _, value := range header.Values(name) {
		if value == "" || containsRewriteString(before, value) {
			continue
		}
		sensitive = append(sensitive, value)
	}
	return sensitive
}

func applyRewriteQueryAction(action compiledAction, targetURL *url.URL) []string {
	if targetURL == nil {
		return nil
	}
	name := rewriteQueryActionName(action.action)
	if name == "" {
		return nil
	}
	values := targetURL.Query()
	switch action.action.Type {
	case "set_query":
		values.Set(name, action.action.Value)
	case "remove_query":
		values.Del(name)
	}
	targetURL.RawQuery = values.Encode()
	if action.action.Sensitive && action.action.Type == "set_query" && action.action.Value != "" {
		return []string{action.action.Value}
	}
	return nil
}

func applyRewriteBodyAction(action compiledAction, body *[]byte, stream bool) rewriteActionOutcome {
	if body == nil || stream || action.pattern == nil {
		return rewriteActionOutcome{}
	}
	original := string(*body)
	replaced := action.pattern.ReplaceAllString(original, action.action.Value)
	*body = []byte(replaced)
	outcome := rewriteActionOutcome{bodyChanged: replaced != original}
	if action.action.Sensitive && action.action.Value != "" {
		outcome.sensitive = []string{action.action.Value}
	}
	return outcome
}

func containsRewriteString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func uniqueNonEmptyStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

// RewriteCounters exposes rule counts and live application counters for
// GET /api/traffic.
type RewriteCounters struct {
	RequestRules    int   `json:"request_rules"`
	ResponseRules   int   `json:"response_rules"`
	RequestApplied  int64 `json:"request_applied"`
	ResponseApplied int64 `json:"response_applied"`
	Applied         int64 `json:"applied"`
	Skipped         int64 `json:"skipped"`
}

// SetRewriteRules compiles rules and swaps the live snapshot atomically. A nil
// or empty slice installs an empty rule set.
func (t *Traffic) SetRewriteRules(rules []RewriteRule) error {
	if t == nil {
		return errors.New("traffic recording storage is unavailable")
	}
	compiled, err := CompileRuleSet(rules)
	if err != nil {
		return err
	}
	t.rewrites.Store(compiled)
	return nil
}

// RewriteCounters returns the current compiled rule counts and proxy counters.
func (t *Traffic) RewriteCounters() RewriteCounters {
	counters := RewriteCounters{}
	if t == nil {
		return counters
	}
	set := t.rewrites.Load()
	counters.RequestRules = set.RequestRuleCount()
	counters.ResponseRules = set.ResponseRuleCount()
	counters.RequestApplied = t.rewriteRequestApplied.Load()
	counters.ResponseApplied = t.rewriteResponseApplied.Load()
	counters.Applied = counters.RequestApplied + counters.ResponseApplied
	counters.Skipped = t.rewriteSkipped.Load()
	return counters
}

// RewriteRuleIDsForExchange returns the applied rule IDs for one exchange in
// ascending order.
func (t *Traffic) RewriteRuleIDsForExchange(id string) ([]int64, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("traffic recording storage is unavailable")
	}
	rows, err := t.db.Query(`SELECT rule_id FROM exchange_rewrites WHERE exchange_id=? ORDER BY rule_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var ruleID int64
		if err := rows.Scan(&ruleID); err != nil {
			return nil, err
		}
		ids = append(ids, ruleID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

// RewriteExchangeMeta adds rewrite audit metadata to one metadata row.
type RewriteExchangeMeta struct {
	ExchangeMeta
	Rewritten      bool    `json:"rewritten"`
	RewriteRuleIDs []int64 `json:"rewrite_rule_ids,omitempty"`
}

// NormalizeRewrittenFilter validates the rewritten list filter.
func NormalizeRewrittenFilter(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return "all", nil
	case "rewritten":
		return "rewritten", nil
	case "original":
		return "original", nil
	default:
		return "", errors.New("rewritten must be all, rewritten or original")
	}
}

// PageWithRewrite returns one page of exchange metadata with the rewritten
// filter applied and per-row rule IDs attached.
func (t *Traffic) PageWithRewrite(f PageQuery, rewritten string, page, size int) ([]RewriteExchangeMeta, int, error) {
	filter, err := NormalizeRewrittenFilter(rewritten)
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := t.pageFiltered(f, filter, page, size)
	if err != nil {
		return nil, 0, err
	}
	out := make([]RewriteExchangeMeta, 0, len(rows))
	for _, row := range rows {
		ids, err := t.RewriteRuleIDsForExchange(row.ID)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, RewriteExchangeMeta{
			ExchangeMeta:   row,
			Rewritten:      len(ids) > 0,
			RewriteRuleIDs: ids,
		})
	}
	return out, total, nil
}

// RewriteSnapshotUsage reports the number of stored original-request snapshots
// and their total byte size, bounded by MaxOriginalRewriteSnapshots and
// MaxOriginalRewriteSnapshotBytes.
func (t *Traffic) RewriteSnapshotUsage() (int, int64) {
	if t == nil {
		return 0, 0
	}
	t.rewriteStateMu.Lock()
	defer t.rewriteStateMu.Unlock()
	return t.rewriteSnapshotEntries, t.rewriteSnapshotBytes
}

type originalRequestSnapshot struct {
	URL            string
	Head           string
	Body           []byte
	ReqContentType string
	ReqEncoding    string
	bytes          int64
}

func (snapshot *originalRequestSnapshot) indexBody() string {
	if snapshot == nil || len(snapshot.Body) == 0 {
		return ""
	}
	if isBinaryBodyWithEncoding(snapshot.ReqContentType, snapshot.ReqEncoding, snapshot.Body) {
		return ""
	}
	return string(clipBytes(snapshot.Body, maxIndexBody))
}

type rewriteFlowState struct {
	createdSeq     uint64
	appliedRuleIDs []int64
	sensitive      []string
	original       *originalRequestSnapshot
	snapshotBytes  int64
	skip           bool
}

func snapshotRewriteRequest(request *mproxy.Request) *originalRequestSnapshot {
	if request == nil || request.URL == nil {
		return nil
	}
	head := fmt.Sprintf("%s %s %s\n%s", request.Method, request.URL.RequestURI(), request.Proto, requestHeaderLines(request))
	body := append([]byte(nil), request.Body...)
	contentType := ""
	encoding := ""
	if request.Header != nil {
		contentType = request.Header.Get("Content-Type")
		encoding = request.Header.Get("Content-Encoding")
	}
	snapshot := &originalRequestSnapshot{
		URL:            request.URL.String(),
		Head:           head,
		Body:           body,
		ReqContentType: contentType,
		ReqEncoding:    encoding,
	}
	snapshot.bytes = int64(len(snapshot.URL) + len(snapshot.Head) + len(snapshot.Body) + len(snapshot.ReqContentType) + len(snapshot.ReqEncoding))
	return snapshot
}

func (t *Traffic) rewriteStateLocked(flow *mproxy.Flow, create bool) *rewriteFlowState {
	if t.rewriteStates == nil {
		if !create {
			return nil
		}
		t.rewriteStates = map[*mproxy.Flow]*rewriteFlowState{}
	}
	state := t.rewriteStates[flow]
	if state == nil && create {
		t.rewriteStateSeq++
		state = &rewriteFlowState{createdSeq: t.rewriteStateSeq}
		t.rewriteStates[flow] = state
	}
	return state
}

func (t *Traffic) rewriteIsSkipped(flow *mproxy.Flow) bool {
	if t == nil || flow == nil {
		return false
	}
	t.rewriteStateMu.Lock()
	defer t.rewriteStateMu.Unlock()
	state := t.rewriteStateLocked(flow, false)
	return state != nil && state.skip
}

func (t *Traffic) markRewriteSkipped(flow *mproxy.Flow) {
	if t == nil || flow == nil {
		return
	}
	t.rewriteStateMu.Lock()
	state := t.rewriteStateLocked(flow, true)
	if !state.skip {
		state.skip = true
		t.rewriteSkipped.Add(1)
	}
	t.rewriteStateMu.Unlock()
}

func (t *Traffic) attachOriginalSnapshot(flow *mproxy.Flow, snapshot *originalRequestSnapshot) {
	if t == nil || flow == nil || snapshot == nil || snapshot.bytes > MaxOriginalRewriteSnapshotBytes {
		return
	}
	t.rewriteStateMu.Lock()
	defer t.rewriteStateMu.Unlock()
	state := t.rewriteStateLocked(flow, true)
	if state == nil || state.original != nil {
		return
	}
	for t.rewriteSnapshotEntries >= MaxOriginalRewriteSnapshots ||
		t.rewriteSnapshotBytes+snapshot.bytes > MaxOriginalRewriteSnapshotBytes {
		var victim *rewriteFlowState
		for _, candidate := range t.rewriteStates {
			if candidate.original == nil {
				continue
			}
			if victim == nil || candidate.createdSeq < victim.createdSeq {
				victim = candidate
			}
		}
		if victim == nil {
			return
		}
		victim.original = nil
		t.rewriteSnapshotBytes -= victim.snapshotBytes
		victim.snapshotBytes = 0
		if t.rewriteSnapshotEntries > 0 {
			t.rewriteSnapshotEntries--
		}
		if t.rewriteSnapshotBytes < 0 {
			t.rewriteSnapshotBytes = 0
		}
	}
	state.original = snapshot
	state.snapshotBytes = snapshot.bytes
	t.rewriteSnapshotEntries++
	t.rewriteSnapshotBytes += snapshot.bytes
}

func (t *Traffic) recordRewriteOutcome(flow *mproxy.Flow, appliedRuleIDs []int64, sensitive []string, requestPhase bool) {
	if t == nil || flow == nil || (len(appliedRuleIDs) == 0 && len(sensitive) == 0) {
		return
	}
	t.rewriteStateMu.Lock()
	state := t.rewriteStateLocked(flow, true)
	state.appliedRuleIDs = appendUniqueRewriteIDs(state.appliedRuleIDs, appliedRuleIDs...)
	state.sensitive = appendUniqueRewriteStrings(state.sensitive, sensitive...)
	t.rewriteStateMu.Unlock()
	if requestPhase {
		t.rewriteRequestApplied.Add(int64(len(appliedRuleIDs)))
	} else {
		t.rewriteResponseApplied.Add(int64(len(appliedRuleIDs)))
	}
}

func (t *Traffic) takeRewriteState(flow *mproxy.Flow) *rewriteFlowState {
	if t == nil || flow == nil {
		return nil
	}
	t.rewriteStateMu.Lock()
	defer t.rewriteStateMu.Unlock()
	if t.rewriteStates == nil {
		return nil
	}
	state := t.rewriteStates[flow]
	if state == nil {
		return nil
	}
	delete(t.rewriteStates, flow)
	t.releaseRewriteSnapshotLocked(state)
	return state
}

func (t *Traffic) dropRewriteState(flow *mproxy.Flow) {
	_ = t.takeRewriteState(flow)
}

func (t *Traffic) releaseRewriteSnapshotLocked(state *rewriteFlowState) {
	if state == nil || state.original == nil {
		return
	}
	state.original = nil
	t.rewriteSnapshotBytes -= state.snapshotBytes
	state.snapshotBytes = 0
	if t.rewriteSnapshotEntries > 0 {
		t.rewriteSnapshotEntries--
	}
	if t.rewriteSnapshotBytes < 0 {
		t.rewriteSnapshotBytes = 0
	}
}

func appendUniqueRewriteIDs(existing []int64, additions ...int64) []int64 {
	for _, addition := range additions {
		if containsInt64(existing, addition) {
			continue
		}
		existing = append(existing, addition)
	}
	return existing
}

func appendUniqueRewriteStrings(existing []string, additions ...string) []string {
	for _, addition := range additions {
		if addition == "" || containsRewriteString(existing, addition) {
			continue
		}
		existing = append(existing, addition)
	}
	return existing
}

func containsInt64(values []int64, candidate int64) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func sortedUniqueRewriteIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id < 0 {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Slice(out, func(first, second int) bool { return out[first] < out[second] })
	return out
}

func buildRewriteIndexText(state *rewriteFlowState, record exchangeRecord, requestBodyIndex, responseBodyIndex string) string {
	urlText := record.URL
	requestHead := record.ReqHead
	requestBody := requestBodyIndex
	responseHead := record.RespHead
	responseBody := responseBodyIndex
	var sensitive []string
	if state != nil {
		sensitive = state.sensitive
		if len(sensitive) > 0 && state.original != nil {
			urlText = state.original.URL
			requestHead = state.original.Head
			requestBody = state.original.indexBody()
		}
	}
	parts := []string{urlText, requestHead, requestBody, responseHead, responseBody}
	for index := range parts {
		for _, secret := range sensitive {
			if secret != "" {
				parts[index] = strings.ReplaceAll(parts[index], secret, rewriteRedactedValue)
			}
		}
	}
	return strings.Join(parts, "\n")
}

func isWebSocketHandshake(header http.Header) bool {
	if header == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(header.Get("Upgrade")), "websocket")
}

func (t *Traffic) applyRequestRewrite(flow *mproxy.Flow) {
	if t == nil || flow == nil || flow.Request == nil || flow.Request.URL == nil {
		return
	}
	if strings.EqualFold(flow.Request.Method, http.MethodConnect) {
		return
	}
	set := t.rewrites.Load()
	if set == nil || (len(set.Request) == 0 && len(set.Response) == 0) {
		return
	}
	if isWebSocketHandshake(flow.Request.Header) {
		t.markRewriteSkipped(flow)
		return
	}
	if len(set.Request) == 0 || t.rewriteIsSkipped(flow) {
		return
	}
	applied, sensitive, bodyChanged := set.applyRequest(
		flow.Request.Method,
		flow.Request.URL,
		flow.Request.Header,
		&flow.Request.Body,
		flow.Stream,
		func() {
			t.attachOriginalSnapshot(flow, snapshotRewriteRequest(flow.Request))
		},
	)
	if len(applied) == 0 {
		return
	}
	if bodyChanged && flow.Request.Header != nil {
		flow.Request.Header.Del("Content-Length")
	}
	t.recordRewriteOutcome(flow, applied, sensitive, true)
}

func (t *Traffic) applyResponseRewrite(flow *mproxy.Flow) {
	if t == nil || flow == nil || flow.Request == nil || flow.Request.URL == nil || flow.Response == nil {
		return
	}
	if strings.EqualFold(flow.Request.Method, http.MethodConnect) {
		return
	}
	set := t.rewrites.Load()
	if set == nil || len(set.Response) == 0 || t.rewriteIsSkipped(flow) {
		return
	}
	if isWebSocketHandshake(flow.Request.Header) ||
		flow.Response.StatusCode == http.StatusSwitchingProtocols ||
		strings.EqualFold(strings.TrimSpace(flow.Response.Header.Get("Upgrade")), "websocket") {
		t.markRewriteSkipped(flow)
		return
	}
	if flow.Stream || len(flow.Response.Body) >= MaxRewriteResponseBytes {
		t.rewriteSkipped.Add(1)
		return
	}
	applied, sensitive, bodyChanged := set.applyResponse(
		flow.Request.Method,
		flow.Request.URL,
		flow.Response.StatusCode,
		flow.Response.Header,
		&flow.Response.Body,
		false,
	)
	if len(applied) == 0 {
		return
	}
	if bodyChanged && flow.Response.Header != nil {
		flow.Response.Header.Del("Content-Length")
	}
	t.recordRewriteOutcome(flow, applied, sensitive, false)
}
