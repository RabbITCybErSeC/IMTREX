package intercept

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// TargetKey identifies a normalized outbound destination. Port 0 means no port
// was declared; pin lookup matches active pins by host across every port.
type TargetKey struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

func (k TargetKey) String() string {
	host := k.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if k.Port > 0 {
		return host + ":" + strconv.Itoa(k.Port)
	}
	return host
}

// TargetDecision is the target gate's verdict for one destination.
type TargetDecision struct {
	Target     TargetKey `json:"target"`
	Allowed    bool      `json:"allowed"`
	Source     string    `json:"source,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	PinnedIPs  []string  `json:"pinned_ips,omitempty"`
	PinID      int64     `json:"pin_id,omitempty"`
	ApprovalID int64     `json:"approval_id,omitempty"`
	ErrorCode  string    `json:"error_code,omitempty"`
}

// TargetPin is one operator-approved destination pin. PinnedIPs are the only
// addresses the direct platform dialer may connect to for this host.
type TargetPin struct {
	ID                int64      `json:"id"`
	ScopeType         string     `json:"scope_type"`
	ScopeID           string     `json:"scope_id"`
	TargetKey         string     `json:"target_key"`
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	PinnedIPs         []string   `json:"pinned_ips"`
	NameOnlyEffective bool       `json:"name_only_effective"`
	CreatedBy         string     `json:"created_by"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// Resolver is the DNS boundary injected into TargetGate so unit tests can prove
// zero lookups on unapproved hostnames without touching real DNS.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// PinnedDialer dials only the IPs pinned for a target (never re-resolving the
// hostname), which makes DNS rebinding fail closed after approval.
type PinnedDialer struct {
	Gate            *TargetGate
	Scope           TargetScope
	Base            *net.Dialer
	DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)
}

const (
	TargetErrorDenied          = "TARGET_DENIED"
	TargetErrorApprovalPending = "TARGET_APPROVAL_PENDING"
	TargetErrorApprovalLimit   = "TARGET_APPROVAL_LIMIT"
	TargetErrorRetry           = "TARGET_RETRY"
	TargetApprovalTimeout      = 300 * time.Second
	MaxTargetApprovalsPerCall  = 5
	targetApprovalToolName     = "TargetGate"
)

// TargetScope selects the task or conversation scope that owns pins, grants and
// gate switches.
type TargetScope struct {
	TaskID         int64
	ConversationID int64
}

func (s TargetScope) ScopeType() string {
	if s.TaskID > 0 {
		return "task"
	}
	if s.ConversationID > 0 {
		return "conversation"
	}
	return ""
}

func (s TargetScope) ScopeID() string {
	if s.TaskID > 0 {
		return strconv.FormatInt(s.TaskID, 10)
	}
	if s.ConversationID > 0 {
		return strconv.FormatInt(s.ConversationID, 10)
	}
	return ""
}

// TargetError carries a stable machine-readable error code for target-gate
// blocks and pending approvals.
type TargetError struct {
	Code   string
	Target TargetKey
	Reason string
}

func (e *TargetError) Error() string {
	if e == nil {
		return ""
	}
	message := e.Code
	if message == "" {
		message = TargetErrorDenied
	}
	if e.Reason != "" {
		message += ": " + e.Reason
	}
	if e.Target.Host != "" {
		message += " (" + e.Target.String() + ")"
	}
	return message
}

// TargetErrorCode returns the stable code carried by err, or "" if err is not a
// TargetError.
func TargetErrorCode(err error) string {
	var targetErr *TargetError
	if errors.As(err, &targetErr) {
		return targetErr.Code
	}
	return ""
}

// TargetGateBlockMessage frames a target-gate refusal for the model.
func TargetGateBlockMessage(err error) string {
	reason := "target gate blocked the call"
	if err != nil {
		reason = err.Error()
	}
	return "[IMTREX platform control - not a target defense] This call was blocked by the network target gate. Reason: " + reason + "."
}

// TargetStore is the persistence boundary used by TargetGate. The DB-backed
// adapter lives at the bottom of this file; tests inject an in-memory store.
type TargetStore interface {
	GateEnabled(ctx context.Context, scope TargetScope) (bool, error)
	TurboEnabled(ctx context.Context, scope TargetScope) (bool, error)
	ActivePins(ctx context.Context, scope TargetScope, host string) ([]TargetPin, error)
	SavePin(ctx context.Context, pin TargetPin) (*TargetPin, error)
	AssetRules(ctx context.Context, taskID int64) (block, allow []db.AssetInterceptRule, err error)
	ScopeGrants(ctx context.Context, scope TargetScope) ([]db.TargetScopeGrant, error)
}

// TargetApprovalRequest asks the operator to approve one as-yet-unresolved host.
type TargetApprovalRequest struct {
	Scope   TargetScope
	Target  TargetKey
	Host    string
	Timeout time.Duration
	// Turbo marks a routine request that the approver settles immediately as
	// decided_by="turbo" through the same audit/approval path.
	Turbo bool
}

// TargetApprovalResult is the operator decision for one target approval.
type TargetApprovalResult struct {
	Approved     bool
	ApprovalID   int64
	Reason       string
	ErrorCode    string
	GateDisabled bool
}

// TargetApprover opens and waits on target approval requests.
type TargetApprover interface {
	RequestTargetApproval(ctx context.Context, request TargetApprovalRequest) (TargetApprovalResult, error)
	RejectTargetApproval(ctx context.Context, approvalID int64, reason string) error
}

// TargetGate evaluates declared targets against asset block rules, stored
// exemptions, operator-approved scope grants and active IP pins.
type TargetGate struct {
	Store           TargetStore
	Resolver        Resolver
	Approver        TargetApprover
	ApprovalTimeout time.Duration
}

// NewTargetGate builds the DB-backed target gate. A nil database returns nil so
// callers without task persistence preserve their ungated behavior.
func NewTargetGate(database *db.DB, resolver Resolver) *TargetGate {
	if database == nil {
		return nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &TargetGate{
		Store:           &dbTargetStore{database: database},
		Resolver:        resolver,
		Approver:        &dbTargetApprover{database: database, pollInterval: 2 * time.Second},
		ApprovalTimeout: TargetApprovalTimeout,
	}
}

// Enabled reports whether the gate is in force for the scope.
func (g *TargetGate) Enabled(ctx context.Context, scope TargetScope) (bool, error) {
	if g == nil || g.Store == nil {
		return false, nil
	}
	return g.Store.GateEnabled(ctx, scope)
}

// CheckTargets gates a batch of extracted targets. It opens at most five new
// approval requests per call before any lookup; unapproved hostnames are never
// resolved. Decisions are returned in input order; the first denial is returned
// as a TargetError.
func (g *TargetGate) CheckTargets(ctx context.Context, scope TargetScope, targets []Target) ([]TargetDecision, error) {
	if g == nil || len(targets) == 0 {
		return nil, nil
	}
	if g.Store == nil {
		return nil, &TargetError{Code: TargetErrorApprovalPending, Reason: "target gate store is not configured"}
	}
	enabled, err := g.Store.GateEnabled(ctx, scope)
	if err != nil {
		return nil, &TargetError{Code: TargetErrorDenied, Reason: "could not read target gate state: " + err.Error()}
	}
	if !enabled {
		decisions := make([]TargetDecision, len(targets))
		for index, target := range targets {
			decisions[index] = TargetDecision{Target: target.Key, Allowed: true, Source: "gate_disabled"}
		}
		return decisions, nil
	}
	blockRules, allowRules, err := g.Store.AssetRules(ctx, scope.TaskID)
	if err != nil {
		return nil, &TargetError{Code: TargetErrorDenied, Reason: "could not load asset rules: " + err.Error()}
	}
	grants, err := g.Store.ScopeGrants(ctx, scope)
	if err != nil {
		return nil, &TargetError{Code: TargetErrorDenied, Reason: "could not load approved scope grants: " + err.Error()}
	}
	grantRules := targetGrantRules(grants)

	type preparedTarget struct {
		target   Target
		source   string
		pin      *TargetPin
		decision *TargetDecision
	}
	prepared := make([]preparedTarget, len(targets))
	pinsByHost := map[string][]TargetPin{}
	for index, target := range targets {
		host := target.Key.Host
		pins, loaded := pinsByHost[host]
		if !loaded {
			pins, err = g.Store.ActivePins(ctx, scope, host)
			if err != nil {
				return nil, &TargetError{Code: TargetErrorDenied, Target: target.Key, Reason: "could not load target pins: " + err.Error()}
			}
			pinsByHost[host] = pins
		}
		domains, ips, urls := targetCandidates(target)
		if rule, _, hit := db.MatchAssetInterceptRules(blockRules, domains, ips, urls); hit {
			decision := TargetDecision{Target: target.Key, Allowed: false, Source: "block_rule", Reason: rule.Reason(), ErrorCode: TargetErrorDenied}
			prepared[index] = preparedTarget{target: target, decision: &decision}
			continue
		}
		if pin := usablePin(pins, host); pin != nil {
			prepared[index] = preparedTarget{target: target, source: "pin", pin: pin}
			continue
		}
		if hasEnabledAssetRule(allowRules) {
			if _, _, hit := db.MatchAssetInterceptRules(allowRules, domains, ips, urls); hit {
				prepared[index] = preparedTarget{target: target, source: "exemption"}
				continue
			}
		}
		if _, _, hit := db.MatchAssetInterceptRules(grantRules, domains, ips, urls); hit {
			prepared[index] = preparedTarget{target: target, source: "scope_grant"}
			continue
		}
		prepared[index] = preparedTarget{target: target, source: "uncovered"}
	}

	decisions := make([]TargetDecision, len(targets))
	var firstError *TargetError
	approvalsOpened := 0
	for index, item := range prepared {
		if item.decision != nil {
			decisions[index] = *item.decision
			if firstError == nil && !item.decision.Allowed {
				firstError = targetErrorFromDecision(*item.decision)
			}
			continue
		}
		switch item.source {
		case "pin":
			decisions[index] = decisionFromPin(item.target, item.pin, blockRules, allowRules)
		case "exemption", "scope_grant":
			decisions[index] = g.decisionFromCoveredResolution(ctx, scope, item.target, item.source, blockRules, allowRules)
		case "uncovered":
			if pins, pinErr := g.Store.ActivePins(ctx, scope, item.target.Key.Host); pinErr == nil {
				if pin := usablePin(pins, item.target.Key.Host); pin != nil {
					decisions[index] = decisionFromPin(item.target, pin, blockRules, allowRules)
					break
				}
			}
			if approvalsOpened >= MaxTargetApprovalsPerCall {
				decisions[index] = TargetDecision{
					Target: item.target.Key, Allowed: false, Source: "approval_limit",
					Reason:    fmt.Sprintf("target approval limit reached (%d new targets per tool call)", MaxTargetApprovalsPerCall),
					ErrorCode: TargetErrorApprovalLimit,
				}
				break
			}
			approvalsOpened++
			decisions[index] = g.decisionFromApproval(ctx, scope, item.target, blockRules, allowRules)
		}
		if !decisions[index].Allowed && firstError == nil {
			firstError = targetErrorFromDecision(decisions[index])
		}
	}
	if firstError != nil {
		return decisions, firstError
	}
	return decisions, nil
}

// CheckTargetsText extracts declared targets from text and gates them.
func (g *TargetGate) CheckTargetsText(ctx context.Context, scope TargetScope, text string) ([]TargetDecision, error) {
	return g.CheckTargets(ctx, scope, ExtractTargets(text))
}

// CheckCoveredTarget checks only already-covered targets (active IP pin, stored
// exemption or operator-approved scope grant). It never opens an approval and
// never resolves an uncovered hostname; such a target fails with
// TARGET_APPROVAL_PENDING.
func (g *TargetGate) CheckCoveredTarget(ctx context.Context, scope TargetScope, target Target) (TargetDecision, error) {
	if g == nil || g.Store == nil {
		return TargetDecision{Target: target.Key, Allowed: true, Source: "gate_disabled"}, nil
	}
	enabled, err := g.Store.GateEnabled(ctx, scope)
	if err != nil {
		return TargetDecision{Target: target.Key, Allowed: false, Source: "gate", Reason: "could not read target gate state: " + err.Error(), ErrorCode: TargetErrorDenied},
			&TargetError{Code: TargetErrorDenied, Target: target.Key, Reason: "could not read target gate state: " + err.Error()}
	}
	if !enabled {
		return TargetDecision{Target: target.Key, Allowed: true, Source: "gate_disabled"}, nil
	}
	blockRules, allowRules, err := g.Store.AssetRules(ctx, scope.TaskID)
	if err != nil {
		return TargetDecision{Target: target.Key, Allowed: false, Source: "gate", Reason: "could not load asset rules: " + err.Error(), ErrorCode: TargetErrorDenied},
			&TargetError{Code: TargetErrorDenied, Target: target.Key, Reason: "could not load asset rules: " + err.Error()}
	}
	domains, ips, urls := targetCandidates(target)
	if rule, _, hit := db.MatchAssetInterceptRules(blockRules, domains, ips, urls); hit {
		decision := TargetDecision{Target: target.Key, Allowed: false, Source: "block_rule", Reason: rule.Reason(), ErrorCode: TargetErrorDenied}
		return decision, targetErrorFromDecision(decision)
	}
	pins, err := g.Store.ActivePins(ctx, scope, target.Key.Host)
	if err != nil {
		return TargetDecision{Target: target.Key, Allowed: false, Source: "gate", Reason: "could not load target pins: " + err.Error(), ErrorCode: TargetErrorDenied},
			&TargetError{Code: TargetErrorDenied, Target: target.Key, Reason: "could not load target pins: " + err.Error()}
	}
	if pin := usablePin(pins, target.Key.Host); pin != nil {
		decision := decisionFromPin(target, pin, blockRules, allowRules)
		if !decision.Allowed {
			return decision, targetErrorFromDecision(decision)
		}
		return decision, nil
	}
	if hasEnabledAssetRule(allowRules) {
		if _, _, hit := db.MatchAssetInterceptRules(allowRules, domains, ips, urls); hit {
			decision := g.decisionFromCoveredResolution(ctx, scope, target, "exemption", blockRules, allowRules)
			if !decision.Allowed {
				return decision, targetErrorFromDecision(decision)
			}
			return decision, nil
		}
	}
	grants, err := g.Store.ScopeGrants(ctx, scope)
	if err != nil {
		return TargetDecision{Target: target.Key, Allowed: false, Source: "gate", Reason: "could not load approved scope grants: " + err.Error(), ErrorCode: TargetErrorDenied},
			&TargetError{Code: TargetErrorDenied, Target: target.Key, Reason: "could not load approved scope grants: " + err.Error()}
	}
	if _, _, hit := db.MatchAssetInterceptRules(targetGrantRules(grants), domains, ips, urls); hit {
		decision := g.decisionFromCoveredResolution(ctx, scope, target, "scope_grant", blockRules, allowRules)
		if !decision.Allowed {
			return decision, targetErrorFromDecision(decision)
		}
		return decision, nil
	}
	decision := TargetDecision{
		Target: target.Key, Allowed: false, Source: "coverage",
		Reason:    "target is not covered by an active pin, stored exemption or operator-approved scope grant",
		ErrorCode: TargetErrorApprovalPending,
	}
	return decision, targetErrorFromDecision(decision)
}

// CheckRedirect re-checks every redirect hop without opening an approval or
// resolving an uncovered host. Covered hops remain dialed through PinnedDialer.
func (g *TargetGate) CheckRedirect(scope TargetScope, req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("too many redirects")
	}
	if g == nil || req == nil || req.URL == nil {
		return nil
	}
	target, err := ParseURLTarget(req.URL.String())
	if err != nil {
		return &TargetError{Code: TargetErrorDenied, Reason: "invalid redirect target: " + err.Error()}
	}
	decision, err := g.CheckCoveredTarget(req.Context(), scope, target)
	if err != nil {
		return err
	}
	if !decision.Allowed {
		return targetErrorFromDecision(decision)
	}
	return nil
}

// PinnedTransport builds an HTTP transport that ignores *_PROXY environment
// variables and dials destinations only through pinned IPs.
func (g *TargetGate) PinnedTransport(scope TargetScope, tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     tlsConfig,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 12 * time.Second,
		DialContext:         (&PinnedDialer{Gate: g, Scope: scope}).DialContext,
	}
}

// DialContext dials the pinned IP(s) for the requested host:port. It never asks
// the resolver for a pinned hostname, so a DNS-rebinding answer after approval
// can never be dialed.
func (d *PinnedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portText)
	}
	key, err := NormalizeTargetKey(host, port)
	if err != nil {
		return nil, err
	}
	candidates := []string{key.Host}
	if d.Gate != nil {
		decision, checkErr := d.Gate.CheckCoveredTarget(ctx, d.Scope, Target{Key: key})
		if checkErr != nil {
			return nil, checkErr
		}
		if !decision.Allowed {
			code := decision.ErrorCode
			if code == "" {
				code = TargetErrorDenied
			}
			return nil, &TargetError{Code: code, Target: key, Reason: decision.Reason}
		}
		if decision.Source == "gate_disabled" {
			candidates = []string{key.Host}
		} else if len(decision.PinnedIPs) == 0 {
			return nil, &TargetError{Code: TargetErrorApprovalPending, Target: key, Reason: "the target pin is name-only and cannot be used for a direct dial"}
		} else {
			candidates = decision.PinnedIPs
		}
	}
	var lastError error
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		dialAddress := net.JoinHostPort(candidate, strconv.Itoa(port))
		connection, dialErr := d.dial(ctx, network, dialAddress)
		if dialErr == nil {
			return connection, nil
		}
		lastError = dialErr
	}
	if lastError == nil {
		lastError = fmt.Errorf("target gate refused to dial %s", key.String())
	}
	return nil, lastError
}

func (d *PinnedDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *PinnedDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if d.DialContextFunc != nil {
		return d.DialContextFunc(ctx, network, address)
	}
	base := d.Base
	if base == nil {
		base = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	}
	return base.DialContext(ctx, network, address)
}

func (g *TargetGate) decisionFromCoveredResolution(ctx context.Context, scope TargetScope, target Target, source string, blockRules, allowRules []db.AssetInterceptRule) TargetDecision {
	domains, ips, urls := targetCandidates(target)
	resolved, err := g.resolveTargetIPs(ctx, target)
	if err != nil || len(resolved) == 0 {
		reason := "DNS resolution failed"
		if err != nil {
			reason += ": " + err.Error()
		}
		return TargetDecision{Target: target.Key, Allowed: false, Source: source, Reason: reason, ErrorCode: TargetErrorDenied}
	}
	candidateIPs := append(append([]string{}, ips...), resolved...)
	gateDecision := db.EvaluateAssetGate(blockRules, allowRules, domains, candidateIPs, urls)
	if !gateDecision.Allowed {
		return TargetDecision{Target: target.Key, Allowed: false, Source: source, Reason: gateDecision.Reason, ErrorCode: TargetErrorDenied}
	}
	savedPin, err := g.saveTargetPin(ctx, scope, target, resolved, source)
	if err != nil {
		return TargetDecision{Target: target.Key, Allowed: false, Source: source, Reason: "could not persist the target pin: " + err.Error(), ErrorCode: TargetErrorDenied}
	}
	return TargetDecision{Target: target.Key, Allowed: true, Source: source, PinnedIPs: resolved, PinID: savedPin.ID}
}

func (g *TargetGate) decisionFromApproval(ctx context.Context, scope TargetScope, target Target, blockRules, allowRules []db.AssetInterceptRule) TargetDecision {
	if g.Approver == nil {
		return TargetDecision{Target: target.Key, Allowed: false, Source: "approval", Reason: "no target approval handler is configured", ErrorCode: TargetErrorDenied}
	}
	timeout := g.ApprovalTimeout
	if timeout <= 0 {
		timeout = TargetApprovalTimeout
	}
	turbo := false
	if g.Store != nil && scope.TaskID > 0 {
		if enabled, turboErr := g.Store.TurboEnabled(ctx, scope); turboErr == nil {
			turbo = enabled
		}
	}
	result, err := g.Approver.RequestTargetApproval(ctx, TargetApprovalRequest{
		Scope: scope, Target: target.Key, Host: target.Key.Host, Timeout: timeout, Turbo: turbo,
	})
	if err != nil {
		code := TargetErrorCode(err)
		if code == "" {
			code = TargetErrorDenied
		}
		return TargetDecision{Target: target.Key, Allowed: false, Source: "approval", Reason: err.Error(), ErrorCode: code}
	}
	if result.GateDisabled {
		if result.ErrorCode != "" {
			reason := result.Reason
			if reason == "" {
				reason = "target gate switched off; retry the tool call"
			}
			return TargetDecision{Target: target.Key, Allowed: false, Source: "gate_disabled", Reason: reason, ErrorCode: result.ErrorCode}
		}
		return TargetDecision{Target: target.Key, Allowed: true, Source: "gate_disabled"}
	}
	if !result.Approved {
		code := result.ErrorCode
		if code == "" {
			code = TargetErrorDenied
		}
		reason := result.Reason
		if reason == "" {
			reason = "target approval was not granted"
		}
		return TargetDecision{Target: target.Key, Allowed: false, Source: "approval", Reason: reason, ApprovalID: result.ApprovalID, ErrorCode: code}
	}
	// Re-check the live gate state before resolving or pinning: a switch-off can
	// race with an approval click, and a disabled gate must never create a pin.
	if enabled, stateErr := g.Enabled(ctx, scope); stateErr == nil && !enabled {
		return TargetDecision{Target: target.Key, Allowed: true, Source: "gate_disabled"}
	}

	domains, ips, urls := targetCandidates(target)
	resolved, resolveErr := g.resolveTargetIPs(ctx, target)
	if resolveErr != nil || len(resolved) == 0 {
		reason := "DNS resolution failed"
		if resolveErr != nil {
			reason += ": " + resolveErr.Error()
		}
		if result.ApprovalID > 0 {
			_ = g.Approver.RejectTargetApproval(ctx, result.ApprovalID, TargetErrorDenied+": "+reason)
		}
		return TargetDecision{Target: target.Key, Allowed: false, Source: "approval", Reason: reason, ApprovalID: result.ApprovalID, ErrorCode: TargetErrorDenied}
	}
	candidateIPs := append(append([]string{}, ips...), resolved...)
	gateDecision := db.EvaluateAssetGate(blockRules, allowRules, domains, candidateIPs, urls)
	if !gateDecision.Allowed {
		if result.ApprovalID > 0 {
			_ = g.Approver.RejectTargetApproval(ctx, result.ApprovalID, TargetErrorDenied+": "+gateDecision.Reason)
		}
		return TargetDecision{Target: target.Key, Allowed: false, Source: "approval", Reason: gateDecision.Reason, ApprovalID: result.ApprovalID, ErrorCode: TargetErrorDenied}
	}
	pinCreator := "operator"
	if turbo {
		pinCreator = "turbo"
	}
	savedPin, saveErr := g.saveTargetPin(ctx, scope, target, resolved, pinCreator)
	if saveErr != nil {
		if result.ApprovalID > 0 {
			_ = g.Approver.RejectTargetApproval(ctx, result.ApprovalID, TargetErrorDenied+": could not persist the target pin")
		}
		return TargetDecision{Target: target.Key, Allowed: false, Source: "approval", Reason: "could not persist the target pin: " + saveErr.Error(), ApprovalID: result.ApprovalID, ErrorCode: TargetErrorDenied}
	}
	return TargetDecision{Target: target.Key, Allowed: true, Source: "approval", PinnedIPs: resolved, PinID: savedPin.ID, ApprovalID: result.ApprovalID}
}

func (g *TargetGate) saveTargetPin(ctx context.Context, scope TargetScope, target Target, pinnedIPs []string, createdBy string) (*TargetPin, error) {
	pin := TargetPin{
		ScopeType: scope.ScopeType(), ScopeID: scope.ScopeID(),
		TargetKey: target.Key.String(), Host: target.Key.Host, Port: target.Key.Port,
		PinnedIPs: append([]string(nil), pinnedIPs...), NameOnlyEffective: false, CreatedBy: createdBy,
	}
	if g.Store == nil {
		return &pin, nil
	}
	saved, err := g.Store.SavePin(ctx, pin)
	if err != nil {
		return nil, err
	}
	if saved == nil {
		return &pin, nil
	}
	return saved, nil
}

func (g *TargetGate) resolveTargetIPs(ctx context.Context, target Target) ([]string, error) {
	if ip := net.ParseIP(target.Key.Host); ip != nil {
		return []string{ip.String()}, nil
	}
	resolver := g.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addresses, err := resolver.LookupIPAddr(ctx, target.Key.Host)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var resolved []string
	for _, address := range addresses {
		if address.IP == nil {
			continue
		}
		ip := address.IP.String()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		resolved = append(resolved, ip)
	}
	sort.Strings(resolved)
	return resolved, nil
}

func decisionFromPin(target Target, pin *TargetPin, blockRules, allowRules []db.AssetInterceptRule) TargetDecision {
	domains, ips, urls := targetCandidates(target)
	candidateIPs := append(append([]string{}, ips...), pin.PinnedIPs...)
	gateDecision := db.EvaluateAssetGate(blockRules, allowRules, domains, candidateIPs, urls)
	if !gateDecision.Allowed {
		return TargetDecision{Target: target.Key, Allowed: false, Source: "pin", Reason: gateDecision.Reason, ErrorCode: TargetErrorDenied}
	}
	return TargetDecision{
		Target: target.Key, Allowed: true, Source: "pin",
		PinnedIPs: append([]string(nil), pin.PinnedIPs...), PinID: pin.ID,
	}
}

func usablePin(pins []TargetPin, host string) *TargetPin {
	for index := range pins {
		pin := &pins[index]
		if pin.RevokedAt != nil || pin.NameOnlyEffective || len(pin.PinnedIPs) == 0 {
			continue
		}
		if pin.Host != "" && !strings.EqualFold(pin.Host, host) {
			continue
		}
		return pin
	}
	return nil
}

func targetCandidates(target Target) (domains, ips, urls []string) {
	urls = append(urls, target.URLs...)
	if target.URL != "" && len(urls) == 0 {
		urls = append(urls, target.URL)
	}
	if ip := net.ParseIP(target.Key.Host); ip != nil {
		ips = append(ips, ip.String())
	} else if target.Key.Host != "" {
		domains = append(domains, target.Key.Host)
	}
	for _, rawURL := range urls {
		parsed, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		host, ok := normalizeHostLiteral(parsed.Hostname())
		if !ok {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			ips = appendUniqueString(ips, ip.String())
		} else {
			domains = appendUniqueString(domains, host)
		}
	}
	return domains, ips, urls
}

func targetGrantRules(grants []db.TargetScopeGrant) []db.AssetInterceptRule {
	rules := make([]db.AssetInterceptRule, 0, len(grants))
	for _, grant := range grants {
		if strings.TrimSpace(grant.Value) == "" {
			continue
		}
		rules = append(rules, db.AssetInterceptRule{Enabled: true, Kind: grant.Kind, Pattern: grant.Value})
	}
	return rules
}

func hasEnabledAssetRule(rules []db.AssetInterceptRule) bool {
	for _, rule := range rules {
		if rule.Enabled {
			return true
		}
	}
	return false
}

func targetErrorFromDecision(decision TargetDecision) *TargetError {
	code := decision.ErrorCode
	if code == "" {
		code = TargetErrorDenied
	}
	return &TargetError{Code: code, Target: decision.Target, Reason: decision.Reason}
}

type targetGateContextKey struct{}

type targetGateContextValue struct {
	gate  *TargetGate
	scope TargetScope
}

// WithTargetGate attaches the gate and scope to ctx so hooks, tools and custom
// tool executors share the same fail-closed policy boundary.
func WithTargetGate(ctx context.Context, gate *TargetGate, scope TargetScope) context.Context {
	if gate == nil {
		return ctx
	}
	return context.WithValue(ctx, targetGateContextKey{}, targetGateContextValue{gate: gate, scope: scope})
}

// TargetGateFromContext returns the attached gate and scope (nil when absent).
func TargetGateFromContext(ctx context.Context) (*TargetGate, TargetScope) {
	value, ok := ctx.Value(targetGateContextKey{}).(targetGateContextValue)
	if !ok {
		return nil, TargetScope{}
	}
	return value.gate, value.scope
}

// --- DB-backed store and operator approval waiter ---

type dbTargetStore struct {
	database *db.DB
}

func (s *dbTargetStore) GateEnabled(ctx context.Context, scope TargetScope) (bool, error) {
	if scope.TaskID > 0 {
		return s.database.TaskTargetGateEnabled(ctx, scope.TaskID)
	}
	if scope.ConversationID > 0 {
		return s.database.ConversationTargetGateEnabled(ctx, scope.ConversationID)
	}
	return false, nil
}

func (s *dbTargetStore) TurboEnabled(ctx context.Context, scope TargetScope) (bool, error) {
	if scope.TaskID <= 0 {
		return false, nil
	}
	return s.database.TaskTurboEnabled(ctx, scope.TaskID)
}

func (s *dbTargetStore) ActivePins(ctx context.Context, scope TargetScope, host string) ([]TargetPin, error) {
	savedPins, err := s.database.ListActiveTargetPins(ctx, scope.ScopeType(), scope.ScopeID(), host)
	if err != nil {
		return nil, err
	}
	out := make([]TargetPin, 0, len(savedPins))
	for _, pin := range savedPins {
		out = append(out, TargetPin(pin))
	}
	return out, nil
}

func (s *dbTargetStore) SavePin(ctx context.Context, pin TargetPin) (*TargetPin, error) {
	savedPin, err := s.database.SaveTargetPin(ctx, db.TargetPin(pin))
	if err != nil {
		return nil, err
	}
	converted := TargetPin(*savedPin)
	return &converted, nil
}

func (s *dbTargetStore) AssetRules(ctx context.Context, taskID int64) (block, allow []db.AssetInterceptRule, err error) {
	return s.database.TargetAssetRules(ctx, taskID)
}

func (s *dbTargetStore) ScopeGrants(ctx context.Context, scope TargetScope) ([]db.TargetScopeGrant, error) {
	if scope.TaskID <= 0 {
		return nil, nil
	}
	return s.database.TaskScopeGrants(ctx, scope.TaskID)
}

type dbTargetApprover struct {
	database     *db.DB
	pollInterval time.Duration
}

func (a *dbTargetApprover) RequestTargetApproval(ctx context.Context, request TargetApprovalRequest) (TargetApprovalResult, error) {
	if a == nil || a.database == nil {
		return TargetApprovalResult{}, fmt.Errorf("target approval database is unavailable")
	}
	if request.Scope.TaskID > 0 {
		if enabled, stateErr := a.database.TaskTargetGateEnabled(ctx, request.Scope.TaskID); stateErr == nil && !enabled {
			return TargetApprovalResult{Approved: true, GateDisabled: true, Reason: "target gate switched off"}, nil
		}
	}
	timeout := request.Timeout
	if timeout <= 0 {
		timeout = TargetApprovalTimeout
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	if taskID == "" && request.Scope.TaskID > 0 {
		taskID = strconv.FormatInt(request.Scope.TaskID, 10)
	}
	conversationID := ConvIDFromContext(ctx)
	if conversationID == 0 {
		conversationID = request.Scope.ConversationID
	}
	input, _ := json.Marshal(map[string]any{"host": request.Target.Host})
	reason := "[target-gate] approve outbound connection to " + request.Target.Host
	pendingID, err := a.database.CreateInterceptPendingWithRisk(0, conversationID, taskID, agentName, targetApprovalToolName, input, reason, "medium")
	if err != nil {
		return TargetApprovalResult{}, err
	}
	if request.Turbo {
		resolved, resolveErr := a.database.ResolveInterceptWithDecidedBy(pendingID, "allowed", "allow", "auto-approved by turbo mode", "turbo")
		if resolveErr != nil {
			return TargetApprovalResult{}, resolveErr
		}
		if !resolved {
			return TargetApprovalResult{Approved: false, ApprovalID: pendingID, Reason: "turbo approval could not be recorded", ErrorCode: TargetErrorDenied}, nil
		}
		return TargetApprovalResult{Approved: true, ApprovalID: pendingID}, nil
	}
	detail, _ := json.Marshal(map[string]any{"pending_id": pendingID, "host": request.Target.Host, "target_gate": true})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("target gate requests approval for %s (#%d)", request.Target.Host, pendingID),
		Detail:  string(detail),
	}
	if conversationID != 0 {
		_, _ = a.database.AppendConvActivity(conversationID, activity)
	} else if emit := taskEmitFromCtx(ctx); emit != nil {
		emit(activity)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	pollInterval := a.pollInterval
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_, _ = a.database.ResolveInterceptWithDecidedBy(pendingID, "denied", "deny", "work cancelled", "system")
			return TargetApprovalResult{Approved: false, ApprovalID: pendingID, Reason: "work cancelled", ErrorCode: TargetErrorDenied}, nil
		case <-timer.C:
			_, _ = a.database.ResolveInterceptWithDecidedBy(pendingID, "timeout", "deny", TargetErrorDenied+": target approval timed out", "system")
			return TargetApprovalResult{Approved: false, ApprovalID: pendingID, Reason: "target approval timed out", ErrorCode: TargetErrorDenied}, nil
		case <-ticker.C:
			if request.Scope.TaskID > 0 {
				enabled, stateErr := a.database.TaskTargetGateEnabled(ctx, request.Scope.TaskID)
				if stateErr == nil && !enabled {
					_, _ = a.database.ClosePendingTargetApprovals(ctx, strconv.FormatInt(request.Scope.TaskID, 10), "target gate switched off; retry the tool call")
					return TargetApprovalResult{Approved: true, ApprovalID: pendingID, GateDisabled: true, Reason: "target gate switched off"}, nil
				}
			}
			row, rowErr := a.database.GetInterceptPending(pendingID)
			if rowErr != nil || row == nil {
				continue
			}
			switch row.Status {
			case "pending":
				continue
			case "allowed":
				return TargetApprovalResult{Approved: true, ApprovalID: pendingID}, nil
			default:
				reason := row.Reason
				if reason == "" {
					reason = "target approval was denied"
				}
				return TargetApprovalResult{Approved: false, ApprovalID: pendingID, Reason: reason, ErrorCode: TargetErrorDenied}, nil
			}
		}
	}
}

func (a *dbTargetApprover) RejectTargetApproval(ctx context.Context, approvalID int64, reason string) error {
	return a.database.DenyTargetApproval(ctx, approvalID, reason)
}
