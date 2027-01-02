package intercept_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/enrich"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
)

type fakeTargetStore struct {
	mu         sync.Mutex
	enabled    bool
	turbo      bool
	pins       map[string][]intercept.TargetPin
	blockRules []db.AssetInterceptRule
	allowRules []db.AssetInterceptRule
	grants     []db.TargetScopeGrant
	saved      []intercept.TargetPin
	nextID     int
}

func newFakeTargetStore() *fakeTargetStore {
	return &fakeTargetStore{enabled: true, pins: map[string][]intercept.TargetPin{}}
}

func (s *fakeTargetStore) scopeKey(scope intercept.TargetScope) string {
	return scope.ScopeType() + ":" + scope.ScopeID()
}

func (s *fakeTargetStore) GateEnabled(_ context.Context, _ intercept.TargetScope) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled, nil
}

func (s *fakeTargetStore) TurboEnabled(_ context.Context, _ intercept.TargetScope) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.turbo, nil
}

func (s *fakeTargetStore) setTurbo(turbo bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.turbo = turbo
}

func (s *fakeTargetStore) ActivePins(_ context.Context, scope intercept.TargetScope, host string) ([]intercept.TargetPin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []intercept.TargetPin{}
	for _, pin := range s.pins[s.scopeKey(scope)+"|"+host] {
		if pin.RevokedAt == nil {
			out = append(out, pin)
		}
	}
	return out, nil
}

func (s *fakeTargetStore) SavePin(_ context.Context, pin intercept.TargetPin) (*intercept.TargetPin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	pin.ID = fmt.Sprintf("pin%012d", s.nextID)
	if pin.PinnedIPs == nil {
		pin.PinnedIPs = []string{}
	}
	key := pin.ScopeType + ":" + pin.ScopeID + "|" + pin.Host
	replaced := false
	for index := range s.pins[key] {
		if s.pins[key][index].TargetKey == pin.TargetKey && s.pins[key][index].RevokedAt == nil {
			s.pins[key][index] = pin
			replaced = true
			break
		}
	}
	if !replaced {
		s.pins[key] = append(s.pins[key], pin)
	}
	s.saved = append(s.saved, pin)
	return &pin, nil
}

func (s *fakeTargetStore) AssetRules(_ context.Context, _ string) (block, allow []db.AssetInterceptRule, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]db.AssetInterceptRule(nil), s.blockRules...), append([]db.AssetInterceptRule(nil), s.allowRules...), nil
}

func (s *fakeTargetStore) ScopeGrants(_ context.Context, _ intercept.TargetScope) ([]db.TargetScopeGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]db.TargetScopeGrant(nil), s.grants...), nil
}

func (s *fakeTargetStore) savedPins() []intercept.TargetPin {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]intercept.TargetPin(nil), s.saved...)
}

func (s *fakeTargetStore) addPin(pin intercept.TargetPin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := pin.ScopeType + ":" + pin.ScopeID + "|" + pin.Host
	s.pins[key] = append(s.pins[key], pin)
}

func (s *fakeTargetStore) addResolverPin(scope intercept.TargetScope, host, targetKey string, ips []string) {
	s.addPin(intercept.TargetPin{
		ScopeType: scope.ScopeType(), ScopeID: scope.ScopeID(), TargetKey: targetKey,
		Host: host, PinnedIPs: append([]string(nil), ips...), CreatedBy: "operator",
	})
}

type fakeResolver struct {
	mu    sync.Mutex
	ips   map[string][]string
	calls []string
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{ips: map[string][]string{}}
}

func (r *fakeResolver) set(host string, ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ips[host] = append([]string(nil), ips...)
}

func (r *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	var out []net.IPAddr
	for _, value := range r.ips[host] {
		if ip := net.ParseIP(value); ip != nil {
			out = append(out, net.IPAddr{IP: ip})
		}
	}
	return out, nil
}

func (r *fakeResolver) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

type fakeApprover struct {
	mu          sync.Mutex
	requests    []intercept.TargetApprovalRequest
	requestCh   chan intercept.TargetApprovalRequest
	decisionCh  chan bool
	approve     bool
	approvalID  string
	rejectedIDs []string
	rejections  []string
}

func (a *fakeApprover) RequestTargetApproval(ctx context.Context, request intercept.TargetApprovalRequest) (intercept.TargetApprovalResult, error) {
	a.mu.Lock()
	a.requests = append(a.requests, request)
	requestCh := a.requestCh
	decisionCh := a.decisionCh
	approved := a.approve
	approvalID := a.approvalID
	a.mu.Unlock()
	if requestCh != nil {
		select {
		case requestCh <- request:
		case <-ctx.Done():
			return intercept.TargetApprovalResult{}, ctx.Err()
		}
	}
	if decisionCh != nil {
		select {
		case approved = <-decisionCh:
		case <-ctx.Done():
			return intercept.TargetApprovalResult{}, ctx.Err()
		}
	}
	if approved {
		return intercept.TargetApprovalResult{Approved: true, ApprovalID: approvalID}, nil
	}
	return intercept.TargetApprovalResult{Approved: false, ApprovalID: approvalID, Reason: "denied by operator", ErrorCode: intercept.TargetErrorDenied}, nil
}

func (a *fakeApprover) RejectTargetApproval(_ context.Context, approvalID string, reason string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rejectedIDs = append(a.rejectedIDs, approvalID)
	a.rejections = append(a.rejections, reason)
	return nil
}

func (a *fakeApprover) requestCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.requests)
}

func (a *fakeApprover) rejectedCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.rejectedIDs)
}

func targetKeyStrings(targets []intercept.Target) []string {
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		out = append(out, target.Key.String())
	}
	return out
}

func TestTargetExtraction(t *testing.T) {
	cases := []struct {
		name string
		text string
		want []string
	}{
		{"python slice is not IPv6", `python -c "print(d[::2])"`, nil},
		{"ruby slice is not IPv6", `ruby -e "puts a[1::2]"`, nil},
		{"chained slices", `python -c "print(arr[0][::2])"`, nil},
		{"docker port mapping is not a target", `docker run -p 8080:80 nginx`, nil},
		{"url is extracted", `curl https://example.com/path?q=1`, []string{"example.com:443"}},
		{"url trailing dots are normalized in one pass", `curl https://example.com../path`, []string{"example.com:443"}},
		{"bare trailing dots are normalized", `curl example.com..`, []string{"example.com"}},
		{"bare host port", `curl example.com:8080/api`, []string{"example.com:8080"}},
		{"dotted quad with port", `curl 127.0.0.1:8080`, []string{"127.0.0.1:8080"}},
		{"dotted quad without port", `ping 127.0.0.1`, []string{"127.0.0.1"}},
		{"octal ipv4", `curl 0177.0.0.1:8080`, []string{"127.0.0.1:8080"}},
		{"short ipv4", `curl 127.1:8080`, []string{"127.0.0.1:8080"}},
		{"decimal ipv4", `curl 2130706433:8080`, []string{"127.0.0.1:8080"}},
		{"hex ipv4", `curl 0x7f000001:8080`, []string{"127.0.0.1:8080"}},
		{"ipv6 url", `curl http://[::1]:8080/x`, []string{"[::1]:8080"}},
		{"zero network is ignored", `curl 0.1.2.3:8080`, nil},
		{"zero url is ignored", `curl http://0.0.0.0:8080/`, nil},
		{"real target beside slice still extracted", `python -c "print(d[::2])" && curl 127.1:8080`, []string{"127.0.0.1:8080"}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got := targetKeyStrings(intercept.ExtractTargets(testCase.text))
			if len(got) != len(testCase.want) {
				t.Fatalf("ExtractTargets(%q) = %v, want %v", testCase.text, got, testCase.want)
			}
			for index := range got {
				if got[index] != testCase.want[index] {
					t.Fatalf("ExtractTargets(%q) = %v, want %v", testCase.text, got, testCase.want)
				}
			}
		})
	}
}

func TestTargetZeroDNSForUnapprovedHostname(t *testing.T) {
	store := newFakeTargetStore()
	resolver := newFakeResolver()
	approver := &fakeApprover{approve: false, approvalID: "9"}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: "1"}
	target := intercept.Target{Key: intercept.TargetKey{Host: "unapproved.example.com", Port: 443}}

	decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
	if err == nil || intercept.TargetErrorCode(err) != intercept.TargetErrorDenied {
		t.Fatalf("CheckTargets err = %v, want TARGET_DENIED", err)
	}
	if resolver.callCount() != 0 {
		t.Fatalf("resolver was called %d times for an unapproved hostname, want 0", resolver.callCount())
	}
	if approver.requestCount() != 1 {
		t.Fatalf("approval requests = %d, want 1", approver.requestCount())
	}
	if len(decisions) != 1 || decisions[0].Allowed {
		t.Fatalf("decisions = %+v, want one denied decision", decisions)
	}
	if len(store.savedPins()) != 0 {
		t.Fatalf("denied target saved pins: %+v", store.savedPins())
	}

	decision, coverErr := gate.CheckCoveredTarget(context.Background(), scope, target)
	if coverErr == nil || intercept.TargetErrorCode(coverErr) != intercept.TargetErrorApprovalPending {
		t.Fatalf("CheckCoveredTarget err = %v, want TARGET_APPROVAL_PENDING", coverErr)
	}
	if decision.Allowed || resolver.callCount() != 0 {
		t.Fatalf("uncovered target allowed or resolved: decision=%+v calls=%d", decision, resolver.callCount())
	}
}

func TestTargetApprovalBlockedResolvedIP(t *testing.T) {
	store := newFakeTargetStore()
	store.blockRules = []db.AssetInterceptRule{{Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/8", Note: "internal range"}}
	resolver := newFakeResolver()
	resolver.set("approved.example.com", "10.1.2.3")
	requestCh := make(chan intercept.TargetApprovalRequest, 1)
	decisionCh := make(chan bool, 1)
	approver := &fakeApprover{approvalID: "42", requestCh: requestCh, decisionCh: decisionCh}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: "7"}
	target := intercept.Target{Key: intercept.TargetKey{Host: "approved.example.com", Port: 443}}

	type outcome struct {
		decisions []intercept.TargetDecision
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
		done <- outcome{decisions: decisions, err: err}
	}()

	var request intercept.TargetApprovalRequest
	select {
	case request = <-requestCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for target approval request")
	}
	if request.Target.Host != "approved.example.com" {
		t.Fatalf("approval request host = %q", request.Target.Host)
	}
	if resolver.callCount() != 0 {
		t.Fatalf("resolver was called before operator approval: %d", resolver.callCount())
	}
	decisionCh <- true

	var result outcome
	select {
	case result = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CheckTargets result")
	}
	if result.err == nil || intercept.TargetErrorCode(result.err) != intercept.TargetErrorDenied {
		t.Fatalf("CheckTargets err = %v, want TARGET_DENIED", result.err)
	}
	if resolver.callCount() != 1 {
		t.Fatalf("resolver calls = %d, want 1 after approval", resolver.callCount())
	}
	if approver.rejectedCount() != 1 {
		t.Fatalf("blocked approval was not rejected: %+v", approver.rejections)
	}
	if len(store.savedPins()) != 0 {
		t.Fatalf("blocked resolved IP pinned a host: %+v", store.savedPins())
	}
	if len(result.decisions) != 1 || result.decisions[0].Allowed || result.decisions[0].ErrorCode != intercept.TargetErrorDenied {
		t.Fatalf("decision = %+v, want denied with TARGET_DENIED", result.decisions)
	}
}

func TestTargetApprovalCapFiveBeforeLookup(t *testing.T) {
	store := newFakeTargetStore()
	resolver := newFakeResolver()
	approver := &fakeApprover{approve: false}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: "8"}
	targets := make([]intercept.Target, 0, 7)
	for _, host := range []string{
		"one.example.com", "two.example.com", "three.example.com", "four.example.com",
		"five.example.com", "six.example.com", "seven.example.com",
	} {
		targets = append(targets, intercept.Target{Key: intercept.TargetKey{Host: host, Port: 443}})
	}
	decisions, err := gate.CheckTargets(context.Background(), scope, targets)
	if err == nil {
		t.Fatal("expected denial error")
	}
	if approver.requestCount() != intercept.MaxTargetApprovalsPerCall {
		t.Fatalf("approval requests = %d, want %d", approver.requestCount(), intercept.MaxTargetApprovalsPerCall)
	}
	if resolver.callCount() != 0 {
		t.Fatalf("resolver calls = %d, want 0", resolver.callCount())
	}
	if len(store.savedPins()) != 0 {
		t.Fatalf("pins saved on denied approvals: %+v", store.savedPins())
	}
	if len(decisions) != 7 || decisions[5].ErrorCode != intercept.TargetErrorApprovalLimit || decisions[6].ErrorCode != intercept.TargetErrorApprovalLimit {
		t.Fatalf("decisions = %+v, want approval limit on targets 6 and 7", decisions)
	}
}

func TestTargetBlockRulesRunBeforeDNS(t *testing.T) {
	store := newFakeTargetStore()
	store.blockRules = []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin", Note: "blocked admin"}}
	resolver := newFakeResolver()
	approver := &fakeApprover{approve: true, approvalID: "1"}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: "9"}
	target, err := intercept.ParseURLTarget("https://blocked.example.com/admin/panel")
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
	if err == nil || intercept.TargetErrorCode(err) != intercept.TargetErrorDenied {
		t.Fatalf("CheckTargets err = %v, want TARGET_DENIED", err)
	}
	if resolver.callCount() != 0 || approver.requestCount() != 0 {
		t.Fatalf("resolver calls=%d approval requests=%d, want 0/0", resolver.callCount(), approver.requestCount())
	}
	if len(decisions) != 1 || decisions[0].Source != "block_rule" {
		t.Fatalf("decisions = %+v, want block_rule denial", decisions)
	}
}

func TestTargetScopeGrantAndExemptionCoverWithoutApproval(t *testing.T) {
	store := newFakeTargetStore()
	store.grants = []db.TargetScopeGrant{{ScopeType: "task", ScopeID: "10", Kind: "domain_suffix", Value: "example.com"}}
	resolver := newFakeResolver()
	resolver.set("scope.example.com", "203.0.113.5")
	resolver.set("exempt.test", "203.0.113.6")
	approver := &fakeApprover{approve: false}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: "10"}

	grantDecisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{
		{Key: intercept.TargetKey{Host: "scope.example.com", Port: 443}},
	})
	if err != nil {
		t.Fatalf("scope grant CheckTargets: %v", err)
	}
	if approver.requestCount() != 0 {
		t.Fatalf("scope-grant target opened %d approvals, want 0", approver.requestCount())
	}
	if len(grantDecisions) != 1 || !grantDecisions[0].Allowed || grantDecisions[0].Source != "scope_grant" {
		t.Fatalf("scope-grant decision = %+v", grantDecisions)
	}

	store.allowRules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "exempt.test", Action: "allow"}}
	exemptDecisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{
		{Key: intercept.TargetKey{Host: "exempt.test", Port: 443}},
	})
	if err != nil {
		t.Fatalf("exemption CheckTargets: %v", err)
	}
	if approver.requestCount() != 0 {
		t.Fatalf("exemption target opened %d approvals, want 0", approver.requestCount())
	}
	if len(exemptDecisions) != 1 || !exemptDecisions[0].Allowed || exemptDecisions[0].Source != "exemption" {
		t.Fatalf("exemption decision = %+v", exemptDecisions)
	}
	if resolver.callCount() != 2 {
		t.Fatalf("resolver calls = %d, want 2", resolver.callCount())
	}
	saved := store.savedPins()
	if len(saved) != 2 || saved[0].CreatedBy != "scope_grant" || saved[1].CreatedBy != "exemption" {
		t.Fatalf("saved pins = %+v", saved)
	}
}

type gateDisabledApprover struct{}

func (gateDisabledApprover) RequestTargetApproval(_ context.Context, _ intercept.TargetApprovalRequest) (intercept.TargetApprovalResult, error) {
	return intercept.TargetApprovalResult{Approved: true, ApprovalID: "77", GateDisabled: true, Reason: "target gate switched off"}, nil
}

func (gateDisabledApprover) RejectTargetApproval(_ context.Context, _ string, _ string) error {
	return nil
}

func TestTargetGateGateDisabledAllowsWaiterWithoutPin(t *testing.T) {
	store := newFakeTargetStore()
	resolver := newFakeResolver()
	resolver.set("waiter.example.com", "203.0.113.20")
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: gateDisabledApprover{}}
	scope := intercept.TargetScope{TaskID: "15"}
	target := intercept.Target{Key: intercept.TargetKey{Host: "waiter.example.com", Port: 443}}

	decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
	if err != nil {
		t.Fatalf("CheckTargets err = %v, want nil after gate switch-off", err)
	}
	if len(decisions) != 1 || !decisions[0].Allowed || decisions[0].Source != "gate_disabled" {
		t.Fatalf("decisions = %+v, want allowed gate_disabled", decisions)
	}
	if len(store.savedPins()) != 0 || resolver.callCount() != 0 {
		t.Fatalf("gate switch-off resolved or pinned: pins=%+v resolver=%d", store.savedPins(), resolver.callCount())
	}
}

type switchOffApprover struct {
	store *fakeTargetStore
}

func (a switchOffApprover) RequestTargetApproval(_ context.Context, _ intercept.TargetApprovalRequest) (intercept.TargetApprovalResult, error) {
	a.store.setEnabled(false)
	return intercept.TargetApprovalResult{Approved: true, ApprovalID: "88"}, nil
}

func (switchOffApprover) RejectTargetApproval(_ context.Context, _ string, _ string) error {
	return nil
}

func (s *fakeTargetStore) setEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = enabled
}

func TestTargetGateSwitchOffRaceNeverPins(t *testing.T) {
	store := newFakeTargetStore()
	resolver := newFakeResolver()
	resolver.set("race.example.com", "203.0.113.21")
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: switchOffApprover{store: store}}
	scope := intercept.TargetScope{TaskID: "16"}
	target := intercept.Target{Key: intercept.TargetKey{Host: "race.example.com", Port: 443}}

	decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
	if err != nil {
		t.Fatalf("CheckTargets err = %v, want nil", err)
	}
	if len(decisions) != 1 || !decisions[0].Allowed || decisions[0].Source != "gate_disabled" {
		t.Fatalf("decisions = %+v, want allowed gate_disabled", decisions)
	}
	if len(store.savedPins()) != 0 {
		t.Fatalf("a race with gate switch-off saved a pin: %+v", store.savedPins())
	}
}

func TestTargetPinnedDialerBlocksDNSRebinding(t *testing.T) {
	store := newFakeTargetStore()
	resolver := newFakeResolver()
	resolver.set("pinned.example.com", "203.0.113.10")
	approver := &fakeApprover{approve: true, approvalID: "3"}
	gate := &intercept.TargetGate{Store: store, Resolver: resolver, Approver: approver}
	scope := intercept.TargetScope{TaskID: "11"}
	target := intercept.Target{Key: intercept.TargetKey{Host: "pinned.example.com", Port: 443}}
	decisions, err := gate.CheckTargets(context.Background(), scope, []intercept.Target{target})
	if err != nil || len(decisions) != 1 || !decisions[0].Allowed {
		t.Fatalf("approval failed: decisions=%+v err=%v", decisions, err)
	}
	if resolver.callCount() != 1 {
		t.Fatalf("initial resolver calls = %d, want 1", resolver.callCount())
	}
	resolver.set("pinned.example.com", "203.0.113.99")

	var mu sync.Mutex
	var dialed []string
	dialer := &intercept.PinnedDialer{
		Gate: gate, Scope: scope,
		DialContextFunc: func(_ context.Context, _ string, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			return stubConn{}, nil
		},
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "pinned.example.com:443"); err != nil {
		t.Fatalf("PinnedDialer.DialContext: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "203.0.113.10:443" {
		t.Fatalf("dialed addresses = %v, want only pinned 203.0.113.10:443", dialed)
	}
	if resolver.callCount() != 1 {
		t.Fatalf("PinnedDialer re-resolved the hostname: calls=%d", resolver.callCount())
	}

	resolver.set("pinned.example.com", "203.0.113.99")
	failingDialer := &intercept.PinnedDialer{
		Gate: gate, Scope: scope,
		DialContextFunc: func(_ context.Context, _ string, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			return nil, io.ErrUnexpectedEOF
		},
	}
	if _, err := failingDialer.DialContext(context.Background(), "tcp", "pinned.example.com:443"); err == nil {
		t.Fatal("expected dial failure")
	}
	for _, address := range dialed {
		if strings.Contains(address, "203.0.113.99") {
			t.Fatalf("PinnedDialer dialed the rebound IP: %v", dialed)
		}
	}
}

func TestTargetPinnedDialerRejectsNameOnlyPin(t *testing.T) {
	store := newFakeTargetStore()
	scope := intercept.TargetScope{TaskID: "12"}
	store.addPin(intercept.TargetPin{
		ScopeType: "task", ScopeID: "12", TargetKey: "nameonly.example.com:443",
		Host: "nameonly.example.com", Port: 443, NameOnlyEffective: true, CreatedBy: "operator",
	})
	resolver := newFakeResolver()
	gate := &intercept.TargetGate{Store: store, Resolver: resolver}
	dialed := 0
	dialer := &intercept.PinnedDialer{
		Gate: gate, Scope: scope,
		DialContextFunc: func(context.Context, string, string) (net.Conn, error) {
			dialed++
			return stubConn{}, nil
		},
	}
	_, err := dialer.DialContext(context.Background(), "tcp", "nameonly.example.com:443")
	if intercept.TargetErrorCode(err) != intercept.TargetErrorApprovalPending {
		t.Fatalf("err = %v, want TARGET_APPROVAL_PENDING", err)
	}
	if dialed != 0 || resolver.callCount() != 0 {
		t.Fatalf("name-only direct dial attempted: dialed=%d resolver=%d", dialed, resolver.callCount())
	}
}

func TestTargetRedirectHopsAreRechecked(t *testing.T) {
	store := newFakeTargetStore()
	scope := intercept.TargetScope{TaskID: "13"}
	store.addResolverPin(scope, "first.example.com", "first.example.com:443", []string{"203.0.113.1"})
	gate := &intercept.TargetGate{Store: store, Resolver: newFakeResolver()}
	firstRequest, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://first.example.com/", nil)
	via := []*http.Request{firstRequest}
	if err := gate.CheckRedirect(scope, firstRequest, via); err != nil {
		t.Fatalf("covered redirect hop rejected: %v", err)
	}
	uncoveredRequest, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://hop.example.com/", nil)
	err := gate.CheckRedirect(scope, uncoveredRequest, via)
	if intercept.TargetErrorCode(err) != intercept.TargetErrorApprovalPending {
		t.Fatalf("uncovered redirect hop err = %v, want TARGET_APPROVAL_PENDING", err)
	}
}

func TestEnrichRefusesUnapprovedScopeTargets(t *testing.T) {
	store := newFakeTargetStore()
	gate := &intercept.TargetGate{Store: store, Resolver: newFakeResolver()}
	scope := intercept.TargetScope{TaskID: "14"}
	engine := enrich.New(nil, nil, 1)
	defer engine.Close()
	engine.SetTargetGate(gate, scope)
	resolver := &fakeEnrichResolver{}
	engine.SetResolver(resolver)
	var probeCalls int
	engine.SetProbeClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		probeCalls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})

	if err := engine.ResolveDomainNow(context.Background(), "77", "unapproved.example.com"); err == nil {
		t.Fatal("enrichment resolved an unapproved domain")
	}
	if resolver.calls != 0 {
		t.Fatalf("enrichment DNS resolver calls = %d, want 0", resolver.calls)
	}
	if err := engine.ProbeSiteNow(context.Background(), "78", "https://unapproved.example.com/"); err == nil {
		t.Fatal("enrichment probed an unapproved site")
	}
	if probeCalls != 0 {
		t.Fatalf("enrichment HTTP probe calls = %d, want 0", probeCalls)
	}

	store.addResolverPin(scope, "allowed.example.com", "allowed.example.com:443", []string{"203.0.113.7"})
	if err := engine.ResolveDomainNow(context.Background(), "79", "allowed.example.com"); err != nil {
		t.Fatalf("covered enrichment refused: %v", err)
	}
	if resolver.calls != 1 {
		t.Fatalf("covered enrichment resolver calls = %d, want 1", resolver.calls)
	}
	if err := engine.ProbeSiteNow(context.Background(), "80", "https://allowed.example.com/"); err != nil {
		t.Fatalf("covered probe refused: %v", err)
	}
	if probeCalls != 1 {
		t.Fatalf("covered probe calls = %d, want 1", probeCalls)
	}
}

type fakeEnrichResolver struct {
	calls int
}

func (r *fakeEnrichResolver) Lookup(_ context.Context, _ string) (enrich.DNSLookup, error) {
	r.calls++
	return enrich.DNSLookup{A: []string{"203.0.113.7"}}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type stubConn struct{}

func (stubConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (stubConn) Write(data []byte) (int, error)   { return len(data), nil }
func (stubConn) Close() error                     { return nil }
func (stubConn) LocalAddr() net.Addr              { return stubAddr("local") }
func (stubConn) RemoteAddr() net.Addr             { return stubAddr("remote") }
func (stubConn) SetDeadline(time.Time) error      { return nil }
func (stubConn) SetReadDeadline(time.Time) error  { return nil }
func (stubConn) SetWriteDeadline(time.Time) error { return nil }

type stubAddr string

func (a stubAddr) Network() string { return "tcp" }
func (a stubAddr) String() string  { return string(a) }
