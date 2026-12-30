package sandbox

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	DecisionAllow         = "allow"
	DecisionDeny          = "deny"
	DecisionResolveFailed = "resolve_failed"
)

const (
	ReasonAllowed            = "allowed"
	ReasonNotApproved        = "not_approved"
	ReasonNeverListed        = "never_listed"
	ReasonPrivateNotApproved = "private_not_approved"
	ReasonResolveFailed      = "resolve_failed"
	ReasonInvalidTarget      = "invalid_target"
	ReasonInvalidScope       = "invalid_scope"
	ReasonUnauthorized       = "unauthorized"
)

const (
	ProtocolHTTP    = "http"
	ProtocolSOCKS5  = "socks5"
	ProtocolBackLeg = "backleg"
)

const (
	CaptureTokenHeader = "X-Imtrex-Capture-Token"
	CaptureTaskHeader  = "X-Imtrex-Task-ID"
	ResolveFailedCode  = "TARGET_RESOLVE_FAILED"
)

// EgressDecision is one policy verdict and one egress.jsonl audit line.
type EgressDecision struct {
	Timestamp  time.Time `json:"ts"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	Protocol   string    `json:"proto"`
	Decision   string    `json:"decision"`
	ResolvedIP string    `json:"resolved_ip"`
	Reason     string    `json:"reason"`
}

// IPResolver is the DNS lookup boundary so tests can prove fail-closed behavior.
type IPResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// EgressPolicy is the deny-by-default allowlist for one task's egress.
type EgressPolicy struct {
	TaskID      int64      `json:"task_id,omitempty"`
	Domains     []string   `json:"domains,omitempty"`
	Networks    []string   `json:"networks,omitempty"`
	NeverCIDRs  []string   `json:"never_cidrs,omitempty"`
	DNSResolver string     `json:"dns_resolver,omitempty"`
	Resolver    IPResolver `json:"-"`

	mutex          sync.Mutex
	compiled       bool
	compileError   error
	domainSuffixes []string
	networkRules   []netip.Prefix
	neverRules     []netip.Prefix
	resolver       IPResolver
}

// ProxyConfig configures the HTTP CONNECT, SOCKS5 and back-leg listeners.
type ProxyConfig struct {
	HTTPAddr        string        `json:"http_addr"`
	SOCKS5Addr      string        `json:"socks5_addr"`
	BackLegAddr     string        `json:"back_leg_addr"`
	AuditPath       string        `json:"audit_path"`
	CaptureUpstream string        `json:"capture_upstream,omitempty"`
	CaptureToken    string        `json:"capture_token,omitempty"`
	Policy          *EgressPolicy `json:"policy"`
}

// ExecRequest is the runner-side sandbox command request contract.
type ExecRequest struct {
	TaskID        int64             `json:"task_id"`
	Command       []string          `json:"command"`
	Env           map[string]string `json:"env,omitempty"`
	WorkingDir    string            `json:"working_dir,omitempty"`
	TimeoutMillis int64             `json:"timeout_ms,omitempty"`
}

// ExecResponse is the runner-side sandbox command result contract.
type ExecResponse struct {
	ExitCode   int      `json:"exit_code"`
	Stdout     string   `json:"stdout,omitempty"`
	Stderr     string   `json:"stderr,omitempty"`
	TimedOut   bool     `json:"timed_out,omitempty"`
	ProxyHosts []string `json:"proxy_hosts,omitempty"`
	Error      string   `json:"error,omitempty"`
}
