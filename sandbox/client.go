package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	SandboxModeEnv      = "IMTREX_SANDBOX"
	SandboxModeRequired = "required"
	SandboxModeOff      = "off"
	RunnerURLEnv        = "IMTREX_RUNNER_URL"
	RunnerTokenEnv      = "IMTREX_RUNNER_TOKEN"
	DefaultRunnerURL    = "http://127.0.0.1:8790"
	EgressAuditDirEnv   = "IMTREX_EGRESS_AUDIT_DIR"

	TaskScopeEnv       = "IMTREX_TASK_SCOPE"
	TaskDomainsEnv     = "IMTREX_TASK_DOMAINS"
	TaskCIDRsEnv       = "IMTREX_TASK_CIDRS"
	TaskDNSEnv         = "IMTREX_TASK_DNS"
	TaskNeverCIDRsEnv  = "IMTREX_NEVER_CIDRS"
	CaptureUpstreamEnv = "IMTREX_CAPTURE_UPSTREAM"
	CaptureTokenEnv    = "IMTREX_CAPTURE_TOKEN"

	defaultEgressHTTPMaxRedirects = 10
	defaultEgressAuditTailBytes   = 1 << 20
	defaultEgressAuditLimit       = 10
)

// RunnerClientConfig configures the panel's authenticated HTTP client to imtrex-runner.
type RunnerClientConfig struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// RunnerClient is the panel-side control-plane client for imtrex-runner.
type RunnerClient struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// RunnerError describes a non-success response from imtrex-runner.
type RunnerError struct {
	StatusCode int
	Method     string
	Path       string
	Message    string
}

func (runnerErr *RunnerError) Error() string {
	if runnerErr == nil {
		return ""
	}
	if runnerErr.Message != "" {
		return fmt.Sprintf("imtrex-runner %s %s: status %d: %s", runnerErr.Method, runnerErr.Path, runnerErr.StatusCode, runnerErr.Message)
	}
	return fmt.Sprintf("imtrex-runner %s %s: status %d", runnerErr.Method, runnerErr.Path, runnerErr.StatusCode)
}

// RunnerHealth is the GET /health response from imtrex-runner.
type RunnerHealth struct {
	OK      bool   `json:"ok"`
	Service string `json:"service,omitempty"`
	Error   string `json:"error,omitempty"`
}

// RunnerTaskRequest is the POST /kill and POST /delete request body.
type RunnerTaskRequest struct {
	TaskID int64 `json:"task_id"`
}

// EgressHTTPOptions configures the panel-side policy-enforced HTTP client.
type EgressHTTPOptions struct {
	Policy       *EgressPolicy
	ProxyURL     string
	CACertPath   string
	DialContext  func(ctx context.Context, network string, address string) (net.Conn, error)
	MaxRedirects int
}

// EgressDeniedError reports the policy decision that rejected an HTTP request.
type EgressDeniedError struct {
	Decision EgressDecision
}

func (denied *EgressDeniedError) Error() string {
	if denied == nil {
		return "egress denied"
	}
	reason := denied.Decision.Reason
	if reason == "" {
		reason = ReasonInvalidTarget
	}
	return "egress denied: " + reason
}

// EgressHTTPClient enforces EgressPolicy on every request, redirect hop and dial.
type EgressHTTPClient struct {
	policy          *EgressPolicy
	transport       *http.Transport
	client          *http.Client
	baseDialContext func(ctx context.Context, network string, address string) (net.Conn, error)
	proxyAddress    string
	proxyIsLoopback bool
}

// EgressAuditReport is the egress.jsonl metadata and newest-first recent decisions.
type EgressAuditReport struct {
	Path       string           `json:"path"`
	Exists     bool             `json:"exists"`
	SizeBytes  int64            `json:"size_bytes,omitempty"`
	ModifiedAt *time.Time       `json:"modified_at,omitempty"`
	Error      string           `json:"error,omitempty"`
	Decisions  []EgressDecision `json:"decisions"`
}

// SandboxMode returns the normalized execution sandbox mode; required is the default.
func SandboxMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(SandboxModeEnv))) {
	case "off", "0", "false", "disabled", "none":
		return SandboxModeOff
	default:
		return SandboxModeRequired
	}
}

// SandboxRequired reports whether the panel must execute only through imtrex-runner.
func SandboxRequired() bool {
	return SandboxMode() == SandboxModeRequired
}

// NewRunnerClient validates a runner client configuration.
func NewRunnerClient(config RunnerClientConfig) (*RunnerClient, error) {
	baseURL := strings.TrimSpace(config.BaseURL)
	if baseURL == "" {
		baseURL = DefaultRunnerURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("invalid imtrex-runner base URL %q", baseURL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("imtrex-runner base URL must use http or https: %q", baseURL)
	}
	token := strings.TrimSpace(config.Token)
	if token == "" {
		return nil, errors.New("imtrex-runner token is required")
	}
	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Transport: &http.Transport{
			Proxy:                 nil,
			DisableKeepAlives:     false,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 0,
		}}
	}
	return &RunnerClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      token,
		httpClient: httpClient,
	}, nil
}

// NewRunnerClientFromEnv builds a runner client from IMTREX_RUNNER_URL and IMTREX_RUNNER_TOKEN.
func NewRunnerClientFromEnv() (*RunnerClient, error) {
	baseURL := strings.TrimSpace(os.Getenv(RunnerURLEnv))
	if baseURL == "" {
		baseURL = DefaultRunnerURL
	}
	return NewRunnerClient(RunnerClientConfig{
		BaseURL: baseURL,
		Token:   strings.TrimSpace(os.Getenv(RunnerTokenEnv)),
	})
}

func (client *RunnerClient) do(ctx context.Context, method, requestPath string, requestBody any, responseBody any) error {
	if client == nil {
		return errors.New("runner client is nil")
	}
	var body io.Reader
	if requestBody != nil {
		encoded, err := json.Marshal(requestBody)
		if err != nil {
			return fmt.Errorf("encode runner request %s %s: %w", method, requestPath, err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, client.baseURL+requestPath, body)
	if err != nil {
		return fmt.Errorf("build runner request %s %s: %w", method, requestPath, err)
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	if requestBody != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("imtrex-runner %s %s: %w", method, requestPath, err)
	}
	defer response.Body.Close()
	content, readErr := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if readErr != nil {
		return fmt.Errorf("read imtrex-runner %s %s response: %w", method, requestPath, readErr)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := strings.TrimSpace(string(content))
		var payload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(content, &payload) == nil && strings.TrimSpace(payload.Error) != "" {
			message = payload.Error
		}
		if len(message) > 512 {
			message = message[:512]
		}
		return &RunnerError{StatusCode: response.StatusCode, Method: method, Path: requestPath, Message: message}
	}
	if responseBody != nil && len(bytes.TrimSpace(content)) > 0 {
		if err := json.Unmarshal(content, responseBody); err != nil {
			return fmt.Errorf("decode imtrex-runner %s %s response: %w", method, requestPath, err)
		}
	}
	return nil
}

// Health checks that the runner and its Docker socket are available.
func (client *RunnerClient) Health(ctx context.Context) (RunnerHealth, error) {
	healthContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var health RunnerHealth
	if err := client.do(healthContext, http.MethodGet, "/health", nil, &health); err != nil {
		return RunnerHealth{}, err
	}
	if !health.OK {
		if health.Error != "" {
			return health, fmt.Errorf("imtrex-runner is unhealthy: %s", health.Error)
		}
		return health, errors.New("imtrex-runner is unhealthy")
	}
	return health, nil
}

// Exec runs one command inside the task's sandboxed worker container.
func (client *RunnerClient) Exec(ctx context.Context, request ExecRequest) (ExecResponse, error) {
	var response ExecResponse
	if err := client.do(ctx, http.MethodPost, "/exec", request, &response); err != nil {
		return ExecResponse{}, err
	}
	return response, nil
}

// ExecTask merges the task's operator-approved egress policy into a fresh sandbox exec.
func (client *RunnerClient) ExecTask(ctx context.Context, request ExecRequest, policy *EgressPolicy) (ExecResponse, error) {
	policyEnvironment, err := PolicyEnvironment(policy)
	if err != nil {
		return ExecResponse{}, err
	}
	merged := request
	merged.Env = make(map[string]string, len(request.Env)+len(policyEnvironment))
	for key, value := range request.Env {
		if isReservedRunnerEnvironment(key) {
			continue
		}
		merged.Env[key] = value
	}
	for key, value := range policyEnvironment {
		merged.Env[key] = value
	}
	return client.Exec(ctx, merged)
}

// Kill stops and removes one task sandbox after verifying container and network removal.
func (client *RunnerClient) Kill(ctx context.Context, taskID int64) error {
	return client.do(ctx, http.MethodPost, "/kill", RunnerTaskRequest{TaskID: taskID}, nil)
}

// Delete removes one task sandbox after verifying container and network removal.
func (client *RunnerClient) Delete(ctx context.Context, taskID int64) error {
	return client.do(ctx, http.MethodPost, "/delete", RunnerTaskRequest{TaskID: taskID}, nil)
}

// PolicyEnvironment encodes one egress policy as reserved runner setup variables.
func PolicyEnvironment(policy *EgressPolicy) (map[string]string, error) {
	environment := map[string]string{
		TaskDomainsEnv: "",
		TaskCIDRsEnv:   "",
	}
	if policy == nil {
		return environment, nil
	}
	if err := policy.Compile(); err != nil {
		return nil, fmt.Errorf("compile egress policy: %w", err)
	}
	policy.mutex.Lock()
	domains := append([]string(nil), policy.domainSuffixes...)
	networks := make([]string, 0, len(policy.networkRules))
	for _, prefix := range policy.networkRules {
		networks = append(networks, prefix.String())
	}
	neverCIDRs := append([]string(nil), policy.NeverCIDRs...)
	dnsResolver := strings.TrimSpace(policy.DNSResolver)
	policy.mutex.Unlock()
	environment[TaskDomainsEnv] = strings.Join(domains, "\n")
	environment[TaskCIDRsEnv] = strings.Join(networks, "\n")
	if dnsResolver != "" {
		environment[TaskDNSEnv] = dnsResolver
	}
	if len(neverCIDRs) > 0 {
		environment[TaskNeverCIDRsEnv] = strings.Join(neverCIDRs, "\n")
	}
	return environment, nil
}

func isReservedRunnerEnvironment(name string) bool {
	switch name {
	case TaskScopeEnv, TaskDomainsEnv, TaskCIDRsEnv, TaskDNSEnv, TaskNeverCIDRsEnv, CaptureUpstreamEnv, CaptureTokenEnv:
		return true
	default:
		return false
	}
}

// NewEgressHTTPClient builds an HTTP client that enforces EgressPolicy on every hop.
func NewEgressHTTPClient(options EgressHTTPOptions) (*EgressHTTPClient, error) {
	if options.Policy == nil {
		return nil, errors.New("egress HTTP policy is required")
	}
	if err := options.Policy.Compile(); err != nil {
		return nil, fmt.Errorf("compile egress HTTP policy: %w", err)
	}
	dialContext := options.DialContext
	if dialContext == nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dialContext = dialer.DialContext
	}
	egressClient := &EgressHTTPClient{
		policy:          options.Policy,
		baseDialContext: dialContext,
	}
	var proxyURL *url.URL
	if rawProxy := strings.TrimSpace(options.ProxyURL); rawProxy != "" {
		if !strings.Contains(rawProxy, "://") {
			rawProxy = "http://" + rawProxy
		}
		parsed, err := url.Parse(rawProxy)
		if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
			return nil, fmt.Errorf("invalid egress HTTP proxy URL %q", options.ProxyURL)
		}
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		switch parsed.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("unsupported egress HTTP proxy scheme %q", parsed.Scheme)
		}
		proxyURL = parsed
		egressClient.proxyAddress = proxyHostPort(parsed)
		egressClient.proxyIsLoopback = isLoopbackHost(parsed.Hostname())
	}
	tlsConfig, err := egressTLSConfig(options.CACertPath)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           egressClient.dialContext,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       tlsConfig,
	}
	if proxyURL != nil {
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	egressClient.transport = transport
	maxRedirects := options.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultEgressHTTPMaxRedirects
	}
	egressClient.client = &http.Client{
		Transport: egressClient,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return nil
		},
	}
	return egressClient, nil
}

func egressTLSConfig(caCertPath string) (*tls.Config, error) {
	caCertPath = strings.TrimSpace(caCertPath)
	if caCertPath == "" {
		return nil, nil
	}
	pemContent, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("read egress CA certificate %s: %w", caCertPath, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemContent) {
		return nil, fmt.Errorf("egress CA certificate %s contains no valid certificates", caCertPath)
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// CheckURL evaluates one URL against the policy without opening a connection.
func (client *EgressHTTPClient) CheckURL(ctx context.Context, rawURL string) error {
	if client == nil || client.policy == nil {
		return &EgressDeniedError{Decision: EgressDecision{Decision: DecisionDeny, Reason: ReasonInvalidScope}}
	}
	decision, _ := client.policy.CheckURL(ctx, rawURL, ProtocolHTTP)
	if decision.Decision != DecisionAllow {
		return &EgressDeniedError{Decision: decision}
	}
	return nil
}

// RoundTrip checks every request URL (including redirect hops) before dialing.
func (client *EgressHTTPClient) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil {
		return nil, errors.New("egress HTTP request is nil")
	}
	ctx := request.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := client.CheckURL(ctx, request.URL.String()); err != nil {
		return nil, err
	}
	return client.transport.RoundTrip(request)
}

// Do sends a request with the policy-enforced client.
func (client *EgressHTTPClient) Do(request *http.Request) (*http.Response, error) {
	if client == nil || client.client == nil {
		return nil, errors.New("egress HTTP client is nil")
	}
	return client.client.Do(request)
}

// HTTPClient returns the ready *http.Client backed by this policy-enforced transport.
func (client *EgressHTTPClient) HTTPClient() *http.Client {
	if client == nil {
		return nil
	}
	return client.client
}

// CloseIdleConnections releases any pooled connections.
func (client *EgressHTTPClient) CloseIdleConnections() {
	if client != nil && client.transport != nil {
		client.transport.CloseIdleConnections()
	}
}

func (client *EgressHTTPClient) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("egress HTTP dial address %q: %w", address, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, &EgressDeniedError{Decision: EgressDecision{Host: host, Decision: DecisionDeny, Reason: ReasonInvalidTarget}}
	}
	if client.proxyAddress != "" && client.proxyIsLoopback && sameDialAddress(address, client.proxyAddress) {
		return client.baseDialContext(ctx, network, address)
	}
	decision, verified := client.policy.ResolveAndCheck(ctx, host, port, ProtocolHTTP)
	if decision.Decision != DecisionAllow {
		return nil, &EgressDeniedError{Decision: decision}
	}
	return dialVerifiedWith(ctx, verified, port, client.baseDialContext)
}

func proxyHostPort(proxyURL *url.URL) string {
	if proxyURL == nil || proxyURL.Host == "" {
		return ""
	}
	host := proxyURL.Hostname()
	portText := proxyURL.Port()
	if portText == "" {
		switch strings.ToLower(proxyURL.Scheme) {
		case "https":
			portText = "443"
		default:
			portText = "80"
		}
	}
	return net.JoinHostPort(host, portText)
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

func sameDialAddress(left, right string) bool {
	leftHost, leftPort, leftErr := net.SplitHostPort(left)
	rightHost, rightPort, rightErr := net.SplitHostPort(right)
	if leftErr != nil || rightErr != nil {
		return strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right))
	}
	return strings.EqualFold(strings.Trim(leftHost, "[]"), strings.Trim(rightHost, "[]")) && leftPort == rightPort
}

// EgressAuditDirectory resolves the shared egress.jsonl root for the panel and runner.
func EgressAuditDirectory(dataDir string) string {
	if configured := strings.TrimSpace(os.Getenv(EgressAuditDirEnv)); configured != "" {
		return configured
	}
	return filepath.Join(dataDir, "egress")
}

// TaskEgressAuditPath returns one task's egress.jsonl path.
func TaskEgressAuditPath(dataDir string, taskID int64) string {
	return filepath.Join(EgressAuditDirectory(dataDir), strconv.FormatInt(taskID, 10), "egress.jsonl")
}

// TaskEgressAuditDisplayPath returns the data-dir-relative audit path shown in the UI.
func TaskEgressAuditDisplayPath(taskID int64) string {
	return path.Join("egress", strconv.FormatInt(taskID, 10), "egress.jsonl")
}

// IsTaskProxyEndpoint reports whether host:port belongs to the task's own egress proxy.
func IsTaskProxyEndpoint(proxyHosts []string, host string, port int) bool {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || port < 1 || port > 65535 {
		return false
	}
	for _, entry := range proxyHosts {
		entryHost, entryPortText, err := net.SplitHostPort(strings.TrimSpace(entry))
		if err != nil {
			continue
		}
		entryPort, parseErr := strconv.Atoi(entryPortText)
		if parseErr != nil || entryPort != port {
			continue
		}
		if strings.EqualFold(strings.Trim(entryHost, "[]"), host) {
			return true
		}
	}
	return false
}

// ReadEgressAudit reads egress.jsonl metadata and the newest-first recent decisions.
func ReadEgressAudit(auditPath string, limit int) EgressAuditReport {
	report := EgressAuditReport{Path: auditPath, Decisions: []EgressDecision{}}
	if limit <= 0 {
		limit = defaultEgressAuditLimit
	}
	if limit > 100 {
		limit = 100
	}
	info, err := os.Stat(auditPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			report.Error = err.Error()
		}
		return report
	}
	report.Exists = true
	report.SizeBytes = info.Size()
	modified := info.ModTime().UTC()
	report.ModifiedAt = &modified
	if !info.Mode().IsRegular() {
		report.Error = "egress audit path is not a regular file"
		return report
	}
	file, err := os.Open(auditPath)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	defer file.Close()
	offset := info.Size() - defaultEgressAuditTailBytes
	if offset < 0 {
		offset = 0
	}
	if offset > 0 {
		if _, err := file.Seek(offset, io.SeekStart); err != nil {
			report.Error = err.Error()
			return report
		}
	}
	tail, err := io.ReadAll(io.LimitReader(file, defaultEgressAuditTailBytes))
	if err != nil {
		report.Error = err.Error()
		return report
	}
	if offset > 0 {
		if newline := bytes.IndexByte(tail, '\n'); newline >= 0 {
			tail = tail[newline+1:]
		} else {
			tail = nil
		}
	}
	decisions := make([]EgressDecision, 0, limit)
	scanner := bufio.NewScanner(bytes.NewReader(tail))
	scanner.Buffer(make([]byte, 0, 4096), 256<<10)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var decision EgressDecision
		if json.Unmarshal(line, &decision) != nil {
			continue
		}
		decisions = append(decisions, decision)
		if len(decisions) > limit {
			decisions = decisions[1:]
		}
	}
	if err := scanner.Err(); err != nil {
		report.Error = err.Error()
	}
	for left, right := 0, len(decisions)-1; left < right; left, right = left+1, right-1 {
		decisions[left], decisions[right] = decisions[right], decisions[left]
	}
	report.Decisions = decisions
	return report
}

func runnerTokenDigest(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

func sortedUniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
