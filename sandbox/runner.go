package sandbox

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultEgressNetwork               = "imtrex-egress-net"
	DefaultCaptureNetwork              = "imtrex-capture-net"
	DefaultTaskNetworkPrefix           = "imtrex-task-"
	DefaultProxyContainerPrefix        = "imtrex-egress-proxy-"
	DefaultWorkerContainerPrefix       = "imtrex-worker-"
	DefaultProxyAlias                  = "egress-proxy"
	DefaultProxyHTTPPort               = 3128
	DefaultProxySOCKS5Port             = 1080
	DefaultProxyBackLegPort            = 3129
	DefaultWorkerImage                 = "imtrex-worker:latest"
	DefaultProxyImage                  = "imtrex-egress-proxy:latest"
	WorkerUser                         = "10001:10001"
	workerUserID                       = 10001
	proxyAuditMountTarget              = "/var/lib/imtrex"
	proxyAuditFileName                 = "egress.jsonl"
	proxyCaptureCAMountTarget          = "/run/imtrex/capture-ca.pem"
	workerWorkspaceMountTarget         = "/workspace"
	managedContainerLabel              = "imtrex.sandbox.managed"
	containerRoleLabel                 = "imtrex.sandbox.role"
	containerTaskLabel                 = "imtrex.sandbox.task_id"
	containerProxyRole                 = "egress-proxy"
	containerWorkerRole                = "worker"
	containerNetworkRole               = "task-network"
	runnerRequestBodyLimit       int64 = 1 << 20
	runnerCleanupTimeout               = 20 * time.Second
	runnerHealthTimeout                = 3 * time.Second
)

var ErrInvalidRequest = errors.New("invalid sandbox request")

// RunnerConfig configures the Docker control-plane runner.
type RunnerConfig struct {
	Token                 string
	Docker                *DockerClient
	DockerSocket          string
	WorkerImage           string
	ProxyImage            string
	WorkspaceRoot         string
	AuditRoot             string
	EgressNetwork         string
	CaptureNetwork        string
	TaskNetworkPrefix     string
	ProxyContainerPrefix  string
	WorkerContainerPrefix string
	ProxyAlias            string
	ProxyHTTPPort         int
	ProxySOCKS5Port       int
	ProxyBackLegPort      int
	CaptureUpstream       string
	CaptureToken          string
	CaptureCAPath         string
	TaskDNS               string
}

// Runner owns per-task Docker networks, egress proxies, and hardened workers.
type Runner struct {
	config RunnerConfig
	docker *DockerClient

	mutex sync.Mutex
	tasks map[int64]*runnerTaskState
}

type runnerTaskState struct {
	mutex               sync.Mutex
	taskNetworkName     string
	taskNetworkID       string
	proxyContainerID    string
	proxyContainerName  string
	workerContainerID   string
	workerContainerName string
	proxyHosts          []string
	policyDigest        string
	settings            taskPolicySettings
	workspacePath       string
	auditDirectory      string
}

type taskPolicySettings struct {
	Domains         []string `json:"domains"`
	Networks        []string `json:"networks"`
	ExtraNeverCIDRs []string `json:"extra_never_cidrs"`
	DNSResolver     string   `json:"dns_resolver,omitempty"`
	CaptureUpstream string   `json:"capture_upstream,omitempty"`
	CaptureToken    string   `json:"capture_token,omitempty"`
}

type parsedExecEnvironment struct {
	User                   map[string]string
	ScopePresent           bool
	Domains                []string
	Networks               []string
	NeverPresent           bool
	ExtraNeverCIDRs        []string
	DNSResolverPresent     bool
	DNSResolver            string
	CaptureUpstreamPresent bool
	CaptureUpstream        string
	CaptureTokenPresent    bool
	CaptureToken           string
}

// RunnerHealthResponse is the GET /health response body.
type RunnerHealthResponse struct {
	OK      bool   `json:"ok"`
	Service string `json:"service,omitempty"`
	Error   string `json:"error,omitempty"`
}

// RunnerActionResponse is the POST /kill and POST /delete success body.
type RunnerActionResponse struct {
	OK bool `json:"ok"`
}

// NewRunner validates the runner configuration and defaults.
func NewRunner(config RunnerConfig) (*Runner, error) {
	config.Token = strings.TrimSpace(config.Token)
	if config.Token == "" {
		return nil, errors.New("IMTREX_RUNNER_TOKEN is required")
	}
	if strings.TrimSpace(config.WorkspaceRoot) == "" {
		return nil, errors.New("runner workspace root is required")
	}
	workspaceRoot, err := filepath.Abs(config.WorkspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve runner workspace root: %w", err)
	}
	config.WorkspaceRoot = workspaceRoot
	if strings.TrimSpace(config.AuditRoot) == "" {
		config.AuditRoot = filepath.Join(workspaceRoot, "egress")
	} else {
		auditRoot, absErr := filepath.Abs(config.AuditRoot)
		if absErr != nil {
			return nil, fmt.Errorf("resolve runner audit root: %w", absErr)
		}
		config.AuditRoot = auditRoot
	}
	if strings.TrimSpace(config.CaptureCAPath) != "" {
		caPath, absErr := filepath.Abs(config.CaptureCAPath)
		if absErr != nil {
			return nil, fmt.Errorf("resolve capture CA path: %w", absErr)
		}
		config.CaptureCAPath = caPath
	}
	config.WorkerImage = firstNonEmpty(config.WorkerImage, DefaultWorkerImage)
	config.ProxyImage = firstNonEmpty(config.ProxyImage, DefaultProxyImage)
	config.DockerSocket = firstNonEmpty(config.DockerSocket, defaultDockerSocketPath)
	config.EgressNetwork = firstNonEmpty(config.EgressNetwork, DefaultEgressNetwork)
	config.CaptureNetwork = firstNonEmpty(config.CaptureNetwork, DefaultCaptureNetwork)
	config.TaskNetworkPrefix = firstNonEmpty(config.TaskNetworkPrefix, DefaultTaskNetworkPrefix)
	config.ProxyContainerPrefix = firstNonEmpty(config.ProxyContainerPrefix, DefaultProxyContainerPrefix)
	config.WorkerContainerPrefix = firstNonEmpty(config.WorkerContainerPrefix, DefaultWorkerContainerPrefix)
	config.ProxyAlias = firstNonEmpty(config.ProxyAlias, DefaultProxyAlias)
	config.ProxyHTTPPort = defaultPort(config.ProxyHTTPPort, DefaultProxyHTTPPort)
	config.ProxySOCKS5Port = defaultPort(config.ProxySOCKS5Port, DefaultProxySOCKS5Port)
	config.ProxyBackLegPort = defaultPort(config.ProxyBackLegPort, DefaultProxyBackLegPort)
	config.CaptureUpstream = strings.TrimSpace(config.CaptureUpstream)
	config.CaptureToken = strings.TrimSpace(config.CaptureToken)
	config.TaskDNS = strings.TrimSpace(config.TaskDNS)
	if config.CaptureUpstream != "" && config.CaptureToken == "" {
		return nil, errors.New("IMTREX_CAPTURE_UPSTREAM requires IMTREX_CAPTURE_TOKEN")
	}
	dockerClient := config.Docker
	if dockerClient == nil {
		dockerClient = NewDockerClient(config.DockerSocket)
	}
	return &Runner{
		config: config,
		docker: dockerClient,
		tasks:  map[int64]*runnerTaskState{},
	}, nil
}

func firstNonEmpty(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func defaultPort(value, fallback int) int {
	if value < 1 || value > 65535 {
		return fallback
	}
	return value
}

func (runner *Runner) taskState(taskID int64) *runnerTaskState {
	runner.mutex.Lock()
	defer runner.mutex.Unlock()
	task := runner.tasks[taskID]
	if task == nil {
		task = &runnerTaskState{}
		runner.tasks[taskID] = task
	}
	return task
}

// Handler returns the authenticated runner HTTP API.
func (runner *Runner) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", runner.handleHealth)
	mux.HandleFunc("POST /exec", runner.handleExec)
	mux.HandleFunc("POST /kill", runner.handleKill)
	mux.HandleFunc("POST /delete", runner.handleDelete)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !runner.authorizedRequest(request) {
			writer.Header().Set("WWW-Authenticate", `Bearer realm="imtrex-runner"`)
			writeRunnerJSON(writer, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

func (runner *Runner) authorizedRequest(request *http.Request) bool {
	header := strings.TrimSpace(request.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return false
	}
	provided := strings.TrimSpace(header[7:])
	if provided == "" {
		return false
	}
	providedDigest := runnerTokenDigest(provided)
	expectedDigest := runnerTokenDigest(runner.config.Token)
	return subtle.ConstantTimeCompare(providedDigest[:], expectedDigest[:]) == 1
}

func (runner *Runner) handleHealth(writer http.ResponseWriter, request *http.Request) {
	healthContext, cancel := context.WithTimeout(request.Context(), runnerHealthTimeout)
	defer cancel()
	if err := runner.docker.Ping(healthContext); err != nil {
		writeRunnerJSON(writer, http.StatusServiceUnavailable, RunnerHealthResponse{
			OK:      false,
			Service: "imtrex-runner",
			Error:   "docker engine unavailable",
		})
		return
	}
	writeRunnerJSON(writer, http.StatusOK, RunnerHealthResponse{OK: true, Service: "imtrex-runner"})
}

func (runner *Runner) handleExec(writer http.ResponseWriter, request *http.Request) {
	var execRequest ExecRequest
	if err := decodeRunnerRequest(writer, request, &execRequest); err != nil {
		writeRunnerError(writer, err)
		return
	}
	response, err := runner.Exec(request.Context(), execRequest)
	if err != nil {
		writeRunnerError(writer, err)
		return
	}
	writeRunnerJSON(writer, http.StatusOK, response)
}

func (runner *Runner) handleKill(writer http.ResponseWriter, request *http.Request) {
	var actionRequest RunnerTaskRequest
	if err := decodeRunnerRequest(writer, request, &actionRequest); err != nil {
		writeRunnerError(writer, err)
		return
	}
	if err := runner.Kill(request.Context(), actionRequest.TaskID); err != nil {
		writeRunnerError(writer, err)
		return
	}
	writeRunnerJSON(writer, http.StatusOK, RunnerActionResponse{OK: true})
}

func (runner *Runner) handleDelete(writer http.ResponseWriter, request *http.Request) {
	var actionRequest RunnerTaskRequest
	if err := decodeRunnerRequest(writer, request, &actionRequest); err != nil {
		writeRunnerError(writer, err)
		return
	}
	if err := runner.Delete(request.Context(), actionRequest.TaskID); err != nil {
		writeRunnerError(writer, err)
		return
	}
	writeRunnerJSON(writer, http.StatusOK, RunnerActionResponse{OK: true})
}

func decodeRunnerRequest(writer http.ResponseWriter, request *http.Request, target any) error {
	if request.Body == nil {
		return fmt.Errorf("%w: request body is required", ErrInvalidRequest)
	}
	limited := http.MaxBytesReader(writer, request.Body, runnerRequestBodyLimit)
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("%w: invalid JSON body: %v", ErrInvalidRequest, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: request body must contain one JSON value", ErrInvalidRequest)
	}
	return nil
}

func writeRunnerJSON(writer http.ResponseWriter, status int, payload any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(payload)
}

func writeRunnerError(writer http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, ErrInvalidRequest) {
		status = http.StatusBadRequest
	}
	message := strings.TrimSpace(err.Error())
	if len(message) > 1024 {
		message = message[:1024]
	}
	writeRunnerJSON(writer, status, map[string]string{"error": message})
}

// Exec validates a command, provisions the task sandbox if needed, and runs the command.
func (runner *Runner) Exec(ctx context.Context, request ExecRequest) (ExecResponse, error) {
	if err := validateExecRequest(request); err != nil {
		return ExecResponse{}, err
	}
	parsed, err := parseExecEnvironment(request.Env)
	if err != nil {
		return ExecResponse{}, err
	}
	workingDir, err := sanitizeWorkingDir(request.WorkingDir)
	if err != nil {
		return ExecResponse{}, err
	}
	task := runner.taskState(request.TaskID)
	task.mutex.Lock()
	var existingSettings *taskPolicySettings
	if task.workerContainerID != "" {
		copied := task.settings
		existingSettings = &copied
	}
	settings, err := runner.resolveTaskSettings(existingSettings, parsed)
	if err != nil {
		task.mutex.Unlock()
		return ExecResponse{}, err
	}
	digest := policySettingsDigest(settings)
	if err := runner.ensureTaskLocked(ctx, task, request.TaskID, settings, digest); err != nil {
		task.mutex.Unlock()
		return ExecResponse{}, err
	}
	workerContainerID := task.workerContainerID
	proxyHosts := append([]string(nil), task.proxyHosts...)
	task.mutex.Unlock()

	execRequest := DockerExecCreateRequest{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          buildExecCommand(request.Command, request.TimeoutMillis),
		Env:          sortedEnvironmentEntries(parsed.User),
		WorkingDir:   workingDir,
	}
	execID, err := runner.docker.ExecCreate(ctx, workerContainerID, execRequest)
	if err != nil {
		if errors.Is(err, ErrDockerNotFound) {
			task.mutex.Lock()
			if task.workerContainerID == workerContainerID {
				task.workerContainerID = ""
				task.workerContainerName = ""
				task.proxyContainerID = ""
				task.proxyContainerName = ""
				task.proxyHosts = nil
				task.policyDigest = ""
			}
			task.mutex.Unlock()
		}
		return ExecResponse{}, fmt.Errorf("create sandbox exec: %w", err)
	}
	startedAt := time.Now()
	stdout, stderr, err := runner.docker.ExecStart(ctx, execID)
	if err != nil {
		return ExecResponse{}, fmt.Errorf("start sandbox exec: %w", err)
	}
	elapsed := time.Since(startedAt)
	inspect, err := waitExecInspect(ctx, runner.docker, execID)
	if err != nil {
		return ExecResponse{}, fmt.Errorf("inspect sandbox exec: %w", err)
	}
	timedOut := request.TimeoutMillis > 0 &&
		inspect.ExitCode == 124 &&
		elapsed >= time.Duration(request.TimeoutMillis)*time.Millisecond
	return ExecResponse{
		ExitCode:   inspect.ExitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		TimedOut:   timedOut,
		ProxyHosts: proxyHosts,
	}, nil
}

// Kill stops and removes a task sandbox after verified cleanup.
func (runner *Runner) Kill(_ context.Context, taskID int64) error {
	return runner.cleanupTask(taskID)
}

// Delete removes a task sandbox after verified cleanup.
func (runner *Runner) Delete(_ context.Context, taskID int64) error {
	return runner.cleanupTask(taskID)
}

func (runner *Runner) cleanupTask(taskID int64) error {
	if taskID <= 0 {
		return fmt.Errorf("%w: task_id must be positive", ErrInvalidRequest)
	}
	task := runner.taskState(taskID)
	task.mutex.Lock()
	defer task.mutex.Unlock()
	return runner.cleanupTaskLocked(taskID, task)
}

// CleanupStale removes leftover egress proxy and MCP containers on runner startup.
func (runner *Runner) CleanupStale(ctx context.Context) error {
	var cleanupErrors []error
	for _, role := range []string{containerProxyRole, containerMCPRole} {
		containers, err := runner.docker.ContainerList(ctx, true, map[string][]string{
			"label": {containerRoleLabel + "=" + role},
		})
		if err != nil {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("list stale %s containers: %w", role, err))
			continue
		}
		for _, container := range containers {
			if err := runner.removeContainerVerified(ctx, container.ID); err != nil {
				cleanupErrors = append(cleanupErrors, fmt.Errorf("remove stale %s container %s: %w", role, container.ID, err))
			}
		}
	}
	return errors.Join(cleanupErrors...)
}

func validateExecRequest(request ExecRequest) error {
	if request.TaskID <= 0 {
		return fmt.Errorf("%w: task_id must be positive", ErrInvalidRequest)
	}
	if len(request.Command) == 0 || strings.TrimSpace(request.Command[0]) == "" {
		return fmt.Errorf("%w: command is required", ErrInvalidRequest)
	}
	for _, argument := range request.Command {
		if strings.ContainsRune(argument, '\x00') {
			return fmt.Errorf("%w: command contains a NUL byte", ErrInvalidRequest)
		}
	}
	if request.TimeoutMillis < 0 {
		return fmt.Errorf("%w: timeout_ms must not be negative", ErrInvalidRequest)
	}
	return nil
}

func sanitizeWorkingDir(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return workerWorkspaceMountTarget, nil
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: working_dir contains a NUL byte", ErrInvalidRequest)
	}
	var cleaned string
	if strings.HasPrefix(raw, "/") {
		cleaned = path.Clean(raw)
	} else {
		cleaned = path.Clean(workerWorkspaceMountTarget + "/" + raw)
	}
	if cleaned != workerWorkspaceMountTarget && !strings.HasPrefix(cleaned, workerWorkspaceMountTarget+"/") {
		return "", fmt.Errorf("%w: working_dir must stay inside %s", ErrInvalidRequest, workerWorkspaceMountTarget)
	}
	return cleaned, nil
}

func validateEnvironmentEntry(name, value string) error {
	if name == "" {
		return fmt.Errorf("%w: environment variable name is empty", ErrInvalidRequest)
	}
	if strings.ContainsAny(name, "=\x00") {
		return fmt.Errorf("%w: invalid environment variable name %q", ErrInvalidRequest, name)
	}
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%w: environment variable %q contains a NUL byte", ErrInvalidRequest, name)
	}
	return nil
}

func forbiddenEnvironmentName(name string) bool {
	upper := strings.ToUpper(name)
	switch upper {
	case "PATH", "BASH_ENV", "ENV", "SHELLOPTS", "PS4", "NODE_OPTIONS", "PERL5OPT", "PYTHONSTARTUP":
		return true
	}
	return strings.HasPrefix(upper, "LD_") || strings.HasSuffix(upper, "_PROXY")
}

func parseExecEnvironment(input map[string]string) (parsedExecEnvironment, error) {
	parsed := parsedExecEnvironment{User: map[string]string{}}
	names := make([]string, 0, len(input))
	for name := range input {
		names = append(names, name)
	}
	sort.Strings(names)
	var scopeValue, domainsValue, cidrsValue, neverValue, dnsValue string
	var captureUpstreamValue, captureTokenValue string
	var scopeSet, domainsSet, cidrsSet, neverSet, dnsSet bool
	var captureUpstreamSet, captureTokenSet bool
	for _, name := range names {
		value := input[name]
		if err := validateEnvironmentEntry(name, value); err != nil {
			return parsedExecEnvironment{}, err
		}
		switch name {
		case TaskScopeEnv:
			scopeValue = value
			scopeSet = true
		case TaskDomainsEnv:
			domainsValue = value
			domainsSet = true
		case TaskCIDRsEnv:
			cidrsValue = value
			cidrsSet = true
		case TaskNeverCIDRsEnv:
			neverValue = value
			neverSet = true
		case TaskDNSEnv:
			dnsValue = value
			dnsSet = true
		case CaptureUpstreamEnv:
			captureUpstreamValue = value
			captureUpstreamSet = true
		case CaptureTokenEnv:
			captureTokenValue = value
			captureTokenSet = true
		default:
			if forbiddenEnvironmentName(name) {
				return parsedExecEnvironment{}, fmt.Errorf("%w: environment variable %q is forbidden", ErrInvalidRequest, name)
			}
			parsed.User[name] = value
		}
	}
	var domains, networks []string
	if scopeSet {
		scopeDomains, scopeNetworks, err := ParseScopeEntries(splitEnvironmentLines(scopeValue))
		if err != nil {
			return parsedExecEnvironment{}, fmt.Errorf("%w: invalid %s: %v", ErrInvalidRequest, TaskScopeEnv, err)
		}
		domains = append(domains, scopeDomains...)
		networks = append(networks, scopeNetworks...)
	}
	if domainsSet {
		for _, line := range splitEnvironmentLines(domainsValue) {
			domain, err := canonicalDomain(line)
			if err != nil {
				return parsedExecEnvironment{}, fmt.Errorf("%w: invalid %s entry %q: %v", ErrInvalidRequest, TaskDomainsEnv, line, err)
			}
			domains = append(domains, domain)
		}
	}
	if cidrsSet {
		for _, line := range splitEnvironmentLines(cidrsValue) {
			prefix, err := parseNetworkPrefix(line)
			if err != nil {
				return parsedExecEnvironment{}, fmt.Errorf("%w: invalid %s entry %q: %v", ErrInvalidRequest, TaskCIDRsEnv, line, err)
			}
			networks = append(networks, prefix.String())
		}
	}
	if scopeSet || domainsSet || cidrsSet {
		parsed.ScopePresent = true
	}
	parsed.Domains = sortedUniqueStrings(domains)
	parsed.Networks = sortedUniqueStrings(networks)
	if neverSet {
		parsed.NeverPresent = true
		var neverCIDRs []string
		for _, token := range SplitCIDRList(neverValue) {
			prefix, err := parseNetworkPrefix(token)
			if err != nil {
				return parsedExecEnvironment{}, fmt.Errorf("%w: invalid %s entry %q: %v", ErrInvalidRequest, TaskNeverCIDRsEnv, token, err)
			}
			neverCIDRs = append(neverCIDRs, prefix.String())
		}
		parsed.ExtraNeverCIDRs = sortedUniqueStrings(neverCIDRs)
	}
	if dnsSet {
		parsed.DNSResolverPresent = true
		parsed.DNSResolver = strings.TrimSpace(dnsValue)
	}
	if captureUpstreamSet {
		parsed.CaptureUpstreamPresent = true
		parsed.CaptureUpstream = strings.TrimSpace(captureUpstreamValue)
	}
	if captureTokenSet {
		parsed.CaptureTokenPresent = true
		parsed.CaptureToken = strings.TrimSpace(captureTokenValue)
	}
	if parsed.ScopePresent || parsed.NeverPresent {
		policy := &EgressPolicy{
			Domains:    parsed.Domains,
			Networks:   parsed.Networks,
			NeverCIDRs: parsed.ExtraNeverCIDRs,
		}
		if err := policy.Compile(); err != nil {
			return parsedExecEnvironment{}, fmt.Errorf("%w: invalid egress policy: %v", ErrInvalidRequest, err)
		}
	}
	return parsed, nil
}

func splitEnvironmentLines(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := make([]string, 0)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func (runner *Runner) resolveTaskSettings(existing *taskPolicySettings, parsed parsedExecEnvironment) (taskPolicySettings, error) {
	fresh := existing == nil
	settings := taskPolicySettings{}
	if existing != nil {
		settings = *existing
	}
	if fresh {
		settings.DNSResolver = runner.config.TaskDNS
		settings.CaptureUpstream = runner.config.CaptureUpstream
		settings.CaptureToken = runner.config.CaptureToken
	}
	if parsed.ScopePresent {
		settings.Domains = append([]string{}, parsed.Domains...)
		settings.Networks = append([]string{}, parsed.Networks...)
	}
	if parsed.NeverPresent {
		settings.ExtraNeverCIDRs = append([]string{}, parsed.ExtraNeverCIDRs...)
	}
	if parsed.DNSResolverPresent {
		settings.DNSResolver = parsed.DNSResolver
	}
	if parsed.CaptureUpstreamPresent {
		settings.CaptureUpstream = parsed.CaptureUpstream
	}
	if parsed.CaptureTokenPresent {
		settings.CaptureToken = parsed.CaptureToken
	}
	settings.DNSResolver = strings.TrimSpace(settings.DNSResolver)
	settings.CaptureUpstream = strings.TrimSpace(settings.CaptureUpstream)
	settings.CaptureToken = strings.TrimSpace(settings.CaptureToken)
	if settings.CaptureUpstream != "" && settings.CaptureToken == "" {
		return taskPolicySettings{}, fmt.Errorf("%w: capture upstream requires a capture token", ErrInvalidRequest)
	}
	policy := &EgressPolicy{
		Domains:    settings.Domains,
		Networks:   settings.Networks,
		NeverCIDRs: settings.ExtraNeverCIDRs,
	}
	if err := policy.Compile(); err != nil {
		return taskPolicySettings{}, fmt.Errorf("%w: invalid egress policy: %v", ErrInvalidRequest, err)
	}
	return settings, nil
}

func policySettingsDigest(settings taskPolicySettings) string {
	encoded, _ := json.Marshal(settings)
	return fmt.Sprintf("%x", sha256.Sum256(encoded))
}

func ensureTaskWorkspace(root string, taskID int64) (string, error) {
	workspacePath := filepath.Join(root, "tasks", strconv.FormatInt(taskID, 10))
	if err := os.MkdirAll(workspacePath, 0o755); err != nil {
		return "", fmt.Errorf("create task workspace %s: %w", workspacePath, err)
	}
	if err := makePathTreeWritable(workspacePath); err != nil {
		return "", err
	}
	return workspacePath, nil
}

func ensureTaskAuditDirectory(root string, taskID int64) (string, error) {
	auditDirectory := filepath.Join(root, strconv.FormatInt(taskID, 10))
	if err := os.MkdirAll(auditDirectory, 0o700); err != nil {
		return "", fmt.Errorf("create task egress audit directory %s: %w", auditDirectory, err)
	}
	if err := makePathTreeWritable(auditDirectory); err != nil {
		return "", err
	}
	return auditDirectory, nil
}

func makePathTreeWritable(root string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	if err := filepath.WalkDir(root, func(currentPath string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if err := os.Lchown(currentPath, workerUserID, workerUserID); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		if err := os.Chown(currentPath, workerUserID, workerUserID); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return fmt.Errorf("chown %s for sandbox worker: %w", root, err)
	}
	return nil
}

func (runner *Runner) ensureTaskLocked(ctx context.Context, task *runnerTaskState, taskID int64, settings taskPolicySettings, digest string) error {
	workspacePath, err := ensureTaskWorkspace(runner.config.WorkspaceRoot, taskID)
	if err != nil {
		return err
	}
	auditDirectory, err := ensureTaskAuditDirectory(runner.config.AuditRoot, taskID)
	if err != nil {
		return err
	}
	task.workspacePath = workspacePath
	task.auditDirectory = auditDirectory

	if task.workerContainerID != "" {
		if task.proxyContainerID != "" && task.policyDigest == digest {
			return makePathTreeWritable(workspacePath)
		}
		taskNetwork, err := runner.ensureTaskNetworkLocked(ctx, task, taskID)
		if err != nil {
			return err
		}
		if task.proxyContainerID != "" || task.proxyContainerName != "" {
			reference := firstNonEmpty(task.proxyContainerName, task.proxyContainerID)
			if err := runner.removeContainerVerified(ctx, reference); err != nil {
				return fmt.Errorf("remove old egress proxy: %w", err)
			}
			task.proxyContainerID = ""
			task.proxyContainerName = ""
			task.proxyHosts = nil
		}
		neverCIDRs, err := runner.collectNeverCIDRs(ctx, taskNetwork, settings)
		if err != nil {
			return err
		}
		if err := runner.createProxyContainerLocked(ctx, task, taskID, settings, neverCIDRs, taskNetwork); err != nil {
			return err
		}
		task.policyDigest = digest
		task.settings = settings
		return makePathTreeWritable(workspacePath)
	}

	if err := runner.cleanupTaskLocked(taskID, task); err != nil {
		return fmt.Errorf("clean stale task resources: %w", err)
	}
	task.workspacePath = workspacePath
	task.auditDirectory = auditDirectory
	taskNetwork, err := runner.ensureTaskNetworkLocked(ctx, task, taskID)
	if err != nil {
		return runner.abortTaskLocked(taskID, task, err)
	}
	neverCIDRs, err := runner.collectNeverCIDRs(ctx, taskNetwork, settings)
	if err != nil {
		return runner.abortTaskLocked(taskID, task, err)
	}
	if err := runner.createProxyContainerLocked(ctx, task, taskID, settings, neverCIDRs, taskNetwork); err != nil {
		return runner.abortTaskLocked(taskID, task, err)
	}
	if err := runner.startWorkerContainerLocked(ctx, task, taskID); err != nil {
		return runner.abortTaskLocked(taskID, task, err)
	}
	task.policyDigest = digest
	task.settings = settings
	return makePathTreeWritable(workspacePath)
}

func (runner *Runner) abortTaskLocked(taskID int64, task *runnerTaskState, setupErr error) error {
	cleanupErr := runner.cleanupTaskLocked(taskID, task)
	if cleanupErr != nil {
		return errors.Join(setupErr, fmt.Errorf("rollback task sandbox setup: %w", cleanupErr))
	}
	return setupErr
}

func (runner *Runner) ensureTaskNetworkLocked(ctx context.Context, task *runnerTaskState, taskID int64) (*DockerNetworkResource, error) {
	if task.taskNetworkName == "" {
		task.taskNetworkName = runner.config.TaskNetworkPrefix + strconv.FormatInt(taskID, 10)
	}
	network, err := runner.docker.NetworkInspect(ctx, task.taskNetworkName)
	if err == nil {
		if !network.Internal {
			return nil, fmt.Errorf("existing task network %s is not internal", task.taskNetworkName)
		}
		task.taskNetworkID = firstNonEmpty(network.ID, task.taskNetworkName)
		return network, nil
	}
	if !errors.Is(err, ErrDockerNotFound) {
		return nil, fmt.Errorf("inspect task network %s: %w", task.taskNetworkName, err)
	}
	labels := map[string]string{
		managedContainerLabel: "true",
		containerRoleLabel:    containerNetworkRole,
		containerTaskLabel:    strconv.FormatInt(taskID, 10),
	}
	createdID, createErr := runner.docker.NetworkCreate(ctx, DockerNetworkCreateRequest{
		Name:           task.taskNetworkName,
		Driver:         "bridge",
		Internal:       true,
		CheckDuplicate: true,
		Labels:         labels,
	})
	if createErr != nil {
		if errors.Is(createErr, ErrDockerConflict) {
			existing, inspectErr := runner.docker.NetworkInspect(ctx, task.taskNetworkName)
			if inspectErr != nil {
				return nil, fmt.Errorf("inspect existing task network %s: %w", task.taskNetworkName, inspectErr)
			}
			if !existing.Internal {
				return nil, fmt.Errorf("existing task network %s is not internal", task.taskNetworkName)
			}
			task.taskNetworkID = firstNonEmpty(existing.ID, task.taskNetworkName)
			return existing, nil
		}
		return nil, fmt.Errorf("create task network %s: %w", task.taskNetworkName, createErr)
	}
	task.taskNetworkID = firstNonEmpty(createdID, task.taskNetworkName)
	created, inspectErr := runner.docker.NetworkInspect(ctx, task.taskNetworkName)
	if inspectErr != nil {
		return nil, fmt.Errorf("inspect created task network %s: %w", task.taskNetworkName, inspectErr)
	}
	if created.ID == "" {
		created.ID = task.taskNetworkID
	}
	return created, nil
}

func (runner *Runner) collectNeverCIDRs(ctx context.Context, taskNetwork *DockerNetworkResource, settings taskPolicySettings) ([]string, error) {
	values := map[string]bool{}
	addNetwork := func(network *DockerNetworkResource) error {
		if network == nil {
			return nil
		}
		for _, config := range network.IPAM.Config {
			if strings.TrimSpace(config.Subnet) != "" {
				prefix, err := netip.ParsePrefix(strings.TrimSpace(config.Subnet))
				if err != nil {
					return fmt.Errorf("parse subnet %q of network %s: %w", config.Subnet, network.Name, err)
				}
				values[prefix.Masked().String()] = true
			}
			if strings.TrimSpace(config.Gateway) != "" {
				address, err := netip.ParseAddr(strings.TrimSpace(config.Gateway))
				if err != nil {
					return fmt.Errorf("parse gateway %q of network %s: %w", config.Gateway, network.Name, err)
				}
				address = address.Unmap()
				values[netip.PrefixFrom(address, address.BitLen()).String()] = true
			}
		}
		return nil
	}
	egressNetwork, err := runner.docker.NetworkInspect(ctx, runner.config.EgressNetwork)
	if err != nil {
		return nil, fmt.Errorf("read egress network %s: %w", runner.config.EgressNetwork, err)
	}
	if err := addNetwork(egressNetwork); err != nil {
		return nil, err
	}
	captureEnabled := strings.TrimSpace(settings.CaptureUpstream) != ""
	captureNetwork, err := runner.docker.NetworkInspect(ctx, runner.config.CaptureNetwork)
	if err != nil {
		if !errors.Is(err, ErrDockerNotFound) {
			return nil, fmt.Errorf("read capture network %s: %w", runner.config.CaptureNetwork, err)
		}
		if captureEnabled {
			return nil, fmt.Errorf("capture network %s does not exist: %w", runner.config.CaptureNetwork, err)
		}
	} else if err := addNetwork(captureNetwork); err != nil {
		return nil, err
	}
	if taskNetwork == nil {
		return nil, errors.New("task network is missing")
	}
	if err := addNetwork(taskNetwork); err != nil {
		return nil, err
	}
	allNetworks, err := runner.docker.NetworkList(ctx)
	if err != nil {
		return nil, fmt.Errorf("read host bridge networks: %w", err)
	}
	for index := range allNetworks {
		network := &allNetworks[index]
		if !strings.EqualFold(network.Driver, "bridge") {
			continue
		}
		if err := addNetwork(network); err != nil {
			return nil, err
		}
	}
	for _, entry := range settings.ExtraNeverCIDRs {
		prefix, err := parseNetworkPrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("parse extra never CIDR %q: %w", entry, err)
		}
		values[prefix.String()] = true
	}
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func (runner *Runner) validateCaptureCA(settings taskPolicySettings) (string, error) {
	if strings.TrimSpace(settings.CaptureUpstream) == "" {
		return "", nil
	}
	if strings.TrimSpace(runner.config.CaptureCAPath) == "" {
		return "", errors.New("capture upstream requires a recording CA certificate path")
	}
	info, err := os.Stat(runner.config.CaptureCAPath)
	if err != nil {
		return "", fmt.Errorf("stat recording CA certificate %s: %w", runner.config.CaptureCAPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("recording CA certificate %s is not a regular file", runner.config.CaptureCAPath)
	}
	return runner.config.CaptureCAPath, nil
}

func (runner *Runner) createProxyContainerLocked(ctx context.Context, task *runnerTaskState, taskID int64, settings taskPolicySettings, neverCIDRs []string, taskNetwork *DockerNetworkResource) error {
	caPath, err := runner.validateCaptureCA(settings)
	if err != nil {
		return err
	}
	proxyName := runner.config.ProxyContainerPrefix + strconv.FormatInt(taskID, 10)
	task.proxyContainerName = proxyName
	proxyEnvironment := map[string]string{
		"HOME":                       "/tmp",
		"TMPDIR":                     "/tmp",
		"IMTREX_TASK_ID":             strconv.FormatInt(taskID, 10),
		"IMTREX_EGRESS_AUDIT_PATH":   proxyAuditMountTarget + "/" + proxyAuditFileName,
		"IMTREX_EGRESS_HTTP_ADDR":    ":" + strconv.Itoa(runner.config.ProxyHTTPPort),
		"IMTREX_EGRESS_SOCKS5_ADDR":  ":" + strconv.Itoa(runner.config.ProxySOCKS5Port),
		"IMTREX_EGRESS_BACKLEG_ADDR": ":" + strconv.Itoa(runner.config.ProxyBackLegPort),
	}
	scopeLines := make([]string, 0, len(settings.Domains)+len(settings.Networks))
	for _, domain := range settings.Domains {
		scopeLines = append(scopeLines, "domain:"+domain)
	}
	for _, network := range settings.Networks {
		scopeLines = append(scopeLines, "cidr:"+network)
	}
	if len(scopeLines) > 0 {
		proxyEnvironment[TaskScopeEnv] = strings.Join(scopeLines, "\n")
	}
	if strings.TrimSpace(settings.DNSResolver) != "" {
		proxyEnvironment[TaskDNSEnv] = strings.TrimSpace(settings.DNSResolver)
	}
	if len(neverCIDRs) > 0 {
		proxyEnvironment[TaskNeverCIDRsEnv] = strings.Join(neverCIDRs, ",")
	}
	if strings.TrimSpace(settings.CaptureUpstream) != "" {
		proxyEnvironment[CaptureUpstreamEnv] = strings.TrimSpace(settings.CaptureUpstream)
		proxyEnvironment[CaptureTokenEnv] = strings.TrimSpace(settings.CaptureToken)
		proxyEnvironment["SSL_CERT_FILE"] = proxyCaptureCAMountTarget
	}
	mounts := []DockerMount{
		{Type: "bind", Source: task.auditDirectory, Target: proxyAuditMountTarget, ReadOnly: false},
	}
	if caPath != "" {
		mounts = append(mounts, DockerMount{
			Type:     "bind",
			Source:   caPath,
			Target:   proxyCaptureCAMountTarget,
			ReadOnly: true,
		})
	}
	labels := map[string]string{
		managedContainerLabel: "true",
		containerRoleLabel:    containerProxyRole,
		containerTaskLabel:    strconv.FormatInt(taskID, 10),
	}
	createRequest := DockerContainerCreateRequest{
		Image:  runner.config.ProxyImage,
		Env:    sortedEnvironmentEntries(proxyEnvironment),
		User:   WorkerUser,
		Labels: labels,
		HostConfig: DockerHostConfig{
			NetworkMode:    runner.config.EgressNetwork,
			Mounts:         mounts,
			ReadonlyRootfs: true,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=32m"},
		},
	}
	proxyID, err := runner.docker.ContainerCreate(ctx, proxyName, createRequest)
	if err != nil {
		return fmt.Errorf("create egress proxy container: %w", err)
	}
	task.proxyContainerID = proxyID
	if err := runner.docker.ContainerStart(ctx, proxyID); err != nil {
		return fmt.Errorf("start egress proxy container: %w", err)
	}
	networkID := firstNonEmpty(task.taskNetworkID, task.taskNetworkName)
	aliases := sortedUniqueStrings([]string{runner.config.ProxyAlias, proxyName})
	if err := runner.docker.NetworkConnect(ctx, networkID, proxyID, aliases); err != nil {
		return fmt.Errorf("attach egress proxy to task network: %w", err)
	}
	if strings.TrimSpace(settings.CaptureUpstream) != "" {
		if err := runner.docker.NetworkConnect(ctx, runner.config.CaptureNetwork, proxyID, nil); err != nil {
			return fmt.Errorf("attach egress proxy to capture network: %w", err)
		}
	}
	proxyInspect, err := runner.docker.ContainerInspect(ctx, proxyID)
	if err != nil {
		return fmt.Errorf("inspect egress proxy container: %w", err)
	}
	proxyIP := ""
	if proxyInspect.NetworkSettings.Networks != nil {
		if endpoint, ok := proxyInspect.NetworkSettings.Networks[task.taskNetworkName]; ok {
			proxyIP = endpoint.IPAddress
		}
	}
	task.proxyHosts = buildProxyHosts(proxyName, runner.config.ProxyAlias, proxyIP, runner.config.ProxyHTTPPort, runner.config.ProxySOCKS5Port)
	return nil
}

func buildProxyHosts(proxyName, proxyAlias, proxyIP string, httpPort, socksPort int) []string {
	hosts := make([]string, 0, 6)
	for _, host := range []string{proxyAlias, proxyName, proxyIP} {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		hosts = append(hosts,
			net.JoinHostPort(host, strconv.Itoa(httpPort)),
			net.JoinHostPort(host, strconv.Itoa(socksPort)),
		)
	}
	return sortedUniqueStrings(hosts)
}

func (runner *Runner) startWorkerContainerLocked(ctx context.Context, task *runnerTaskState, taskID int64) error {
	workerName := runner.config.WorkerContainerPrefix + strconv.FormatInt(taskID, 10)
	task.workerContainerName = workerName
	proxyHTTP := "http://" + net.JoinHostPort(runner.config.ProxyAlias, strconv.Itoa(runner.config.ProxyHTTPPort))
	proxySOCKS5 := "socks5://" + net.JoinHostPort(runner.config.ProxyAlias, strconv.Itoa(runner.config.ProxySOCKS5Port))
	workerEnvironment := map[string]string{
		"HOME":        "/tmp",
		"TMPDIR":      "/tmp",
		"HTTP_PROXY":  proxyHTTP,
		"HTTPS_PROXY": proxyHTTP,
		"ALL_PROXY":   proxySOCKS5,
		"http_proxy":  proxyHTTP,
		"https_proxy": proxyHTTP,
		"all_proxy":   proxySOCKS5,
	}
	labels := map[string]string{
		managedContainerLabel: "true",
		containerRoleLabel:    containerWorkerRole,
		containerTaskLabel:    strconv.FormatInt(taskID, 10),
	}
	createRequest := DockerContainerCreateRequest{
		Image:      runner.config.WorkerImage,
		Cmd:        []string{"sleep", "infinity"},
		Env:        sortedEnvironmentEntries(workerEnvironment),
		WorkingDir: workerWorkspaceMountTarget,
		User:       WorkerUser,
		Labels:     labels,
		HostConfig: DockerHostConfig{
			NetworkMode:    task.taskNetworkName,
			Mounts:         []DockerMount{{Type: "bind", Source: task.workspacePath, Target: workerWorkspaceMountTarget, ReadOnly: false}},
			ReadonlyRootfs: true,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			Tmpfs:          map[string]string{"/tmp": "rw,noexec,nosuid,size=64m"},
		},
	}
	workerID, err := runner.docker.ContainerCreate(ctx, workerName, createRequest)
	if err != nil {
		return fmt.Errorf("create worker container: %w", err)
	}
	task.workerContainerID = workerID
	if err := runner.docker.ContainerStart(ctx, workerID); err != nil {
		return fmt.Errorf("start worker container: %w", err)
	}
	return nil
}

func (runner *Runner) cleanupTaskLocked(taskID int64, task *runnerTaskState) error {
	cleanupContext, cancel := context.WithTimeout(context.Background(), runnerCleanupTimeout)
	defer cancel()
	proxyName := runner.config.ProxyContainerPrefix + strconv.FormatInt(taskID, 10)
	workerName := runner.config.WorkerContainerPrefix + strconv.FormatInt(taskID, 10)
	networkName := task.taskNetworkName
	if strings.TrimSpace(networkName) == "" {
		networkName = runner.config.TaskNetworkPrefix + strconv.FormatInt(taskID, 10)
	}
	if err := runner.removeTaskMCPContainers(cleanupContext, taskID); err != nil {
		return fmt.Errorf("remove MCP containers: %w", err)
	}
	if err := runner.removeContainerVerified(cleanupContext, proxyName); err != nil {
		return fmt.Errorf("remove egress proxy container: %w", err)
	}
	if err := runner.removeContainerVerified(cleanupContext, workerName); err != nil {
		return fmt.Errorf("remove worker container: %w", err)
	}
	if err := runner.removeNetworkVerified(cleanupContext, networkName); err != nil {
		return fmt.Errorf("remove task network: %w", err)
	}
	task.taskNetworkName = ""
	task.taskNetworkID = ""
	task.proxyContainerID = ""
	task.proxyContainerName = ""
	task.proxyHosts = nil
	task.workerContainerID = ""
	task.workerContainerName = ""
	task.policyDigest = ""
	task.settings = taskPolicySettings{}
	task.workspacePath = ""
	task.auditDirectory = ""
	return nil
}

func (runner *Runner) removeContainerVerified(ctx context.Context, reference string) error {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return nil
	}
	if _, err := runner.docker.ContainerInspect(ctx, reference); err != nil {
		if errors.Is(err, ErrDockerNotFound) {
			return nil
		}
		return fmt.Errorf("inspect container %s before removal: %w", reference, err)
	}
	if err := runner.docker.ContainerRemove(ctx, reference, true); err != nil {
		return err
	}
	if _, err := runner.docker.ContainerInspect(ctx, reference); err == nil {
		return fmt.Errorf("container %s still exists after removal", reference)
	} else if !errors.Is(err, ErrDockerNotFound) {
		return fmt.Errorf("verify container %s removal: %w", reference, err)
	}
	return nil
}

func (runner *Runner) removeNetworkVerified(ctx context.Context, reference string) error {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return nil
	}
	if _, err := runner.docker.NetworkInspect(ctx, reference); err != nil {
		if errors.Is(err, ErrDockerNotFound) {
			return nil
		}
		return fmt.Errorf("inspect network %s before removal: %w", reference, err)
	}
	if err := runner.docker.NetworkRemove(ctx, reference); err != nil {
		return err
	}
	if _, err := runner.docker.NetworkInspect(ctx, reference); err == nil {
		return fmt.Errorf("network %s still exists after removal", reference)
	} else if !errors.Is(err, ErrDockerNotFound) {
		return fmt.Errorf("verify network %s removal: %w", reference, err)
	}
	return nil
}

func buildExecCommand(command []string, timeoutMillis int64) []string {
	copied := append([]string(nil), command...)
	if timeoutMillis <= 0 {
		return copied
	}
	durationSeconds := strconv.FormatFloat(float64(timeoutMillis)/1000, 'f', 3, 64) + "s"
	wrapped := []string{"/usr/bin/timeout", "--kill-after=2s", durationSeconds}
	return append(wrapped, copied...)
}

func sortedEnvironmentEntries(environment map[string]string) []string {
	names := make([]string, 0, len(environment))
	for name := range environment {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]string, 0, len(names))
	for _, name := range names {
		entries = append(entries, name+"="+environment[name])
	}
	return entries
}

func waitExecInspect(ctx context.Context, docker *DockerClient, execID string) (*DockerExecInspect, error) {
	for attempt := 0; attempt < 100; attempt++ {
		inspect, err := docker.ExecInspect(ctx, execID)
		if err != nil {
			return nil, err
		}
		if !inspect.Running {
			return inspect, nil
		}
		select {
		case <-ctx.Done():
			return inspect, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return docker.ExecInspect(ctx, execID)
}
