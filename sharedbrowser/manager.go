package sharedbrowser

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

const (
	defaultBinaryPath      = "chromium"
	defaultProfileRoot     = "/browser-profiles"
	defaultTakeoverTimeout = 15 * time.Minute
	defaultIdleTimeout     = 30 * time.Minute
	defaultResolveTimeout  = 3 * time.Second
	defaultAttachTimeout   = 10 * time.Second
	reaperMinimumInterval  = 25 * time.Millisecond
	reaperMaximumInterval  = time.Minute
	sessionIDBytes         = 16
)

var blockedAddressPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Manager owns isolated browser sessions and their operator takeover leases.
type Manager struct {
	config       Config
	launcher     browserLauncher
	lookupIP     func(ctx context.Context, host string) ([]net.IPAddr, error)
	sessions     map[string]*sessionState
	mutex        sync.Mutex
	stopChannel  chan struct{}
	shutdownOnce sync.Once
	waitGroup    sync.WaitGroup
	now          func() time.Time
	isShutdown   bool
}

type sessionState struct {
	info     BrowserSession
	process  browserProcess
	takeover TakeoverState
	mutex    sync.Mutex
	isClosed bool
}

type browserLauncher interface {
	Launch(ctx context.Context, specification launchSpec) (browserProcess, error)
}

type browserProcess interface {
	ProcessID() int
	Send(ctx context.Context, method string, params map[string]any) (json.RawMessage, error)
	Close() error
}

type launchSpec struct {
	BinaryPath string
	Arguments  []string
}

type pipeLauncher struct{}

type pipeProcess struct {
	command        *exec.Cmd
	writePipe      *os.File
	readPipe       *os.File
	writeMutex     sync.Mutex
	pendingMutex   sync.Mutex
	pending        map[int64]chan pipeResponse
	nextID         atomic.Int64
	sessionIDMutex sync.Mutex
	sessionID      string
	doneChannel    chan struct{}
	readDone       chan struct{}
	closeOnce      sync.Once
	closeErr       error
}

type pipeResponse struct {
	Result json.RawMessage
	Error  *pipeError
}

type pipeError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type pipeMessage struct {
	ID        *int64          `json:"id"`
	Result    json.RawMessage `json:"result"`
	Error     *pipeError      `json:"error"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params"`
	SessionID string          `json:"sessionId"`
}

// ConfigFromEnv reads the shared browser configuration. It is disabled unless
// IMTREX_SHARED_BROWSER is set to 1 or true.
func ConfigFromEnv() Config {
	return Config{
		IsEnabled:        environmentFlag(EnvEnabled),
		BinaryPath:       environmentString(EnvBinaryPath, defaultBinaryPath),
		ProfileRoot:      environmentString(EnvProfileRoot, defaultProfileRoot),
		TakeoverTimeout:  environmentDuration(EnvTakeoverTimeout, defaultTakeoverTimeout),
		IdleTimeout:      environmentDuration(EnvIdleTimeout, defaultIdleTimeout),
		IsCaptureEnabled: environmentFlag(EnvCaptureEnabled),
		RecordingCASPKI:  strings.TrimSpace(os.Getenv(EnvRecordingCASPKI)),
	}
}

func NewManagerFromEnv() *Manager {
	return NewManager(ConfigFromEnv())
}

func NewManager(config Config) *Manager {
	if strings.TrimSpace(config.BinaryPath) == "" {
		config.BinaryPath = defaultBinaryPath
	}
	if strings.TrimSpace(config.ProfileRoot) == "" {
		config.ProfileRoot = defaultProfileRoot
	}
	if config.TakeoverTimeout <= 0 {
		config.TakeoverTimeout = defaultTakeoverTimeout
	}
	if config.IdleTimeout <= 0 {
		config.IdleTimeout = defaultIdleTimeout
	}
	config.RecordingCASPKI = strings.TrimSpace(config.RecordingCASPKI)
	manager := &Manager{
		config:      config,
		launcher:    pipeLauncher{},
		lookupIP:    net.DefaultResolver.LookupIPAddr,
		sessions:    make(map[string]*sessionState),
		stopChannel: make(chan struct{}),
		now:         time.Now,
	}
	if config.IsEnabled {
		manager.waitGroup.Add(1)
		go manager.runReaper()
	}
	return manager
}

func (manager *Manager) IsEnabled() bool {
	return manager.config.IsEnabled
}

func (manager *Manager) OpenSession(ctx context.Context, request SessionRequest) (BrowserSession, error) {
	if !manager.IsEnabled() {
		return BrowserSession{}, ErrDisabled
	}
	manager.mutex.Lock()
	isShutdown := manager.isShutdown
	manager.mutex.Unlock()
	if isShutdown {
		return BrowserSession{}, ErrManagerShutdown
	}
	taskID := strings.TrimSpace(request.TaskID)
	if !isValidTaskID(taskID) {
		return BrowserSession{}, ErrInvalidTaskID
	}
	if manager.config.IsCaptureEnabled {
		if err := validateSPKIPin(manager.config.RecordingCASPKI); err != nil {
			return BrowserSession{}, err
		}
	}
	startURL := strings.TrimSpace(request.StartURL)
	if startURL != "" {
		if err := manager.checkNavigation(ctx, startURL); err != nil {
			return BrowserSession{}, err
		}
	}
	sessionID, err := newSessionID()
	if err != nil {
		return BrowserSession{}, fmt.Errorf("generate browser session id: %w", err)
	}
	profileDirectory := filepath.Join(manager.config.ProfileRoot, taskID, sessionID)
	if err := os.MkdirAll(profileDirectory, 0o700); err != nil {
		return BrowserSession{}, fmt.Errorf("create browser profile %s: %w", profileDirectory, err)
	}
	arguments := buildChromiumArguments(profileDirectory, manager.config)
	process, err := manager.launcher.Launch(ctx, launchSpec{
		BinaryPath: manager.config.BinaryPath,
		Arguments:  arguments,
	})
	if err != nil {
		return BrowserSession{}, fmt.Errorf("launch browser: %w", err)
	}
	now := manager.now()
	session := &sessionState{
		info: BrowserSession{
			ID:          sessionID,
			TaskID:      taskID,
			ProfileDir:  profileDirectory,
			StartedAt:   now,
			LastActive:  now,
			ProcessID:   process.ProcessID(),
			IsCapturing: manager.config.IsCaptureEnabled,
		},
		process: process,
	}
	manager.mutex.Lock()
	if manager.isShutdown {
		manager.mutex.Unlock()
		_ = process.Close()
		return BrowserSession{}, ErrManagerShutdown
	}
	manager.sessions[sessionID] = session
	manager.mutex.Unlock()
	if startURL != "" {
		if navigateErr := manager.navigateSession(ctx, session, startURL); navigateErr != nil {
			manager.mutex.Lock()
			delete(manager.sessions, sessionID)
			manager.mutex.Unlock()
			_ = manager.closeSessionState(session)
			return BrowserSession{}, navigateErr
		}
	}
	return session.snapshot(), nil
}

func (manager *Manager) Session(sessionID string) (BrowserSession, bool) {
	session, err := manager.sessionByID(sessionID)
	if err != nil {
		return BrowserSession{}, false
	}
	session.mutex.Lock()
	isClosed := session.isClosed
	session.mutex.Unlock()
	if isClosed {
		return BrowserSession{}, false
	}
	return session.snapshot(), true
}

func (manager *Manager) Sessions() []BrowserSession {
	manager.mutex.Lock()
	sessions := make([]*sessionState, 0, len(manager.sessions))
	for _, session := range manager.sessions {
		sessions = append(sessions, session)
	}
	manager.mutex.Unlock()
	snapshots := make([]BrowserSession, 0, len(sessions))
	for _, session := range sessions {
		session.mutex.Lock()
		if !session.isClosed {
			snapshots = append(snapshots, session.info)
		}
		session.mutex.Unlock()
	}
	sort.Slice(snapshots, func(left int, right int) bool {
		if snapshots[left].StartedAt.Equal(snapshots[right].StartedAt) {
			return snapshots[left].ID < snapshots[right].ID
		}
		return snapshots[left].StartedAt.Before(snapshots[right].StartedAt)
	})
	return snapshots
}

func (manager *Manager) Navigate(ctx context.Context, sessionID string, actor string, rawURL string) error {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return ErrActorRequired
	}
	session, err := manager.sessionByID(sessionID)
	if err != nil {
		return err
	}
	if err := manager.ensureActorAllowed(session, actor); err != nil {
		return err
	}
	trimmedURL := strings.TrimSpace(rawURL)
	if err := manager.checkNavigation(ctx, trimmedURL); err != nil {
		return err
	}
	return manager.navigateSession(ctx, session, trimmedURL)
}

func (manager *Manager) AcquireTakeover(sessionID string, operator string, reason string) (TakeoverState, error) {
	operator = strings.TrimSpace(operator)
	if operator == "" {
		return TakeoverState{}, ErrOperatorRequired
	}
	session, err := manager.sessionByID(sessionID)
	if err != nil {
		return TakeoverState{}, err
	}
	now := manager.now()
	session.mutex.Lock()
	defer session.mutex.Unlock()
	if session.isClosed {
		return TakeoverState{}, ErrSessionNotFound
	}
	manager.expireTakeoverLocked(session, now)
	if session.takeover.IsActive && session.takeover.Operator != operator {
		return TakeoverState{}, fmt.Errorf("%w: held by %s", ErrTakeoverActive, session.takeover.Operator)
	}
	session.takeover = TakeoverState{
		SessionID:  sessionID,
		Operator:   operator,
		Reason:     strings.TrimSpace(reason),
		AcquiredAt: now,
		ExpiresAt:  now.Add(manager.config.TakeoverTimeout),
		IsActive:   true,
	}
	session.info.LastActive = now
	return session.takeover, nil
}

func (manager *Manager) ReleaseTakeover(sessionID string, operator string) error {
	operator = strings.TrimSpace(operator)
	if operator == "" {
		return ErrOperatorRequired
	}
	session, err := manager.sessionByID(sessionID)
	if err != nil {
		return err
	}
	now := manager.now()
	session.mutex.Lock()
	defer session.mutex.Unlock()
	if session.isClosed {
		return ErrSessionNotFound
	}
	manager.expireTakeoverLocked(session, now)
	if !session.takeover.IsActive {
		return nil
	}
	if session.takeover.Operator != operator {
		return ErrTakeoverNotHeld
	}
	session.takeover = TakeoverState{SessionID: sessionID}
	session.info.LastActive = now
	return nil
}

func (manager *Manager) CurrentTakeover(sessionID string) (TakeoverState, error) {
	session, err := manager.sessionByID(sessionID)
	if err != nil {
		return TakeoverState{}, err
	}
	session.mutex.Lock()
	defer session.mutex.Unlock()
	if session.isClosed {
		return TakeoverState{}, ErrSessionNotFound
	}
	manager.expireTakeoverLocked(session, manager.now())
	return session.takeover, nil
}

func (manager *Manager) CloseSession(sessionID string) error {
	manager.mutex.Lock()
	session, isFound := manager.sessions[sessionID]
	if isFound {
		delete(manager.sessions, sessionID)
	}
	manager.mutex.Unlock()
	if !isFound {
		return ErrSessionNotFound
	}
	return manager.closeSessionState(session)
}

func (manager *Manager) Shutdown(ctx context.Context) error {
	manager.shutdownOnce.Do(func() {
		close(manager.stopChannel)
	})
	manager.mutex.Lock()
	manager.isShutdown = true
	sessions := make([]*sessionState, 0, len(manager.sessions))
	for sessionID, session := range manager.sessions {
		sessions = append(sessions, session)
		delete(manager.sessions, sessionID)
	}
	manager.mutex.Unlock()
	var shutdownErr error
	for _, session := range sessions {
		if err := manager.closeSessionState(session); err != nil && shutdownErr == nil {
			shutdownErr = err
		}
	}
	reaperDone := make(chan struct{})
	go func() {
		manager.waitGroup.Wait()
		close(reaperDone)
	}()
	select {
	case <-reaperDone:
	case <-ctx.Done():
		if shutdownErr == nil {
			shutdownErr = ctx.Err()
		}
	}
	return shutdownErr
}

func (manager *Manager) sessionByID(sessionID string) (*sessionState, error) {
	manager.mutex.Lock()
	session, isFound := manager.sessions[sessionID]
	manager.mutex.Unlock()
	if !isFound {
		return nil, ErrSessionNotFound
	}
	return session, nil
}

func (manager *Manager) ensureActorAllowed(session *sessionState, actor string) error {
	session.mutex.Lock()
	defer session.mutex.Unlock()
	if session.isClosed {
		return ErrSessionNotFound
	}
	manager.expireTakeoverLocked(session, manager.now())
	if session.takeover.IsActive && session.takeover.Operator != actor {
		return fmt.Errorf("%w: held by %s", ErrTakeoverActive, session.takeover.Operator)
	}
	return nil
}

func (manager *Manager) navigateSession(ctx context.Context, session *sessionState, rawURL string) error {
	session.mutex.Lock()
	if session.isClosed {
		session.mutex.Unlock()
		return ErrSessionNotFound
	}
	process := session.process
	session.mutex.Unlock()
	if _, err := process.Send(ctx, "Page.navigate", map[string]any{"url": rawURL}); err != nil {
		return fmt.Errorf("navigate browser: %w", err)
	}
	now := manager.now()
	session.mutex.Lock()
	session.info.TargetURL = rawURL
	session.info.LastActive = now
	session.mutex.Unlock()
	return nil
}

func (session *sessionState) snapshot() BrowserSession {
	session.mutex.Lock()
	defer session.mutex.Unlock()
	return session.info
}

func (manager *Manager) expireTakeoverLocked(session *sessionState, now time.Time) {
	if session.takeover.IsActive && !now.Before(session.takeover.ExpiresAt) {
		session.takeover = TakeoverState{SessionID: session.info.ID}
	}
}

func (manager *Manager) closeSessionState(session *sessionState) error {
	session.mutex.Lock()
	if session.isClosed {
		session.mutex.Unlock()
		return nil
	}
	session.isClosed = true
	process := session.process
	session.mutex.Unlock()
	return process.Close()
}

func (manager *Manager) reapIdle(now time.Time) int {
	cutoff := now.Add(-manager.config.IdleTimeout)
	expired := make([]*sessionState, 0)
	manager.mutex.Lock()
	if manager.isShutdown {
		manager.mutex.Unlock()
		return 0
	}
	for sessionID, session := range manager.sessions {
		session.mutex.Lock()
		manager.expireTakeoverLocked(session, now)
		isIdle := !session.takeover.IsActive && !session.info.LastActive.After(cutoff)
		if isIdle {
			session.isClosed = true
			delete(manager.sessions, sessionID)
			expired = append(expired, session)
		}
		session.mutex.Unlock()
	}
	manager.mutex.Unlock()
	for _, session := range expired {
		_ = session.process.Close()
	}
	return len(expired)
}

func (manager *Manager) runReaper() {
	defer manager.waitGroup.Done()
	ticker := time.NewTicker(manager.reaperInterval())
	defer ticker.Stop()
	for {
		select {
		case <-manager.stopChannel:
			return
		case <-ticker.C:
			manager.reapIdle(manager.now())
		}
	}
}

func (manager *Manager) reaperInterval() time.Duration {
	interval := manager.config.IdleTimeout / 2
	if interval > reaperMaximumInterval {
		interval = reaperMaximumInterval
	}
	if interval < reaperMinimumInterval {
		interval = reaperMinimumInterval
	}
	return interval
}

func (manager *Manager) checkNavigation(ctx context.Context, rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("%w: malformed URL", ErrNavigationBlocked)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrNavigationBlocked, parsed.Scheme)
	}
	if manager.config.EgressPolicy != nil {
		decision, _ := manager.config.EgressPolicy.CheckURL(ctx, rawURL, "")
		if decision.Decision != sandbox.DecisionAllow {
			return fmt.Errorf("%w: %s", ErrNavigationBlocked, decision.Reason)
		}
		return nil
	}
	if sandbox.SandboxRequired() {
		return fmt.Errorf("%w: sandbox egress policy is required", ErrNavigationBlocked)
	}
	return manager.checkPublicHost(ctx, parsed.Hostname())
}

func (manager *Manager) checkPublicHost(ctx context.Context, host string) error {
	host = strings.TrimSuffix(host, ".")
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return fmt.Errorf("%w: loopback host %s", ErrNavigationBlocked, host)
	}
	if address, err := netip.ParseAddr(host); err == nil {
		if isBlockedAddress(address) {
			return fmt.Errorf("%w: non-public address %s", ErrNavigationBlocked, address)
		}
		return nil
	}
	lookup := manager.lookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	lookupContext, cancel := context.WithTimeout(ctx, defaultResolveTimeout)
	defer cancel()
	addresses, err := lookup(lookupContext, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("%w: cannot resolve %s", ErrNavigationBlocked, host)
	}
	for _, answer := range addresses {
		if answer.IP == nil {
			return fmt.Errorf("%w: unresolved address for %s", ErrNavigationBlocked, host)
		}
		address, isAddress := netip.AddrFromSlice(answer.IP)
		if !isAddress || isBlockedAddress(address) {
			return fmt.Errorf("%w: non-public address for %s", ErrNavigationBlocked, host)
		}
	}
	return nil
}

func buildChromiumArguments(profileDirectory string, config Config) []string {
	arguments := []string{
		"--user-data-dir=" + profileDirectory,
		"--remote-debugging-pipe",
		"--no-first-run",
		"--no-default-browser-check",
	}
	if config.IsCaptureEnabled {
		arguments = append(arguments, "--ignore-certificate-errors-spki-list="+normalizeSPKIPins(config.RecordingCASPKI))
	}
	return arguments
}

func normalizeSPKIPins(raw string) string {
	pins := strings.Split(raw, ",")
	normalized := make([]string, 0, len(pins))
	for _, pin := range pins {
		trimmed := strings.TrimSpace(pin)
		if trimmed != "" {
			normalized = append(normalized, trimmed)
		}
	}
	return strings.Join(normalized, ",")
}

func validateSPKIPin(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return ErrCaptureSPKIRequired
	}
	for _, pin := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(pin)
		if len(trimmed) < sessionIDBytes {
			return fmt.Errorf("%w: invalid SPKI pin", ErrCaptureSPKIRequired)
		}
		for _, character := range trimmed {
			isAllowed := (character >= 'A' && character <= 'Z') ||
				(character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '+' || character == '/' || character == '=' ||
				character == '-' || character == '_'
			if !isAllowed {
				return fmt.Errorf("%w: invalid SPKI pin", ErrCaptureSPKIRequired)
			}
		}
	}
	return nil
}

func isValidTaskID(taskID string) bool {
	if taskID == "" || len(taskID) > 128 || taskID == "." || taskID == ".." {
		return false
	}
	for _, character := range taskID {
		isAllowed := (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' || character == '.'
		if !isAllowed {
			return false
		}
	}
	return true
}

func newSessionID() (string, error) {
	randomBytes := make([]byte, sessionIDBytes)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(randomBytes), nil
}

func isBlockedAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return true
	}
	address = address.Unmap()
	if address.IsUnspecified() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsInterfaceLocalMulticast() || address.IsMulticast() {
		return true
	}
	for _, prefix := range blockedAddressPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func environmentFlag(name string) bool {
	value := strings.TrimSpace(os.Getenv(name))
	return value == "1" || strings.EqualFold(value, "true")
}

func environmentString(name string, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}

func environmentDuration(name string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func (pipeLauncher) Launch(ctx context.Context, specification launchSpec) (browserProcess, error) {
	childReadPipe, parentWritePipe, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	parentReadPipe, childWritePipe, err := os.Pipe()
	if err != nil {
		_ = childReadPipe.Close()
		_ = parentWritePipe.Close()
		return nil, err
	}
	command := exec.Command(specification.BinaryPath, specification.Arguments...)
	// Chromium's --remote-debugging-pipe protocol uses fd 3 for commands and fd 4 for replies.
	command.ExtraFiles = []*os.File{childReadPipe, childWritePipe}
	if err := command.Start(); err != nil {
		_ = childReadPipe.Close()
		_ = parentWritePipe.Close()
		_ = parentReadPipe.Close()
		_ = childWritePipe.Close()
		return nil, err
	}
	_ = childReadPipe.Close()
	_ = childWritePipe.Close()
	process := &pipeProcess{
		command:     command,
		writePipe:   parentWritePipe,
		readPipe:    parentReadPipe,
		pending:     make(map[int64]chan pipeResponse),
		doneChannel: make(chan struct{}),
		readDone:    make(chan struct{}),
	}
	go process.readResponses()
	attachContext, cancel := context.WithTimeout(ctx, defaultAttachTimeout)
	defer cancel()
	if err := process.attachPageTarget(attachContext); err != nil {
		_ = process.Close()
		return nil, err
	}
	return process, nil
}

func (process *pipeProcess) ProcessID() int {
	if process.command == nil || process.command.Process == nil {
		return 0
	}
	return process.command.Process.Pid
}

func (process *pipeProcess) Send(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	if params == nil {
		params = map[string]any{}
	}
	id := process.nextID.Add(1)
	message := map[string]any{"id": id, "method": method, "params": params}
	process.sessionIDMutex.Lock()
	sessionID := process.sessionID
	process.sessionIDMutex.Unlock()
	if sessionID != "" && !strings.HasPrefix(method, "Target.") {
		message["sessionId"] = sessionID
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	encoded = append(encoded, 0)
	responseChannel := make(chan pipeResponse, 1)
	process.pendingMutex.Lock()
	process.pending[id] = responseChannel
	process.pendingMutex.Unlock()
	process.writeMutex.Lock()
	_, writeErr := process.writePipe.Write(encoded)
	process.writeMutex.Unlock()
	if writeErr != nil {
		process.removePending(id)
		return nil, writeErr
	}
	select {
	case <-ctx.Done():
		process.removePending(id)
		return nil, ctx.Err()
	case <-process.doneChannel:
		process.removePending(id)
		return nil, io.ErrClosedPipe
	case response := <-responseChannel:
		if response.Error != nil {
			return nil, fmt.Errorf("cdp %s: %s", method, response.Error.Message)
		}
		return response.Result, nil
	}
}

func (process *pipeProcess) Close() error {
	process.closeOnce.Do(func() {
		process.writeMutex.Lock()
		if process.writePipe != nil {
			_ = process.writePipe.Close()
		}
		process.writeMutex.Unlock()
		if process.command != nil && process.command.Process != nil {
			_ = process.command.Process.Kill()
		}
		if process.readPipe != nil {
			_ = process.readPipe.Close()
		}
		if process.command != nil {
			waitErr := process.command.Wait()
			var exitError *exec.ExitError
			if waitErr != nil && !errors.As(waitErr, &exitError) {
				process.closeErr = waitErr
			}
		}
		<-process.readDone
	})
	return process.closeErr
}

func (process *pipeProcess) attachPageTarget(ctx context.Context) error {
	result, err := process.Send(ctx, "Target.getTargets", map[string]any{})
	if err != nil {
		return err
	}
	var targets struct {
		TargetInfos []struct {
			TargetID string `json:"targetId"`
			Type     string `json:"type"`
		} `json:"targetInfos"`
	}
	if err := json.Unmarshal(result, &targets); err == nil {
		for _, target := range targets.TargetInfos {
			if target.Type == "page" && target.TargetID != "" {
				return process.attachToTarget(ctx, target.TargetID)
			}
		}
	}
	created, err := process.Send(ctx, "Target.createTarget", map[string]any{"url": "about:blank"})
	if err != nil {
		return err
	}
	var createdTarget struct {
		TargetID string `json:"targetId"`
	}
	if err := json.Unmarshal(created, &createdTarget); err != nil || createdTarget.TargetID == "" {
		return errors.New("create browser target failed")
	}
	return process.attachToTarget(ctx, createdTarget.TargetID)
}

func (process *pipeProcess) attachToTarget(ctx context.Context, targetID string) error {
	result, err := process.Send(ctx, "Target.attachToTarget", map[string]any{
		"targetId": targetID,
		"flatten":  true,
	})
	if err != nil {
		return err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(result, &attached); err != nil || attached.SessionID == "" {
		return errors.New("attach browser target failed")
	}
	process.sessionIDMutex.Lock()
	process.sessionID = attached.SessionID
	process.sessionIDMutex.Unlock()
	return nil
}

func (process *pipeProcess) readResponses() {
	defer close(process.readDone)
	defer close(process.doneChannel)
	reader := bufio.NewReader(process.readPipe)
	for {
		payload, err := reader.ReadBytes(0)
		if len(payload) > 0 {
			trimmed := bytes.TrimRight(payload, "\x00")
			if len(trimmed) > 0 {
				process.handlePipeMessage(trimmed)
			}
		}
		if err != nil {
			process.failPending(err)
			return
		}
	}
}

func (process *pipeProcess) handlePipeMessage(raw []byte) {
	var message pipeMessage
	if err := json.Unmarshal(raw, &message); err != nil {
		return
	}
	if message.ID == nil {
		return
	}
	process.pendingMutex.Lock()
	responseChannel, isPending := process.pending[*message.ID]
	if isPending {
		delete(process.pending, *message.ID)
	}
	process.pendingMutex.Unlock()
	if !isPending {
		return
	}
	responseChannel <- pipeResponse{Result: message.Result, Error: message.Error}
}

func (process *pipeProcess) failPending(pipeErr error) {
	process.pendingMutex.Lock()
	for id, responseChannel := range process.pending {
		delete(process.pending, id)
		responseChannel <- pipeResponse{Error: &pipeError{Code: -1, Message: pipeErr.Error()}}
	}
	process.pendingMutex.Unlock()
}

func (process *pipeProcess) removePending(id int64) {
	process.pendingMutex.Lock()
	delete(process.pending, id)
	process.pendingMutex.Unlock()
}
