package sharedbrowser

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

type fakeLauncher struct {
	mutex          sync.Mutex
	specifications []launchSpec
	processes      []*fakeProcess
	launchError    error
	sendError      error
	nextProcessID  int
}

func (launcher *fakeLauncher) Launch(ctx context.Context, specification launchSpec) (browserProcess, error) {
	launcher.mutex.Lock()
	defer launcher.mutex.Unlock()
	copiedArguments := append([]string(nil), specification.Arguments...)
	launcher.specifications = append(launcher.specifications, launchSpec{
		BinaryPath: specification.BinaryPath,
		Arguments:  copiedArguments,
	})
	if launcher.launchError != nil {
		return nil, launcher.launchError
	}
	launcher.nextProcessID++
	process := &fakeProcess{
		processID: launcher.nextProcessID,
		sendError: launcher.sendError,
	}
	launcher.processes = append(launcher.processes, process)
	return process, nil
}

func (launcher *fakeLauncher) Specifications() []launchSpec {
	launcher.mutex.Lock()
	defer launcher.mutex.Unlock()
	specifications := make([]launchSpec, 0, len(launcher.specifications))
	for _, specification := range launcher.specifications {
		specifications = append(specifications, launchSpec{
			BinaryPath: specification.BinaryPath,
			Arguments:  append([]string(nil), specification.Arguments...),
		})
	}
	return specifications
}

func (launcher *fakeLauncher) Processes() []*fakeProcess {
	launcher.mutex.Lock()
	defer launcher.mutex.Unlock()
	return append([]*fakeProcess(nil), launcher.processes...)
}

type fakeProcess struct {
	processID    int
	mutex        sync.Mutex
	navigateURLs []string
	methods      []string
	sendError    error
	isClosed     bool
	closeCalls   int
}

func (process *fakeProcess) ProcessID() int {
	return process.processID
}

func (process *fakeProcess) Send(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	process.mutex.Lock()
	defer process.mutex.Unlock()
	if process.isClosed {
		return nil, errors.New("process closed")
	}
	if process.sendError != nil {
		return nil, process.sendError
	}
	process.methods = append(process.methods, method)
	if method == "Page.navigate" {
		if rawURL, isString := params["url"].(string); isString {
			process.navigateURLs = append(process.navigateURLs, rawURL)
		}
	}
	return json.RawMessage(`{}`), nil
}

func (process *fakeProcess) Close() error {
	process.mutex.Lock()
	defer process.mutex.Unlock()
	process.isClosed = true
	process.closeCalls++
	return nil
}

func (process *fakeProcess) NavigateURLs() []string {
	process.mutex.Lock()
	defer process.mutex.Unlock()
	return append([]string(nil), process.navigateURLs...)
}

func (process *fakeProcess) CloseCalls() int {
	process.mutex.Lock()
	defer process.mutex.Unlock()
	return process.closeCalls
}

type staticResolver struct {
	addresses map[string][]net.IPAddr
}

func (resolver staticResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	addresses, isFound := resolver.addresses[host]
	if !isFound {
		return nil, errors.New("host not found")
	}
	return addresses, nil
}

func newTestManager(t *testing.T, config Config) (*Manager, *fakeLauncher) {
	t.Helper()
	if config.ProfileRoot == "" {
		config.ProfileRoot = t.TempDir()
	}
	launcher := &fakeLauncher{}
	manager := NewManager(config)
	manager.launcher = launcher
	t.Cleanup(func() {
		_ = manager.Shutdown(context.Background())
	})
	return manager, launcher
}

func TestConfigFromEnvDefaultsAndOverrides(t *testing.T) {
	clearSharedBrowserEnvironment := func(t *testing.T) {
		t.Helper()
		for _, name := range []string{
			EnvEnabled,
			EnvBinaryPath,
			EnvProfileRoot,
			EnvTakeoverTimeout,
			EnvIdleTimeout,
			EnvCaptureEnabled,
			EnvRecordingCASPKI,
		} {
			t.Setenv(name, "")
		}
	}

	t.Run("defaults keep shared browser disabled", func(t *testing.T) {
		clearSharedBrowserEnvironment(t)
		config := ConfigFromEnv()
		if config.IsEnabled {
			t.Fatal("shared browser must be disabled by default")
		}
		if config.BinaryPath != "chromium" {
			t.Fatalf("BinaryPath = %q, want chromium", config.BinaryPath)
		}
		if config.ProfileRoot != "/browser-profiles" {
			t.Fatalf("ProfileRoot = %q, want /browser-profiles", config.ProfileRoot)
		}
		if config.TakeoverTimeout != 15*time.Minute {
			t.Fatalf("TakeoverTimeout = %v, want 15m", config.TakeoverTimeout)
		}
		if config.IdleTimeout != 30*time.Minute {
			t.Fatalf("IdleTimeout = %v, want 30m", config.IdleTimeout)
		}
		if config.IsCaptureEnabled || config.RecordingCASPKI != "" {
			t.Fatalf("capture must be disabled by default: %+v", config)
		}
	})

	t.Run("environment overrides every setting", func(t *testing.T) {
		clearSharedBrowserEnvironment(t)
		t.Setenv(EnvEnabled, "1")
		t.Setenv(EnvBinaryPath, "/opt/chromium")
		t.Setenv(EnvProfileRoot, "/tmp/browser-profiles")
		t.Setenv(EnvTakeoverTimeout, "2m30s")
		t.Setenv(EnvIdleTimeout, "45m")
		t.Setenv(EnvCaptureEnabled, "true")
		t.Setenv(EnvRecordingCASPKI, "  c3BhY2Utc3BraS1waW4tZXhhbXBsZQ==  ")
		config := ConfigFromEnv()
		if !config.IsEnabled || !config.IsCaptureEnabled {
			t.Fatalf("expected enabled capture config, got %+v", config)
		}
		if config.BinaryPath != "/opt/chromium" || config.ProfileRoot != "/tmp/browser-profiles" {
			t.Fatalf("paths not read from environment: %+v", config)
		}
		if config.TakeoverTimeout != 150*time.Second || config.IdleTimeout != 45*time.Minute {
			t.Fatalf("durations not read from environment: %+v", config)
		}
		if config.RecordingCASPKI != "c3BhY2Utc3BraS1waW4tZXhhbXBsZQ==" {
			t.Fatalf("RecordingCASPKI = %q", config.RecordingCASPKI)
		}
		manager := NewManagerFromEnv()
		t.Cleanup(func() {
			_ = manager.Shutdown(context.Background())
		})
		if !manager.IsEnabled() {
			t.Fatal("NewManagerFromEnv must honor IMTREX_SHARED_BROWSER=1")
		}
	})

	t.Run("invalid durations fall back to defaults", func(t *testing.T) {
		clearSharedBrowserEnvironment(t)
		t.Setenv(EnvTakeoverTimeout, "not-a-duration")
		t.Setenv(EnvIdleTimeout, "-5m")
		config := ConfigFromEnv()
		if config.TakeoverTimeout != 15*time.Minute || config.IdleTimeout != 30*time.Minute {
			t.Fatalf("invalid durations must fall back to defaults: %+v", config)
		}
	})
}

func TestEnabledEnvironmentFlagValues(t *testing.T) {
	testCases := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "empty", value: "", want: false},
		{name: "zero", value: "0", want: false},
		{name: "false", value: "false", want: false},
		{name: "one", value: "1", want: true},
		{name: "true", value: "true", want: true},
		{name: "uppercase true", value: "TRUE", want: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv(EnvEnabled, testCase.value)
			manager := NewManager(ConfigFromEnv())
			t.Cleanup(func() {
				_ = manager.Shutdown(context.Background())
			})
			if manager.IsEnabled() != testCase.want {
				t.Fatalf("IsEnabled() with %q = %v, want %v", testCase.value, manager.IsEnabled(), testCase.want)
			}
		})
	}
}

func TestDisabledManagerStaysInactive(t *testing.T) {
	t.Setenv(EnvEnabled, "")
	profileRoot := filepath.Join(t.TempDir(), "profiles")
	manager := NewManager(Config{ProfileRoot: profileRoot})
	t.Cleanup(func() {
		_ = manager.Shutdown(context.Background())
	})
	if manager.IsEnabled() {
		t.Fatal("manager must stay disabled without opt-in")
	}
	_, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-one"})
	if !errors.Is(err, ErrDisabled) {
		t.Fatalf("OpenSession error = %v, want ErrDisabled", err)
	}
	if _, statErr := os.Stat(profileRoot); !os.IsNotExist(statErr) {
		t.Fatalf("profile root must not be created while disabled, stat error = %v", statErr)
	}
	if len(manager.Sessions()) != 0 {
		t.Fatal("disabled manager must not track sessions")
	}
	if err := manager.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown disabled manager: %v", err)
	}
}

func TestOpenSessionUsesIsolatedPipeProfilesAndCleanShutdown(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "off")
	profileRoot := t.TempDir()
	manager, launcher := newTestManager(t, Config{
		IsEnabled:   true,
		ProfileRoot: profileRoot,
	})
	first, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-alpha"})
	if err != nil {
		t.Fatalf("open first session: %v", err)
	}
	second, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-alpha"})
	if err != nil {
		t.Fatalf("open second session: %v", err)
	}
	third, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-beta"})
	if err != nil {
		t.Fatalf("open third session: %v", err)
	}
	if first.ID == second.ID || first.ProfileDir == second.ProfileDir {
		t.Fatal("sessions must receive unique ids and profile directories")
	}
	if !strings.HasPrefix(first.ProfileDir, filepath.Join(profileRoot, "task-alpha")+string(os.PathSeparator)) {
		t.Fatalf("first profile dir %q is not under task-alpha", first.ProfileDir)
	}
	if !strings.HasPrefix(third.ProfileDir, filepath.Join(profileRoot, "task-beta")+string(os.PathSeparator)) {
		t.Fatalf("third profile dir %q is not under task-beta", third.ProfileDir)
	}
	if first.ProcessID == 0 || first.IsCapturing {
		t.Fatalf("unexpected session metadata: %+v", first)
	}
	specifications := launcher.Specifications()
	if len(specifications) != 3 {
		t.Fatalf("launch count = %d, want 3", len(specifications))
	}
	for index, specification := range specifications {
		if specification.BinaryPath != "chromium" {
			t.Fatalf("launch %d binary = %q, want chromium", index, specification.BinaryPath)
		}
		arguments := specification.Arguments
		if !containsArgument(arguments, "--remote-debugging-pipe") {
			t.Fatalf("launch %d missing --remote-debugging-pipe: %v", index, arguments)
		}
		for _, argument := range arguments {
			if strings.HasPrefix(argument, "--remote-debugging-port") {
				t.Fatalf("launch %d must not open a TCP DevTools port: %v", index, arguments)
			}
			if argument == "--ignore-certificate-errors" || argument == "--disable-web-security" {
				t.Fatalf("launch %d contains an insecure flag: %v", index, arguments)
			}
			if strings.HasPrefix(argument, "--ignore-certificate-errors-spki-list") {
				t.Fatalf("launch %d pinned a certificate while capture is off: %v", index, arguments)
			}
		}
		profileArgument := findArgumentPrefix(arguments, "--user-data-dir=")
		if profileArgument == "" {
			t.Fatalf("launch %d missing --user-data-dir: %v", index, arguments)
		}
		profileDirectory := strings.TrimPrefix(profileArgument, "--user-data-dir=")
		if !strings.HasPrefix(profileDirectory, profileRoot+string(os.PathSeparator)) {
			t.Fatalf("profile directory %q escapes profile root %q", profileDirectory, profileRoot)
		}
		info, statErr := os.Stat(profileDirectory)
		if statErr != nil {
			t.Fatalf("stat profile directory %s: %v", profileDirectory, statErr)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("profile directory %s mode = %o, want 700", profileDirectory, info.Mode().Perm())
		}
	}
	if len(manager.Sessions()) != 3 {
		t.Fatalf("session count = %d, want 3", len(manager.Sessions()))
	}
	if _, isFound := manager.Session(first.ID); !isFound {
		t.Fatal("first session must be registered")
	}
	if err := manager.CloseSession(first.ID); err != nil {
		t.Fatalf("close first session: %v", err)
	}
	if launcher.Processes()[0].CloseCalls() != 1 {
		t.Fatal("closing a session must close its browser process once")
	}
	if err := manager.CloseSession(first.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("closing missing session error = %v, want ErrSessionNotFound", err)
	}
	if err := manager.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if len(manager.Sessions()) != 0 {
		t.Fatal("Shutdown must remove all sessions")
	}
	for index, process := range launcher.Processes() {
		if process.CloseCalls() != 1 {
			t.Fatalf("process %d close calls = %d, want 1", index, process.CloseCalls())
		}
	}
	if _, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-late"}); !errors.Is(err, ErrManagerShutdown) {
		t.Fatalf("OpenSession after Shutdown error = %v, want ErrManagerShutdown", err)
	}
	if err := manager.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
}

func TestOpenSessionRejectsUnsafeTaskIDs(t *testing.T) {
	manager, launcher := newTestManager(t, Config{IsEnabled: true})
	unsafeIDs := []string{"", ".", "..", "../escape", "task/child", `task\child`, "task with space", strings.Repeat("a", 129)}
	for index, taskID := range unsafeIDs {
		_, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: taskID})
		if !errors.Is(err, ErrInvalidTaskID) {
			t.Fatalf("case %d task id %q error = %v, want ErrInvalidTaskID", index, taskID, err)
		}
	}
	if len(launcher.Specifications()) != 0 {
		t.Fatal("invalid task ids must not launch a browser")
	}
	if len(manager.Sessions()) != 0 {
		t.Fatal("invalid task ids must not register sessions")
	}
}

func TestCaptureRequiresSPKIAndPinsCertificate(t *testing.T) {
	t.Run("missing pin is rejected before launch", func(t *testing.T) {
		manager, launcher := newTestManager(t, Config{IsEnabled: true, IsCaptureEnabled: true})
		_, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-capture"})
		if !errors.Is(err, ErrCaptureSPKIRequired) {
			t.Fatalf("OpenSession error = %v, want ErrCaptureSPKIRequired", err)
		}
		if len(launcher.Specifications()) != 0 {
			t.Fatal("missing SPKI must not launch a browser")
		}
	})

	t.Run("invalid pins are rejected", func(t *testing.T) {
		for _, pin := range []string{"short", "contains space 1234567890", "line\nbreak1234567890", "valid, bad pin value"} {
			manager, launcher := newTestManager(t, Config{
				IsEnabled:        true,
				IsCaptureEnabled: true,
				RecordingCASPKI:  pin,
			})
			_, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-capture"})
			if !errors.Is(err, ErrCaptureSPKIRequired) {
				t.Fatalf("pin %q error = %v, want ErrCaptureSPKIRequired", pin, err)
			}
			if len(launcher.Specifications()) != 0 {
				t.Fatalf("pin %q must not launch a browser", pin)
			}
		}
	})

	t.Run("valid pins are passed to the SPKI flag", func(t *testing.T) {
		manager, launcher := newTestManager(t, Config{
			IsEnabled:        true,
			IsCaptureEnabled: true,
			RecordingCASPKI:  " c3BhY2Utc3BraS1waW4tZXhhbXBsZQ== , YW5vdGhlci1zcGtpLXBpbg== ",
		})
		session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-capture"})
		if err != nil {
			t.Fatalf("OpenSession: %v", err)
		}
		if !session.IsCapturing {
			t.Fatal("session must report capture enabled")
		}
		specifications := launcher.Specifications()
		if len(specifications) != 1 {
			t.Fatalf("launch count = %d, want 1", len(specifications))
		}
		arguments := specifications[0].Arguments
		wantPin := "--ignore-certificate-errors-spki-list=c3BhY2Utc3BraS1waW4tZXhhbXBsZQ==,YW5vdGhlci1zcGtpLXBpbg=="
		if !containsArgument(arguments, wantPin) {
			t.Fatalf("arguments %v missing %q", arguments, wantPin)
		}
		for _, argument := range arguments {
			if argument == "--ignore-certificate-errors" || argument == "--disable-web-security" {
				t.Fatalf("arguments contain an insecure flag: %v", arguments)
			}
			if strings.HasPrefix(argument, "--remote-debugging-port") {
				t.Fatalf("arguments must not open a TCP DevTools port: %v", arguments)
			}
		}
	})
}

func TestTakeoverLeaseSingleOperatorAndTimeout(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "off")
	manager, launcher := newTestManager(t, Config{
		IsEnabled:       true,
		TakeoverTimeout: 10 * time.Minute,
		IdleTimeout:     2 * time.Hour,
	})
	currentTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	manager.now = func() time.Time {
		return currentTime
	}
	session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-takeover"})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	state, err := manager.AcquireTakeover(session.ID, "operator-alice", "complete login")
	if err != nil {
		t.Fatalf("AcquireTakeover alice: %v", err)
	}
	if !state.IsActive || state.Operator != "operator-alice" || state.Reason != "complete login" {
		t.Fatalf("unexpected takeover state: %+v", state)
	}
	if !state.ExpiresAt.Equal(currentTime.Add(10 * time.Minute)) {
		t.Fatalf("takeover expiry = %v, want %v", state.ExpiresAt, currentTime.Add(10*time.Minute))
	}
	if _, err := manager.AcquireTakeover(session.ID, "operator-bob", "steal session"); !errors.Is(err, ErrTakeoverActive) {
		t.Fatalf("second operator takeover error = %v, want ErrTakeoverActive", err)
	}
	currentTime = currentTime.Add(time.Minute)
	renewed, err := manager.AcquireTakeover(session.ID, "operator-alice", "still logging in")
	if err != nil {
		t.Fatalf("renew takeover: %v", err)
	}
	if !renewed.ExpiresAt.Equal(currentTime.Add(10 * time.Minute)) {
		t.Fatalf("renewed expiry = %v, want %v", renewed.ExpiresAt, currentTime.Add(10*time.Minute))
	}
	if err := manager.Navigate(context.Background(), session.ID, "operator-alice", "http://93.184.216.34/"); err != nil {
		t.Fatalf("operator navigation during takeover: %v", err)
	}
	if err := manager.Navigate(context.Background(), session.ID, "agent", "http://93.184.216.34/"); !errors.Is(err, ErrTakeoverActive) {
		t.Fatalf("agent navigation during takeover error = %v, want ErrTakeoverActive", err)
	}
	if err := manager.ReleaseTakeover(session.ID, "operator-bob"); !errors.Is(err, ErrTakeoverNotHeld) {
		t.Fatalf("wrong operator release error = %v, want ErrTakeoverNotHeld", err)
	}
	if err := manager.ReleaseTakeover(session.ID, "operator-alice"); err != nil {
		t.Fatalf("release takeover: %v", err)
	}
	current, err := manager.CurrentTakeover(session.ID)
	if err != nil {
		t.Fatalf("CurrentTakeover: %v", err)
	}
	if current.IsActive || current.Operator != "" {
		t.Fatalf("release must clear takeover: %+v", current)
	}
	if err := manager.Navigate(context.Background(), session.ID, "agent", "http://93.184.216.34/"); err != nil {
		t.Fatalf("agent navigation after release: %v", err)
	}
	if _, err := manager.AcquireTakeover(session.ID, "operator-carol", "solve captcha"); err != nil {
		t.Fatalf("takeover by carol: %v", err)
	}
	currentTime = currentTime.Add(10 * time.Minute)
	expired, err := manager.CurrentTakeover(session.ID)
	if err != nil {
		t.Fatalf("CurrentTakeover after expiry: %v", err)
	}
	if expired.IsActive {
		t.Fatalf("takeover must expire after timeout: %+v", expired)
	}
	if err := manager.Navigate(context.Background(), session.ID, "agent", "http://93.184.216.34/"); err != nil {
		t.Fatalf("agent navigation after timeout: %v", err)
	}
	if _, err := manager.AcquireTakeover(session.ID, "operator-bob", "next takeover"); err != nil {
		t.Fatalf("takeover after timeout release: %v", err)
	}
	if err := manager.Navigate(context.Background(), session.ID, "", "http://93.184.216.34/"); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("empty actor error = %v, want ErrActorRequired", err)
	}
	if _, err := manager.AcquireTakeover(session.ID, "  ", "reason"); !errors.Is(err, ErrOperatorRequired) {
		t.Fatalf("empty operator error = %v, want ErrOperatorRequired", err)
	}
	if _, err := manager.AcquireTakeover("missing", "operator", "reason"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing session takeover error = %v, want ErrSessionNotFound", err)
	}
	if err := manager.ReleaseTakeover("missing", "operator"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing session release error = %v, want ErrSessionNotFound", err)
	}
	if _, err := manager.CurrentTakeover("missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing session current error = %v, want ErrSessionNotFound", err)
	}
	if err := manager.Navigate(context.Background(), "missing", "agent", "http://93.184.216.34/"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing session navigation error = %v, want ErrSessionNotFound", err)
	}
	if launches := len(launcher.Processes()[0].NavigateURLs()); launches != 3 {
		t.Fatalf("navigate calls = %d, want 3", launches)
	}
}

func TestIdleTimeoutReapsSessions(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "off")
	manager, launcher := newTestManager(t, Config{
		IsEnabled:       true,
		IdleTimeout:     5 * time.Minute,
		TakeoverTimeout: time.Hour,
	})
	currentTime := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	manager.now = func() time.Time {
		return currentTime
	}
	session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-idle"})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	currentTime = currentTime.Add(4 * time.Minute)
	if reaped := manager.reapIdle(currentTime); reaped != 0 {
		t.Fatalf("reaped %d sessions before idle timeout", reaped)
	}
	if _, err := manager.AcquireTakeover(session.ID, "operator-alice", "solve captcha"); err != nil {
		t.Fatalf("AcquireTakeover: %v", err)
	}
	currentTime = currentTime.Add(10 * time.Minute)
	if reaped := manager.reapIdle(currentTime); reaped != 0 {
		t.Fatalf("reaped %d sessions during active takeover", reaped)
	}
	if err := manager.ReleaseTakeover(session.ID, "operator-alice"); err != nil {
		t.Fatalf("ReleaseTakeover: %v", err)
	}
	currentTime = currentTime.Add(4 * time.Minute)
	if reaped := manager.reapIdle(currentTime); reaped != 0 {
		t.Fatalf("reaped %d sessions before idle timeout after release", reaped)
	}
	currentTime = currentTime.Add(2 * time.Minute)
	if reaped := manager.reapIdle(currentTime); reaped != 1 {
		t.Fatalf("reaped %d sessions, want 1", reaped)
	}
	process := launcher.Processes()[0]
	if process.CloseCalls() != 1 {
		t.Fatalf("idle reaped process close calls = %d, want 1", process.CloseCalls())
	}
	if _, isFound := manager.Session(session.ID); isFound {
		t.Fatal("reaped session must be removed")
	}
	if err := manager.CloseSession(session.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("closing reaped session error = %v, want ErrSessionNotFound", err)
	}
}

func TestNavigationGuardBlocksLoopbackAndPrivateTargets(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "off")
	manager, launcher := newTestManager(t, Config{IsEnabled: true})
	session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-guard"})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	blockedURLs := []string{
		"http://127.0.0.1/",
		"http://localhost:8080/",
		"http://[::1]/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.0.5/",
		"http://192.168.1.10/",
		"http://0.0.0.0/",
		"http://100.64.0.1/",
		"http://[::ffff:127.0.0.1]/",
		"http://[fc00::1]/",
		"http://[fe80::1]/",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"data:text/plain,hello",
		"http://",
		"not a url",
	}
	for _, rawURL := range blockedURLs {
		navigateErr := manager.Navigate(context.Background(), session.ID, "agent", rawURL)
		if !errors.Is(navigateErr, ErrNavigationBlocked) {
			t.Fatalf("Navigate(%q) error = %v, want ErrNavigationBlocked", rawURL, navigateErr)
		}
	}
	process := launcher.Processes()[0]
	if len(process.NavigateURLs()) != 0 {
		t.Fatalf("blocked navigations reached the browser: %v", process.NavigateURLs())
	}
	manager.lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "public.example":
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		case "private.example":
			return []net.IPAddr{{IP: net.ParseIP("10.20.30.40")}}, nil
		case "mixed.example":
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("127.0.0.1")}}, nil
		default:
			return nil, errors.New("host not found")
		}
	}
	if err := manager.Navigate(context.Background(), session.ID, "agent", "https://public.example/login"); err != nil {
		t.Fatalf("public domain navigation blocked: %v", err)
	}
	for _, rawURL := range []string{
		"http://private.example/",
		"http://mixed.example/",
		"http://missing.example/",
	} {
		if navigateErr := manager.Navigate(context.Background(), session.ID, "agent", rawURL); !errors.Is(navigateErr, ErrNavigationBlocked) {
			t.Fatalf("Navigate(%q) error = %v, want ErrNavigationBlocked", rawURL, navigateErr)
		}
	}
	if len(process.NavigateURLs()) != 1 || process.NavigateURLs()[0] != "https://public.example/login" {
		t.Fatalf("navigated URLs = %v, want only the public domain", process.NavigateURLs())
	}

	guardManager, guardLauncher := newTestManager(t, Config{IsEnabled: true})
	_, err = guardManager.OpenSession(context.Background(), SessionRequest{
		TaskID:   "task-guard-start",
		StartURL: "http://127.0.0.1/",
	})
	if !errors.Is(err, ErrNavigationBlocked) {
		t.Fatalf("blocked StartURL error = %v, want ErrNavigationBlocked", err)
	}
	if len(guardLauncher.Specifications()) != 0 {
		t.Fatal("blocked StartURL must not launch a browser")
	}
}

func TestNavigationEnforcesSandboxEgressPolicy(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "required")
	resolver := staticResolver{addresses: map[string][]net.IPAddr{
		"example.com": {{IP: net.ParseIP("93.184.216.34")}},
	}}
	egressPolicy := &sandbox.EgressPolicy{
		Domains:  []string{"example.com"},
		Resolver: resolver,
	}
	manager, launcher := newTestManager(t, Config{
		IsEnabled:    true,
		EgressPolicy: egressPolicy,
	})
	session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-policy"})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if err := manager.Navigate(context.Background(), session.ID, "agent", "http://example.com/login"); err != nil {
		t.Fatalf("approved navigation blocked: %v", err)
	}
	for _, rawURL := range []string{
		"http://other.com/",
		"http://10.0.0.1/",
		"http://93.184.216.34/",
	} {
		if navigateErr := manager.Navigate(context.Background(), session.ID, "agent", rawURL); !errors.Is(navigateErr, ErrNavigationBlocked) {
			t.Fatalf("Navigate(%q) error = %v, want ErrNavigationBlocked", rawURL, navigateErr)
		}
	}
	if len(launcher.Processes()[0].NavigateURLs()) != 1 {
		t.Fatalf("approved navigation count = %d, want 1", len(launcher.Processes()[0].NavigateURLs()))
	}

	missingPolicyManager, missingPolicyLauncher := newTestManager(t, Config{IsEnabled: true})
	missingSession, err := missingPolicyManager.OpenSession(context.Background(), SessionRequest{TaskID: "task-no-policy"})
	if err != nil {
		t.Fatalf("OpenSession without policy: %v", err)
	}
	if err := missingPolicyManager.Navigate(context.Background(), missingSession.ID, "agent", "http://example.com/"); !errors.Is(err, ErrNavigationBlocked) {
		t.Fatalf("navigation without sandbox policy error = %v, want ErrNavigationBlocked", err)
	}
	if len(missingPolicyLauncher.Processes()[0].NavigateURLs()) != 0 {
		t.Fatal("navigation without sandbox policy must not reach the browser")
	}
}

func TestStartURLNavigationAndFailureCleanup(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "off")
	manager, launcher := newTestManager(t, Config{IsEnabled: true})
	startURL := "https://93.184.216.34/welcome"
	session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-start", StartURL: startURL})
	if err != nil {
		t.Fatalf("OpenSession with StartURL: %v", err)
	}
	if session.TargetURL != startURL {
		t.Fatalf("TargetURL = %q, want %q", session.TargetURL, startURL)
	}
	navigateURLs := launcher.Processes()[0].NavigateURLs()
	if len(navigateURLs) != 1 || navigateURLs[0] != startURL {
		t.Fatalf("NavigateURLs = %v, want [%s]", navigateURLs, startURL)
	}

	failingManager, failingLauncher := newTestManager(t, Config{IsEnabled: true})
	sendErr := errors.New("cdp disconnected")
	failingLauncher.sendError = sendErr
	_, err = failingManager.OpenSession(context.Background(), SessionRequest{TaskID: "task-fail", StartURL: startURL})
	if !errors.Is(err, sendErr) {
		t.Fatalf("OpenSession StartURL failure error = %v, want %v", err, sendErr)
	}
	if len(failingManager.Sessions()) != 0 {
		t.Fatal("failed start navigation must not register a session")
	}
	if failingLauncher.Processes()[0].CloseCalls() != 1 {
		t.Fatal("failed start navigation must close the launched process")
	}

	launchErr := errors.New("chromium missing")
	launchManager, launchLauncher := newTestManager(t, Config{IsEnabled: true})
	launchLauncher.launchError = launchErr
	_, err = launchManager.OpenSession(context.Background(), SessionRequest{TaskID: "task-launch"})
	if !errors.Is(err, launchErr) {
		t.Fatalf("launch failure error = %v, want %v", err, launchErr)
	}
	if len(launchManager.Sessions()) != 0 {
		t.Fatal("launch failure must not register a session")
	}
}

func TestPipeProcessFramesNullDelimitedMessages(t *testing.T) {
	childRead, parentWrite, err := os.Pipe()
	if err != nil {
		t.Fatalf("create command pipe: %v", err)
	}
	parentRead, childWrite, err := os.Pipe()
	if err != nil {
		t.Fatalf("create response pipe: %v", err)
	}
	process := &pipeProcess{
		writePipe:   parentWrite,
		readPipe:    parentRead,
		pending:     make(map[int64]chan pipeResponse),
		doneChannel: make(chan struct{}),
		readDone:    make(chan struct{}),
	}
	go process.readResponses()
	received := make(chan map[string]any, 2)
	browserDone := make(chan struct{})
	go func() {
		defer close(browserDone)
		defer childRead.Close()
		reader := bufio.NewReader(childRead)
		for requestNumber := 0; requestNumber < 2; requestNumber++ {
			payload, readErr := reader.ReadBytes(0)
			if readErr != nil {
				return
			}
			var message map[string]any
			if json.Unmarshal(payload[:len(payload)-1], &message) != nil {
				return
			}
			received <- message
			id := message["id"]
			response := map[string]any{"id": id, "result": map[string]any{"ok": true}}
			if message["method"] == "Page.navigate" {
				response = map[string]any{
					"id":    id,
					"error": map[string]any{"code": -32000, "message": "navigation failed"},
				}
			}
			encoded, encodeErr := json.Marshal(response)
			if encodeErr != nil {
				return
			}
			encoded = append(encoded, 0)
			_, _ = childWrite.Write(encoded)
		}
	}()
	process.sessionIDMutex.Lock()
	process.sessionID = "session-one"
	process.sessionIDMutex.Unlock()
	_, err = process.Send(context.Background(), "Page.navigate", map[string]any{"url": "https://example.com/"})
	if err == nil || !strings.Contains(err.Error(), "navigation failed") {
		t.Fatalf("Page.navigate error = %v, want CDP navigation failure", err)
	}
	result, err := process.Send(context.Background(), "Target.getTargets", map[string]any{})
	if err != nil {
		t.Fatalf("Target.getTargets: %v", err)
	}
	if !strings.Contains(string(result), `"ok":true`) {
		t.Fatalf("Target.getTargets result = %s, want ok result", result)
	}
	firstMessage := <-received
	secondMessage := <-received
	if firstMessage["method"] != "Page.navigate" || firstMessage["sessionId"] != "session-one" {
		t.Fatalf("first message must carry session id: %v", firstMessage)
	}
	params, _ := firstMessage["params"].(map[string]any)
	if params["url"] != "https://example.com/" {
		t.Fatalf("first message params = %v", params)
	}
	if secondMessage["method"] != "Target.getTargets" {
		t.Fatalf("second message method = %v", secondMessage["method"])
	}
	if _, hasSessionID := secondMessage["sessionId"]; hasSessionID {
		t.Fatalf("Target methods must stay browser-scoped: %v", secondMessage)
	}
	<-browserDone
	_ = childWrite.Close()
	select {
	case <-process.readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pipe reader did not stop after child closed")
	}
	_ = parentWrite.Close()
	_ = parentRead.Close()
}

func TestShutdownStopsReaperAndClosesSessions(t *testing.T) {
	t.Setenv("IMTREX_SANDBOX", "off")
	manager, launcher := newTestManager(t, Config{
		IsEnabled:   true,
		IdleTimeout: time.Hour,
	})
	session, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-shutdown"})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	if err := manager.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if launcher.Processes()[0].CloseCalls() != 1 {
		t.Fatal("Shutdown must close every browser process once")
	}
	if _, isFound := manager.Session(session.ID); isFound {
		t.Fatal("Shutdown must clear sessions")
	}
	if _, err := manager.OpenSession(context.Background(), SessionRequest{TaskID: "task-after"}); !errors.Is(err, ErrManagerShutdown) {
		t.Fatalf("OpenSession after Shutdown error = %v, want ErrManagerShutdown", err)
	}
}

func containsArgument(arguments []string, target string) bool {
	for _, argument := range arguments {
		if argument == target {
			return true
		}
	}
	return false
}

func findArgumentPrefix(arguments []string, prefix string) string {
	for _, argument := range arguments {
		if strings.HasPrefix(argument, prefix) {
			return argument
		}
	}
	return ""
}
