package sharedbrowser

import (
	"errors"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

// BrowserSession is one isolated browser instance assigned to a task.
type BrowserSession struct {
	ID          string    `json:"id"`
	TaskID      string    `json:"task_id"`
	ProfileDir  string    `json:"profile_dir"`
	StartedAt   time.Time `json:"started_at"`
	LastActive  time.Time `json:"last_active"`
	TargetURL   string    `json:"target_url,omitempty"`
	ProcessID   int       `json:"process_id,omitempty"`
	IsCapturing bool      `json:"is_capturing"`
}

// TakeoverState is the single-operator takeover lease for one session.
type TakeoverState struct {
	SessionID  string    `json:"session_id"`
	Operator   string    `json:"operator,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	AcquiredAt time.Time `json:"acquired_at,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	IsActive   bool      `json:"is_active"`
}

// CaptureBatch is the payload posted to /api/traffic by capture clients.
type CaptureBatch struct {
	Source     string             `json:"source"`
	SessionID  string             `json:"session_id,omitempty"`
	TaskID     string             `json:"task_id,omitempty"`
	CapturedAt int64              `json:"captured_at"`
	Exchanges  []CapturedExchange `json:"exchanges"`
}

// CapturedExchange is one request/response pair captured in a browser.
type CapturedExchange struct {
	Timestamp       int64             `json:"ts"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Status          int               `json:"status,omitempty"`
	ContentType     string            `json:"content_type,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	RequestBody     string            `json:"request_body,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    string            `json:"response_body,omitempty"`
	IsTruncated     bool              `json:"truncated,omitempty"`
}

// SessionRequest asks the manager to open an isolated browser session.
type SessionRequest struct {
	TaskID   string `json:"task_id"`
	StartURL string `json:"start_url,omitempty"`
}

// Config controls the opt-in shared browser manager. The feature stays
// inactive unless IsEnabled is set explicitly or through IMTREX_SHARED_BROWSER=1.
type Config struct {
	IsEnabled        bool
	BinaryPath       string
	ProfileRoot      string
	TakeoverTimeout  time.Duration
	IdleTimeout      time.Duration
	IsCaptureEnabled bool
	RecordingCASPKI  string
	EgressPolicy     *sandbox.EgressPolicy
}

const (
	EnvEnabled         = "IMTREX_SHARED_BROWSER"
	EnvBinaryPath      = "IMTREX_CHROMIUM_PATH"
	EnvProfileRoot     = "IMTREX_BROWSER_PROFILE_ROOT"
	EnvTakeoverTimeout = "IMTREX_SHARED_BROWSER_LOCK_TIMEOUT"
	EnvIdleTimeout     = "IMTREX_SHARED_BROWSER_IDLE_TIMEOUT"
	EnvCaptureEnabled  = "IMTREX_SHARED_BROWSER_CAPTURE"
	EnvRecordingCASPKI = "IMTREX_RECORDING_CA_SPKI"
)

var (
	ErrDisabled            = errors.New("shared browser is disabled")
	ErrManagerShutdown     = errors.New("shared browser manager is shut down")
	ErrInvalidTaskID       = errors.New("invalid browser task id")
	ErrCaptureSPKIRequired = errors.New("shared browser capture requires a recording CA SPKI pin")
	ErrSessionNotFound     = errors.New("browser session not found")
	ErrTakeoverActive      = errors.New("browser session takeover is held by another operator")
	ErrTakeoverNotHeld     = errors.New("browser session takeover is not held by this operator")
	ErrOperatorRequired    = errors.New("operator is required")
	ErrActorRequired       = errors.New("actor is required")
	ErrNavigationBlocked   = errors.New("navigation blocked")
)
