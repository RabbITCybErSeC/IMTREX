package hookvm

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"strings"
	"time"
)

const (
	MaxSteps          = 100_000
	MaxHookDuration   = 25 * time.Millisecond
	MaxPhaseDuration  = 100 * time.Millisecond
	MaxMemoryBytes    = 4 << 20
	MaxStringBytes    = 1 << 20
	MaxBodyBytes      = 1 << 20
	MaxSourceBytes    = 256 << 10
	MaxRecursionDepth = 32
	MaxTraceEntries   = 2048

	PhaseRequest  = "request"
	PhaseResponse = "response"

	EnvTrafficHooks = "IMTREX_TRAFFIC_HOOKS"
	LegacyHooksEnv  = "IMTREX_TAMPER_HOOKS_ENABLED"
)

// HookSpec is the operator-authored hook definition stored by the database and
// compiled by the constrained Go-subset virtual machine.
type HookSpec struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Phase       string `json:"phase"`
	Source      string `json:"source"`
	Enabled     bool   `json:"enabled,omitempty"`
	Version     int    `json:"version,omitempty"`
}

// HookContext is the request/response exchange passed into and returned from a
// tampering hook. Hooks operate on string bodies and flat header maps so the
// constrained evaluator never needs pointers or unsafe memory access.
type HookContext struct {
	Phase    string       `json:"phase"`
	Request  HookRequest  `json:"request"`
	Response HookResponse `json:"response"`
}

// HookLimits bounds one hook execution. Zero values are replaced with the
// package defaults by DefaultLimits.
type HookLimits struct {
	MaxSteps          int           `json:"max_steps,omitempty"`
	MaxHookDuration   time.Duration `json:"-"`
	MaxPhaseDuration  time.Duration `json:"-"`
	MaxMemoryBytes    int64         `json:"max_memory_bytes,omitempty"`
	MaxStringBytes    int64         `json:"max_string_bytes,omitempty"`
	MaxRecursionDepth int           `json:"max_recursion_depth,omitempty"`
}

// CompileError reports a rejected source file with its parser position.
type CompileError struct {
	Message string `json:"error"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
}

func (compileErr *CompileError) Error() string {
	if compileErr == nil {
		return ""
	}
	if compileErr.Line > 0 {
		if compileErr.Column > 0 {
			return fmt.Sprintf("line %d:%d: %s", compileErr.Line, compileErr.Column, compileErr.Message)
		}
		return fmt.Sprintf("line %d: %s", compileErr.Line, compileErr.Message)
	}
	return compileErr.Message
}

// HookRequest is the mutable request view exposed to a hook.
type HookRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Host    string            `json:"host,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// HookResponse is the mutable response view exposed to a hook.
type HookResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// TraceEntry is one executed source line in an execution trace.
type TraceEntry struct {
	Line      int    `json:"line"`
	Statement string `json:"statement"`
	Steps     int    `json:"steps,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// ExecTrace reports bounded execution accounting and the per-line trace.
type ExecTrace struct {
	Entries     []TraceEntry  `json:"entries,omitempty"`
	Steps       int           `json:"steps"`
	MemoryBytes int64         `json:"memory_bytes"`
	Duration    time.Duration `json:"-"`
	Truncated   bool          `json:"truncated,omitempty"`
}

// CompiledHook is an immutable parsed, validated, and prepared hook program.
type CompiledHook struct {
	Spec        HookSpec
	limits      HookLimits
	file        *ast.File
	fileSet     *token.FileSet
	functions   map[string]*ast.FuncDecl
	entry       *ast.FuncDecl
	sourceLines []string
}

var (
	ErrStepLimit      = fmt.Errorf("hook step limit exceeded")
	ErrTimeout        = fmt.Errorf("hook time limit exceeded")
	ErrMemoryLimit    = fmt.Errorf("hook memory limit exceeded")
	ErrStringLimit    = fmt.Errorf("hook string size limit exceeded")
	ErrRecursionLimit = fmt.Errorf("hook recursion depth exceeded")
	ErrRuntime        = fmt.Errorf("hook runtime error")
)

// DefaultLimits returns the hard execution bounds from the traffic spec.
func DefaultLimits() HookLimits {
	return HookLimits{
		MaxSteps:          MaxSteps,
		MaxHookDuration:   MaxHookDuration,
		MaxPhaseDuration:  MaxPhaseDuration,
		MaxMemoryBytes:    MaxMemoryBytes,
		MaxStringBytes:    MaxStringBytes,
		MaxRecursionDepth: MaxRecursionDepth,
	}
}

// Enabled reports whether live tampering hooks are opted in. It defaults off;
// IMTREX_TRAFFIC_HOOKS=1 is the primary switch and the older spec spelling is
// accepted so deployments do not silently lose their opt-in on upgrade.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(EnvTrafficHooks)) == "1" ||
		strings.TrimSpace(os.Getenv(LegacyHooksEnv)) == "1"
}

// NormalizeHookPhase validates and lower-cases a hook phase.
func NormalizeHookPhase(raw string) (string, error) {
	phase := strings.ToLower(strings.TrimSpace(raw))
	if phase == PhaseRequest || phase == PhaseResponse {
		return phase, nil
	}
	return "", fmt.Errorf("hook phase must be request or response")
}

// NormalizeHookSpec trims display metadata and the phase without altering the
// hook source line layout.
func NormalizeHookSpec(spec HookSpec) HookSpec {
	spec.Name = strings.TrimSpace(spec.Name)
	spec.Description = strings.TrimSpace(spec.Description)
	spec.Phase = strings.ToLower(strings.TrimSpace(spec.Phase))
	return spec
}

// ValidateHookSpec validates the operator-facing metadata and source bounds
// before the source is compiled or persisted.
func ValidateHookSpec(spec HookSpec) error {
	if spec.Name == "" {
		return fmt.Errorf("hook name is required")
	}
	if len(spec.Name) > 200 {
		return fmt.Errorf("hook name is too long")
	}
	if _, err := NormalizeHookPhase(spec.Phase); err != nil {
		return err
	}
	if strings.TrimSpace(spec.Source) == "" {
		return fmt.Errorf("hook source is required")
	}
	if len(spec.Source) > MaxSourceBytes {
		return fmt.Errorf("hook source exceeds %d bytes", MaxSourceBytes)
	}
	return nil
}
