package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/agentcore"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/harness"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

// maxBlockReasonRunes caps a deny/block reason shown back to the model. The
// full reason is kept by the guard's own audit/log path.
const maxBlockReasonRunes = 4000

// SessionConfig is the single input to NewAgentSession.
type SessionConfig struct {
	AgentKey string
	Options  agentcore.Options
}

// NewAgentSession is the one centralized session constructor. Every agent
// (worker, planner, mainagent, chat, goals) builds through it so fail-closed
// defaults cannot drift: nil tools never fall back to unconfined SDK defaults,
// background shell tools are disabled when they should not run, and the
// untrusted tool-output boundary is on unless explicitly opted out.
func NewAgentSession(cfg SessionConfig) *agentcore.Session {
	return agentcore.NewSession(prepareSessionOptions(cfg))
}

func prepareSessionOptions(cfg SessionConfig) agentcore.Options {
	options := cfg.Options
	// agentcore.NewSession treats nil tools as "install DefaultTools" (Bash and
	// file access). An explicit empty slice preserves the caller's intent.
	if options.Tools == nil {
		options.Tools = []actool.CoreTool{}
	}
	if !allowBackgroundShellTools(options.Tools) {
		options.DisableBackgroundTasks = true
	}
	if untrustedBoundaryEnabled() {
		options.Tools = wrapUntrustedToolOutputs(options.Tools)
	}
	if options.Hooks != nil {
		options.Hooks = cappedHookRunner{inner: options.Hooks}
	}
	return options
}

// allowBackgroundShellTools reports whether background shell tools may be
// injected for this session. Sandbox-required deployments disable them
// entirely; otherwise they are only useful when the agent actually has Bash or
// an interactive shell_* tool.
func allowBackgroundShellTools(tools []actool.CoreTool) bool {
	if sandboxRequired() {
		return false
	}
	for _, coreTool := range tools {
		name := coreTool.Name()
		if name == "Bash" || strings.HasPrefix(name, "shell_") {
			return true
		}
	}
	return false
}

func sandboxRequired() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("IMTREX_SANDBOX")), "required")
}

// untrustedBoundaryEnabled defaults on. Only an explicit false-like value
// disables the tool-output framing.
func untrustedBoundaryEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("IMTREX_UNTRUSTED_BOUNDARY"))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}

func wrapUntrustedToolOutputs(tools []actool.CoreTool) []actool.CoreTool {
	wrapped := make([]actool.CoreTool, len(tools))
	for i, coreTool := range tools {
		wrapped[i] = untrustedToolOutput{CoreTool: coreTool}
	}
	return wrapped
}

// untrustedToolOutput frames each text block a tool returns. Tool output is
// target- or agent-derived and may contain prompt injection.
type untrustedToolOutput struct {
	actool.CoreTool
}

func (t untrustedToolOutput) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	result, err := t.CoreTool.Call(ctx, input, tc)
	if err != nil {
		return result, err
	}
	for i, block := range result.Content {
		if block.Type == llm.BlockText && block.Text != "" {
			result.Content[i].Text = WrapUntrustedData("tool-output:"+t.Name(), block.Text)
		}
	}
	return result, nil
}

// AcceptsRawInput forwards the optional raw-input capability of the wrapped tool.
func (t untrustedToolOutput) AcceptsRawInput() bool {
	raw, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && raw.AcceptsRawInput()
}

// cappedHookRunner truncates the block message returned to the model while the
// guard keeps the full reason in its audit log.
type cappedHookRunner struct {
	inner harness.HookRunner
}

func (h cappedHookRunner) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	blocked, message, updated := h.inner.PreToolUse(ctx, name, input)
	if blocked {
		message = capBlockReason(message)
	}
	return blocked, message, updated
}

func (h cappedHookRunner) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	h.inner.PostToolUse(ctx, name, input, result, isErr)
}

func (h cappedHookRunner) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	prevent, errors, message := h.inner.Stop(ctx, messages)
	return prevent, errors, capBlockReason(message)
}

func capBlockReason(reason string) string {
	runes := []rune(reason)
	if len(runes) <= maxBlockReasonRunes {
		return reason
	}
	return string(runes[:maxBlockReasonRunes]) + " ... (reason truncated; the full reason is in the platform audit log)"
}
