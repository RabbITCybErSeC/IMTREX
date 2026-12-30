package server

import (
	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// ---------- P3 agent triggers (custom agents only) ----------

type triggerReq = api.AgentTriggerRequest

// validateTrigger enforces the shared trigger rules for create/update:
// at least one condition, and on_tool_call requires a non-empty tool set.
func validateTrigger(req *triggerReq) string {
	if req.IntervalSec == 0 && !req.OnFinding && !req.OnGoalMet && !req.OnTaskTimeout && !req.OnToolCall && !req.OnTaskCreate {
		return "select at least one trigger condition (scheduled / a finding / a goal achieved / a task timeout / a tool call / a task created)"
	}
	if req.OnToolCall && len(req.ToolNames) == 0 {
		return "a tool call trigger needs at least one tool selected"
	}
	return ""
}

// triggerMessage builds the user message for an agent trigger run: the
// operator-authored instruction stays outside the untrusted-data envelope and
// any trigger payload (agent/target-derived) is framed inside one with a fresh
// nonce. Used by trigger dispatch so scheduled/custom-agent runs share the same
// prompt-injection boundary as the built-in agents.
func triggerMessage(operatorMessage, label, payload string) string {
	if payload == "" {
		return operatorMessage
	}
	framed := agent.WrapUntrustedData("trigger:"+label, payload)
	if operatorMessage == "" {
		return framed
	}
	return operatorMessage + "\n\n" + framed
}
