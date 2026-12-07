package server

import (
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
