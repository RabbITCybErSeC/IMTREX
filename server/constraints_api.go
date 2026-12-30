package server

import (
	"strconv"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// The manual CRUD endpoints of the overview's "constraint management" + resolution of the injection scope switches. Operating constraints (allow/deny) are written into
// the same task_constraints table as the agent-side set_constraints tool; this is a human adding/editing/deleting in the UI. A constraint is only
// prompt context -- a change does **not** notify the planner, and the next planning round picks it up from the database naturally (a product decision). Every change handler
// goes through beginTaskOperation/decInflight to avoid racing with task deletion (as with the goal/intent CRUD).

// The settings keys of the injection scope switches, both on by default (GetBool's second argument = true).
const (
	settingConstraintsInjectPlanner = "constraints_inject_planner"
	settingConstraintsInjectWorker  = "constraints_inject_worker"
)

// constraintInjectPlanner / constraintInjectWorker report whether the operating constraints are injected into the
// corresponding agent's system prompt (on by default). They are passed to the planner/worker as resolvers and read each round, so toggling one takes effect immediately.
func (s *Server) constraintInjectPlanner() bool {
	return s.m.pg.GetBool(settingConstraintsInjectPlanner, true)
}

func (s *Server) constraintInjectWorker() bool {
	return s.m.pg.GetBool(settingConstraintsInjectWorker, true)
}

// normalizeConstraintKind lowercases + validates the kind; "" on invalid.
func normalizeConstraintKind(k string) string {
	k = strings.TrimSpace(strings.ToLower(k))
	if k == "allow" || k == "deny" {
		return k
	}
	return ""
}

// constraintDTOs converts db rows to the frontend shape.
func constraintDTOs(in []db.Constraint) []ConstraintDTO {
	out := make([]ConstraintDTO, 0, len(in))
	for _, c := range in {
		out = append(out, ConstraintDTO{
			ID:     strconv.FormatInt(c.ID, 10),
			Kind:   c.Kind,
			Text:   c.Text,
			Origin: c.Origin,
			TS:     rfc3339(c.CreatedAt),
		})
	}
	return out
}
