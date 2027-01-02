package agent

import (
	"context"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/agentcore"
	"github.com/RabbITCybErSeC/IMTREX/sidequestion"
)

func attachSideCapture(ctx context.Context, opts *agentcore.Options) context.Context {
	ri := RunInfoFrom(ctx)
	p := sidequestion.Parent{TaskID: ri.TaskID, ExplorationID: ri.ExplorationID, IntentID: ri.IntentID}
	if strings.HasPrefix(ri.SessionID, "conv-") {
		p.ConversationID = strings.TrimPrefix(ri.SessionID, "conv-")
	}
	if p.ConversationID == "" && (p.TaskID == "" || p.ExplorationID == "") {
		return ctx
	}
	ctx, opts.Deps = sidequestion.Attach(ctx, p, opts.Deps, opts.Provider)
	return ctx
}
