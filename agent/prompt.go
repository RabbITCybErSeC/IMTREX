package agent

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"text/template"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/egress"
)

// PromptOverride, if set, returns the stored system-prompt template for an agent
// key and whether one exists. The server wires it to the PG agent_prompts table.
// When nil or no override exists, agents use their built-in default prompt — so
// behavior is identical until a user edits a prompt in the UI.
var PromptOverride func(agentKey string) (string, bool)

// Prompt-variable structs — fields mirror each agent's catalog (docs §5a) so a
// user template referencing a catalog variable renders; referencing anything else
// fails template execution and falls back to the built-in default.
type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

// nowStr is the server-local wall-clock string exposed as the universal {{.Now}}
// prompt variable. renderSystem runs on every agent turn/round, so this is fresh
// each run — a prompt can subtract it from a fixed start stamp to reason about
// elapsed time (e.g. a timed benchmark's "last N hours" window).
func nowStr() string { return time.Now().Format("2006-01-02 15:04:05 MST") }

const workerFactEvidenceGuidance = "\n\n**Fact evidence provenance**: when calling record_fact, set source (tool_output / traffic / inference / operator). For source=tool_output, evidence must quote only lines copied verbatim from the recorded tool output (one per line, non-blank, trimmed, at most 20 lines; a line under 12 characters must match a whole output line); put the command in detail, not evidence. The system rejects echoed output (any evidence line that also appeared in a tool call input) as unverified, and unverified facts cannot satisfy prove_goal."

// renderSystem returns the rendered system-prompt BODY (section [A]) for agentKey.
// Precedence: the DB-stored template (if any) over the built-in default template
// (def). BOTH are Go templates now — the built-in default is seeded into the DB
// verbatim, so the two paths render identically until a user edits the prompt.
// Rendering always runs (def used to be pre-substituted plain text; it is now a
// {{.Var}} template like the DB one). On any render error we fall back to the
// default template, then to the raw default string — an agent never starts with a
// half-rendered prompt. Callers append the code-owned tail (trafficTool / the intermediate artifact
// output rule) AFTER this, so those can't be edited away via the DB body.
func renderSystem(agentKey, def string, vars any) string {
	tmpl := def
	if PromptOverride != nil {
		if t, ok := PromptOverride(agentKey); ok && t != "" {
			tmpl = t
		}
	}
	if out, err := renderTmpl(tmpl, vars); err == nil {
		return withPromptGuidance(agentKey, out)
	}
	// DB template broke (e.g. references an out-of-catalog var) → code default.
	if out, err := renderTmpl(def, vars); err == nil {
		return withPromptGuidance(agentKey, out)
	}
	return withPromptGuidance(agentKey, def)
}

func withPromptGuidance(agentKey, body string) string {
	if agentKey == "worker" {
		body += workerFactEvidenceGuidance
	}
	return body + lowAndSlowGuidance()
}

func lowAndSlowGuidance() string {
	profile := egress.ActiveProfile()
	if profile.Name == egress.ProfileOff || (profile.PerHostRPS <= 0 && profile.PerHostInflight <= 0 && profile.GlobalInflight <= 0) {
		return ""
	}
	rps := profile.PerHostRPS
	if rps <= 0 {
		rps = 1
	}
	rate := int(math.Round(rps))
	if rate < 1 {
		rate = 1
	}
	delayMs := int(math.Ceil(1000 / rps))
	if delayMs < 1 {
		delayMs = 1
	}
	delaySeconds := int(math.Ceil(1 / rps))
	if delaySeconds < 1 {
		delaySeconds = 1
	}
	inflight := profile.PerHostInflight
	if inflight <= 0 {
		inflight = 1
	}
	global := "unlimited"
	if profile.GlobalInflight > 0 {
		global = strconv.Itoa(profile.GlobalInflight)
	}
	return fmt.Sprintf(
		"\n\n**Target noise (%s)**: the egress governor paces target traffic automatically (per-host %g req/s, +/-%d%% jitter, per-host in-flight %d, global in-flight %s). Keep scanners low-and-slow with matching flags: nmap --max-rate %d --scan-delay %dms --max-parallelism %d; nuclei -rl %d -bulk-size %d -concurrency %d; httpx -rl %d -threads %d; katana -rl %d -c %d; ffuf -rate %d -t %d; dalfox --delay %dms --workers %d; sqlmap --delay=%d --threads=%d. If a WAF/JS bot checkpoint appears (403/429/503 with challenge markers), stop retrying and switch to browser tooling instead.",
		profile.Name, rps, profile.JitterPercent, inflight, global,
		rate, delayMs, inflight,
		rate, inflight, inflight,
		rate, inflight,
		rate, inflight,
		rate, inflight,
		delayMs, inflight,
		delaySeconds, inflight,
	)
}

func renderTmpl(tmpl string, vars any) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
