package agent

import (
	"context"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**Finding traffic evidence (optional)**: when calling report_finding to report a finding, if you have HTTP requests/responses you have reviewed and confirmed support the conclusion, bind their real IDs with traffic_refs in reproduction order; the domain and time only narrow candidates and do not imply a link. For a non-HTTP finding such as TCP, or when nothing was captured or no exact match exists, omit it or pass [], keep other verifiable evidence such as command output and logs in evidence, and state why nothing was bound. Do not guess IDs and do not re-probe just to produce a capture.\n\n**Machine verification (S1)**: a finding becomes verified only when its POE level is at least 3, a bound live traffic reference matches the finding's linked asset host, and every evidence quote of at least 8 runes appears verbatim in the bound response body (single-layer gzip/deflate is decoded automatically; brotli/zstd stays not assessed). CORS findings additionally require an RFC 6454 serialized Origin and a matching Access-Control-Allow-Origin without wildcard credentials."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
