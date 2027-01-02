// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	Coverage    *db.CoverageSummary
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration test report - %s\n\n", nz(in.Title, "Untitled task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	renderCoverageSection(&b, in.Coverage)

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No findings were confirmed in this run._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return b.String()
}

func renderCoverageSection(b *strings.Builder, summary *db.CoverageSummary) {
	if summary == nil {
		return
	}
	fmt.Fprintf(b, "## Coverage Ledger\n\n")
	fmt.Fprintf(b, "- **Task mode**: %s\n", nz(summary.TaskMode, db.TaskModeGoal))
	completion := "incomplete"
	if summary.CoverageComplete {
		completion = "complete"
	}
	fmt.Fprintf(b, "- **Completeness**: %.1f%% (coverage frontier %s)\n", summary.CompletenessPct, completion)
	fmt.Fprintf(b, "- **Ledger entries**: %d total (examined %d, ruled_out %d, open %d, vulnerable %d, waived %d, out_of_scope %d)\n",
		summary.Total, summary.Examined, summary.RuledOut, summary.Open, summary.Vulnerable, summary.Waived, summary.OutOfScope)
	if len(summary.UnexaminedClasses) > 0 {
		fmt.Fprintf(b, "- **Unexamined risk classes**: %s\n", strings.Join(summary.UnexaminedClasses, ", "))
	} else {
		fmt.Fprintf(b, "- **Unexamined risk classes**: none\n")
	}
	if summary.FrontierTotal > 0 {
		fmt.Fprintf(b, "- **Coverage frontier**: %d cells (open %d, in_progress %d, verified %d, vulnerable %d, out_of_scope %d, waived %d)\n",
			summary.FrontierTotal, summary.FrontierOpen, summary.FrontierInProgress, summary.FrontierVerified,
			summary.FrontierVulnerable, summary.FrontierOutOfScope, summary.FrontierWaived)
	}
	if len(summary.Gaps) > 0 {
		fmt.Fprintf(b, "\n### Coverage gaps (%d)\n\n", len(summary.Gaps))
		for _, gap := range summary.Gaps {
			asset := ""
			if gap.AssetID != nil && *gap.AssetID != "" {
				asset = fmt.Sprintf(" asset #%s", *gap.AssetID)
			}
			if notes := strings.TrimSpace(gap.Notes); notes != "" {
				fmt.Fprintf(b, "- **%s** / %s (%s)%s: %s\n", gap.Surface, gap.RiskClass, gap.Status, asset, notes)
			} else {
				fmt.Fprintf(b, "- **%s** / %s (%s)%s\n", gap.Surface, gap.RiskClass, gap.Status, asset)
			}
		}
	}
	b.WriteString("\n")
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
