package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/RabbITCybErSeC/IMTREX/db"
	acperm "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

var coverageStatuses = []string{
	db.CoverageStatusExamined,
	db.CoverageStatusRuledOut,
	db.CoverageStatusOpen,
	db.CoverageStatusVulnerable,
	db.CoverageStatusWaived,
	db.CoverageStatusOutOfScope,
}

type coverageToolItem struct {
	AssetID   json.RawMessage `json:"asset_id"`
	Surface   string          `json:"surface"`
	RiskClass string          `json:"risk_class"`
	Status    string          `json:"status"`
	Notes     string          `json:"notes"`
}

// recordCoverage is the worker's Coverage Ledger write tool. It records
// surface x risk class statuses and advances matching Coverage Mode frontier cells.
func (t *ToolSet) recordCoverage() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "record_coverage",
		Description: "Record Coverage Ledger entries for the surfaces and risk classes you assessed: status is examined (tested, no issue found), ruled_out (tested and ruled out), open (still untested gap), vulnerable (confirmed issue), waived, or out_of_scope. " +
			"Use one entry per surface x risk_class (batch several in entries when useful), pass the asset_id and a concise surface label when known, and put specifics in notes. " +
			"In Coverage Mode this also advances matching coverage frontier cells: examined/ruled_out -> verified, vulnerable -> vulnerable, waived -> waived, out_of_scope -> out_of_scope, so open cells no longer gate task completion.",
		Schema: obj(map[string]any{
			"entries": map[string]any{
				"type":        "array",
				"description": "[prefer this when logging several surfaces or risk classes] Coverage Ledger entries; each entry has asset_id (optional), surface, risk_class, status, and notes.",
				"items": obj(map[string]any{
					"asset_id":   idp("optional asset id for the assessed surface"),
					"surface":    map[string]any{"type": "string", "pattern": `^[^\r\n]+$`, "description": "the assessed surface (host, URL, endpoint, service, or logical surface)"},
					"risk_class": map[string]any{"type": "string", "pattern": `^[^\r\n]+$`, "description": "the risk class assessed (for example injection, authentication, authorization, ssrf)"},
					"status": map[string]any{
						"type":        "string",
						"enum":        coverageStatuses,
						"description": "examined / ruled_out / open / vulnerable / waived / out_of_scope",
					},
					"notes": str("concise evidence or reason for this status"),
				}, "surface", "risk_class", "status"),
			},
			"asset_id":   idp("optional asset id for the assessed surface (single-entry form)"),
			"surface":    map[string]any{"type": "string", "pattern": `^[^\r\n]+$`, "description": "the assessed surface (host, URL, endpoint, service, or logical surface; single-entry form)"},
			"risk_class": map[string]any{"type": "string", "pattern": `^[^\r\n]+$`, "description": "the risk class assessed (single-entry form)"},
			"status": map[string]any{
				"type":        "string",
				"enum":        coverageStatuses,
				"description": "examined / ruled_out / open / vulnerable / waived / out_of_scope",
			},
			"notes": str("concise evidence or reason for this status (single-entry form)"),
		}),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("record_coverage needs task context (the exploration graph): this agent is not running inside a task"), nil
			}
			taskID := t.taskID
			if taskID == "" {
				taskID, _ = t.ts.TaskID()
			}
			if taskID == "" {
				return actool.Errorf("record_coverage needs task context: no task is bound to this exploration"), nil
			}
			var arguments struct {
				Entries []coverageToolItem `json:"entries"`
				coverageToolItem
			}
			if err := json.Unmarshal(input, &arguments); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			batch := len(arguments.Entries) > 0
			items := arguments.Entries
			if !batch {
				items = []coverageToolItem{arguments.coverageToolItem}
			}
			entries := make([]db.CoverageEntry, 0, len(items))
			ids := make([]string, len(items))
			errorsByItem := map[string]string{}
			for index, item := range items {
				var assetID *string
				if id := pid(item.AssetID); id != "" {
					assetID = &id
				}
				entry, err := t.ts.RecordCoverageEntry(db.CoverageEntryInput{
					TaskID:    taskID,
					AssetID:   assetID,
					Surface:   item.Surface,
					RiskClass: item.RiskClass,
					Status:    item.Status,
					Notes:     item.Notes,
					UpdatedBy: t.worker,
				})
				if err != nil {
					errorsByItem[strconv.Itoa(index)] = err.Error()
					continue
				}
				entries = append(entries, *entry)
				ids[index] = entry.ID
			}
			if !batch {
				if message, failed := errorsByItem["0"]; failed {
					return actool.Errorf(message), nil
				}
				return jsonResult(entries[0])
			}
			out := map[string]any{"ids": ids, "entries": entries}
			if len(errorsByItem) > 0 {
				out["errors"] = errorsByItem
			}
			return jsonResult(out)
		},
	})
}

// RecordCoverageTool exposes record_coverage for tests and host wiring.
func (t *ToolSet) RecordCoverageTool() actool.CoreTool { return t.recordCoverage() }

// ensureCoverageFrontier materializes missing cells before planning or worker
// execution when the task is in coverage mode. Goal mode is a no-op.
func (t *ToolSet) ensureCoverageFrontier() {
	if t.ts == nil || t.taskID == "" {
		return
	}
	_, _ = t.ts.EnsureCoverageFrontier(t.taskID)
}

func (t *ToolSet) coverageCompletionBlockReason() (string, error) {
	if t.ts == nil || t.taskID == "" {
		return "", nil
	}
	summary, err := t.ts.CoverageSummary(t.taskID)
	if err != nil || summary == nil {
		return "", err
	}
	if summary.TaskMode != db.TaskModeCoverage {
		return "", nil
	}
	blocking := summary.FrontierOpen + summary.FrontierInProgress
	if blocking == 0 {
		return "", nil
	}
	return fmt.Sprintf(
		"coverage mode: %d coverage frontier cell(s) are still open or in progress (%d of %d cells complete); mark every cell verified, vulnerable, out_of_scope, or waived before completing the task",
		blocking, summary.FrontierTotal-blocking, summary.FrontierTotal), nil
}

func (t *ToolSet) coverageLedgerOverview() map[string]any {
	if t.ts == nil || t.taskID == "" {
		return nil
	}
	summary, err := t.ts.CoverageSummary(t.taskID)
	if err != nil || summary == nil {
		return nil
	}
	out := map[string]any{
		"task_mode":             summary.TaskMode,
		"ledger_total":          summary.Total,
		"ledger_examined":       summary.Examined,
		"ledger_ruled_out":      summary.RuledOut,
		"ledger_open":           summary.Open,
		"ledger_vulnerable":     summary.Vulnerable,
		"ledger_waived":         summary.Waived,
		"ledger_out_of_scope":   summary.OutOfScope,
		"gaps":                  summary.Gaps,
		"unexamined_classes":    summary.UnexaminedClasses,
		"completeness_pct":      summary.CompletenessPct,
		"frontier_total":        summary.FrontierTotal,
		"frontier_open":         summary.FrontierOpen,
		"frontier_in_progress":  summary.FrontierInProgress,
		"frontier_verified":     summary.FrontierVerified,
		"frontier_vulnerable":   summary.FrontierVulnerable,
		"frontier_out_of_scope": summary.FrontierOutOfScope,
		"frontier_waived":       summary.FrontierWaived,
		"coverage_complete":     summary.CoverageComplete,
	}
	if t.as != nil {
		if rows, err := t.as.ListTaskScopeWithSourcesDetailed(t.taskID); err == nil && len(rows) > 0 {
			out["scope"] = t.scopeOverview(rows)
		}
	}
	return out
}

func (t *ToolSet) scopeOverview(rows []db.TaskScope) []map[string]any {
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		entry := map[string]any{
			"kind": row.Kind, "source": row.Source,
			"approved_by_operator": row.ApprovedByOperator, "expanded": row.Expanded,
		}
		switch {
		case row.Domain != "":
			entry["value"] = row.Domain
		case row.Net != "":
			entry["value"] = row.Net
		case row.Value != "":
			entry["value"] = row.Value
		case row.CompanyID != nil:
			entry["company_id"] = *row.CompanyID
		}
		if row.Kind == "company" && row.CompanyID != nil && t.as != nil {
			if rules, err := t.as.Companies().GetScope(*row.CompanyID); err == nil {
				companyScope := make([]map[string]any, 0, len(rules))
				keywords := []string{}
				for _, rule := range rules {
					value := rule.Raw
					if value == "" {
						value = rule.Value
					}
					if value == "" {
						if rule.Domain != "" {
							value = rule.Domain
						} else {
							value = rule.Net
						}
					}
					companyScope = append(companyScope, map[string]any{"kind": rule.Kind, "value": value})
					if rule.Kind == "keyword" && value != "" {
						keywords = append(keywords, value)
					}
				}
				entry["company_scope"] = companyScope
				entry["company_keywords"] = keywords
			}
		}
		out = append(out, entry)
	}
	return out
}
