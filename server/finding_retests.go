package server

import (
	"context"
	"encoding/json"
	"log"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the finding evidence snapshot, the retest state, the notes and the current task constraints linked to this retest session. It takes no parameters and can only read this session.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("this session is not linked to a retest record; start a retest from the finding detail page"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(*f.TaskID); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				return jsonResult(map[string]any{"retest": r, "current_constraints": constraints})
			}),
		wrTool("record_finding_retest_result", "Save the single conclusion of this retest session; the original finding's evidence and report are unchanged. When the session ends successfully with the conclusion fixed, the system automatically moves the finding's status to fixed; reproduced or fixed also upgrades an unverified, not-assessed or blocked finding to verified naming this retest ID; any other conclusion leaves those states unchanged. Evidence of what was actually checked must be provided, and when it cannot be confirmed, state what blocked it.",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":  strParam("a summary of this retest's conclusion"),
				"evidence": strParam("Markdown: the steps actually taken, the observations, the control comparison and the basis for the conclusion; when it cannot be confirmed, list what was checked and what blocked it"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return nil
	}
	existing, err := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		return err
	}
	if existing == nil {
		created, err := s.m.pg.CreateAgent(db.FindingRetestAgentKey, "Finding retest", "Started by hand from the finding detail page; it reads the original evidence and saves an independent retest conclusion.")
		if err != nil {
			return err
		}
		if err := s.m.pg.SeedPromptIfEmpty(created.ID, agent.RetesterDefaultPrompt); err != nil {
			return err
		}
	}
	return s.m.pg.SetSetting(flag, "true")
}

func (s *Server) finishRetest(id string, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %s] finish: %v", id, err)
	}
}
