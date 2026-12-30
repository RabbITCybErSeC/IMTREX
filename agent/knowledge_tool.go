package agent

import (
	"context"
	"encoding/json"
	"strings"

	acperm "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/knowledge"
)

func NewKnowledgeLookupTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "knowledge_lookup",
		Description: "Read-only offline lookup in the embedded pentest knowledge pack (MITRE ATT&CK Enterprise, OWASP WSTG v4.2, CWE). " +
			"Pass an exact ID such as T1190, WSTG-INPV-05, or CWE-89 for an immediate exact match, or keywords such as \"SQL injection\" or SSRF for deterministic search. " +
			"Returns id, source, title, capped summary, canonical URL, and source provenance for citing findings.",
		Schema: obj(map[string]any{
			"query":  str("Exact knowledge ID (T1190, WSTG-INPV-05, CWE-89) or keyword query (SQL injection, SSRF)."),
			"source": str("Optional source filter: attack (MITRE ATT&CK), wstg (OWASP WSTG), or cwe."),
			"limit":  intp("Optional maximum keyword results (default 5, capped at 10)."),
		}, "query"),
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var options knowledge.SearchOptions
			if err := json.Unmarshal(input, &options); err != nil {
				return actool.Errorf("knowledge_lookup: invalid input: " + err.Error()), nil
			}
			options.Query = strings.TrimSpace(options.Query)
			if options.Query == "" {
				return actool.Errorf("knowledge_lookup: query is required"), nil
			}
			result := knowledge.Lookup(options.Query, options.Source, options.Limit)
			encoded, err := json.Marshal(result)
			if err != nil {
				return actool.Errorf("knowledge_lookup: encode result: " + err.Error()), nil
			}
			return actool.Text(string(encoded)), nil
		},
	})
}
