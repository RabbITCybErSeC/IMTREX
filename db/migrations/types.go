package migrations

import "ganigeorgiev.com/pocketbase/pocketbase/core"

const (
	authenticatedUserRule = `@request.auth.id != "" && @request.auth.disabled_at = ""`
	defaultTextMax        = 1 << 20
	longTextMax           = 16 << 20
	defaultJSONMax        = 16 << 20
)

var directReadWriteCollections = map[string]struct{}{
	"companies":              {},
	"company_scope":          {},
	"assets":                 {},
	"task_categories":        {},
	"task_templates":         {},
	"task_constraints":       {},
	"task_intercept_rules":   {},
	"asset_intercept_rules":  {},
	"intercept_rules":        {},
	"agents":                 {},
	"agent_prompts":          {},
	"agent_visibility":       {},
	"agent_skill_visibility": {},
	"agent_triggers":         {},
	"llm_profiles":           {},
	"mcp_servers":            {},
	"notification_channels":  {},
	"chat_bridges":           {},
	"task_credentials":       {},
	"traffic_rewrite_rules":  {},
	"lessons":                {},
}

var directReadOnlyCollections = map[string]struct{}{
	"tasks":                        {},
	"explorations":                 {},
	"exploration_nodes":            {},
	"exploration_edges":            {},
	"exploration_anchors":          {},
	"activity":                     {},
	"main_sessions":                {},
	"conversations":                {},
	"conversation_activities":      {},
	"findings":                     {},
	"finding_retests":              {},
	"traffic_evidence_snapshots":   {},
	"finding_traffic_bindings":     {},
	"intercept_pending":            {},
	"target_pins":                  {},
	"tools":                        {},
	"proxy_pool":                   {},
	"traffic_tamper_hooks":         {},
	"traffic_tamper_hook_versions": {},
	"notification_events":          {},
	"notification_deliveries":      {},
	"llm_profile_health":           {},
	"llm_context":                  {},
	"llm_usage":                    {},
	"llm_records":                  {},
	"skill_usage":                  {},
	"tool_usage":                   {},
	"task_archives":                {},
	"task_asset_links":             {},
	"task_relations":               {},
	"task_llm_profiles":            {},
	"task_scope":                   {},
	"task_scope_egress":            {},
	"task_coverage":                {},
	"coverage_frontier":            {},
	"lesson_evidence":              {},
	"task_dreamer_settings":        {},
	"task_dreamer_batches":         {},
	"side_question_sessions":       {},
	"side_question_requests":       {},
	"chat_bridge_approvals":        {},
	"mcp_tools_cache":              {},
	"agent_prompt_vars":            {},
	"scheduler_state":              {},
	"server_logs":                  {},
}

type collectionSpec struct {
	name      string
	fields    []core.Field
	relations []relationSpec
	indexes   []indexSpec
}

type relationSpec struct {
	name          string
	target        string
	cascadeDelete bool
	multiple      bool
}

type indexSpec struct {
	name    string
	unique  bool
	columns string
	where   string
}

type collectionRules struct {
	list   *string
	view   *string
	create *string
	update *string
	delete *string
}
