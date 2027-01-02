package db

import (
	"slices"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/dbutils"
)

var expectedCollections = []string{
	"users",
	"settings",
	"companies",
	"company_scope",
	"assets",
	"explorations",
	"exploration_nodes",
	"exploration_edges",
	"exploration_anchors",
	"task_constraints",
	"activity",
	"main_sessions",
	"llm_profiles",
	"llm_profile_health",
	"task_categories",
	"tasks",
	"task_archives",
	"task_templates",
	"task_relations",
	"task_asset_links",
	"task_llm_profiles",
	"task_scope",
	"task_scope_egress",
	"task_credentials",
	"agents",
	"agent_prompts",
	"agent_prompt_vars",
	"mcp_servers",
	"mcp_tools_cache",
	"agent_visibility",
	"agent_skill_visibility",
	"skill_usage",
	"tool_usage",
	"tools",
	"conversations",
	"conversation_activities",
	"agent_triggers",
	"scheduler_state",
	"intercept_rules",
	"intercept_pending",
	"asset_intercept_rules",
	"task_intercept_rules",
	"findings",
	"finding_retests",
	"traffic_evidence_snapshots",
	"finding_traffic_bindings",
	"server_logs",
	"side_question_sessions",
	"side_question_requests",
	"notification_channels",
	"notification_events",
	"notification_deliveries",
	"target_pins",
	"chat_bridges",
	"chat_bridge_approvals",
	"llm_context",
	"task_coverage",
	"coverage_frontier",
	"proxy_pool",
	"traffic_rewrite_rules",
	"lessons",
	"lesson_evidence",
	"task_dreamer_settings",
	"task_dreamer_batches",
	"traffic_tamper_hooks",
	"traffic_tamper_hook_versions",
	"llm_usage",
	"llm_records",
}

var hiddenSecretFields = map[string][]string{
	"settings":                     {"value"},
	"llm_profiles":                 {"api_key", "proxy", "custom_headers_enc"},
	"mcp_servers":                  {"env"},
	"notification_channels":        {"config"},
	"tools":                        {"exec"},
	"task_credentials":             {"password_enc"},
	"chat_bridges":                 {"bot_token_enc"},
	"proxy_pool":                   {"address_enc", "address_hmac"},
	"traffic_rewrite_rules":        {"matchers_enc", "actions_enc"},
	"traffic_tamper_hooks":         {"source_enc"},
	"traffic_tamper_hook_versions": {"source_enc"},
	"finding_retests":              {"snapshot"},
}

func TestMigrations(t *testing.T) {
	store := OpenTest(t)

	collections, err := store.FindAllCollections()
	if err != nil {
		t.Fatalf("find collections: %v", err)
	}
	byName := make(map[string]*core.Collection, len(collections))
	for _, collection := range collections {
		if collection.System {
			continue
		}
		byName[collection.Name] = collection
	}
	if len(byName) != 68 {
		t.Fatalf("non-system collection count = %d, want 68", len(byName))
	}
	for _, name := range expectedCollections {
		if byName[name] == nil {
			t.Fatalf("missing collection %s", name)
		}
	}

	for collectionName, fields := range hiddenSecretFields {
		collection := byName[collectionName]
		for _, fieldName := range fields {
			field := collection.Fields.GetByName(fieldName)
			if field == nil {
				t.Fatalf("%s.%s missing", collectionName, fieldName)
			}
			if !field.GetHidden() {
				t.Fatalf("%s.%s is not Hidden", collectionName, fieldName)
			}
		}
	}

	for _, name := range []string{"activity", "conversation_activities", "exploration_nodes", "tasks", "findings", "server_logs", "notification_events", "side_question_requests", "llm_context", "skill_usage", "tool_usage"} {
		if byName[name].Fields.GetByName("seq") == nil {
			t.Fatalf("%s.seq missing", name)
		}
	}
	for _, name := range []string{"assets", "company_scope", "task_scope", "task_scope_egress"} {
		for _, field := range []string{"ip_family", "net_start", "net_end"} {
			if byName[name].Fields.GetByName(field) == nil {
				t.Fatalf("%s.%s missing", name, field)
			}
		}
	}
	if byName["exploration_nodes"].Fields.GetByName("cold_since_round") == nil {
		t.Fatal("exploration_nodes.cold_since_round missing")
	}
	for _, field := range []string{"port", "status_code", "content_length"} {
		if byName["assets"].Fields.GetByName(field) == nil {
			t.Fatalf("assets.%s missing", field)
		}
	}

	var hasAppNameIndex, hasAppBundleIndex bool
	for _, raw := range byName["assets"].Indexes {
		index := dbutils.ParseIndex(raw)
		if !index.Unique || len(index.Columns) != 1 {
			continue
		}
		switch index.Columns[0].Name {
		case "app_name":
			if strings.Contains(index.Where, "bundle_id = ''") && strings.Contains(index.Where, "type = 'app'") {
				hasAppNameIndex = true
			}
		case "bundle_id":
			if strings.Contains(index.Where, "bundle_id != ''") {
				hasAppBundleIndex = true
			}
		}
	}
	if !hasAppNameIndex || !hasAppBundleIndex {
		t.Fatalf("assets app unique indexes missing: app_name=%v bundle=%v indexes=%v", hasAppNameIndex, hasAppBundleIndex, byName["assets"].Indexes)
	}

	naturalKeyCollections := []string{
		"settings", "tools", "scheduler_state", "llm_profile_health",
		"traffic_evidence_snapshots", "side_question_sessions", "side_question_requests",
		"task_dreamer_settings", "exploration_edges", "exploration_anchors",
		"main_sessions", "task_relations", "task_asset_links", "task_llm_profiles",
		"agent_visibility", "agent_skill_visibility",
	}
	for _, name := range naturalKeyCollections {
		collection := byName[name]
		hasNaturalUnique := false
		for _, raw := range collection.Indexes {
			index := dbutils.ParseIndex(raw)
			if !index.Unique {
				continue
			}
			if len(index.Columns) == 1 && index.Columns[0].Name == "id" {
				continue
			}
			hasNaturalUnique = true
			break
		}
		if !hasNaturalUnique {
			t.Fatalf("%s missing natural-key unique index: %v", name, collection.Indexes)
		}
	}

	for _, collection := range byName {
		for _, raw := range collection.Indexes {
			index := dbutils.ParseIndex(raw)
			upper := strings.ToUpper(index.Where)
			if strings.Contains(upper, " IS NULL") || strings.Contains(upper, " IS NOT NULL") {
				t.Fatalf("%s index %s uses NULL predicate: %s", collection.Name, index.IndexName, index.Where)
			}
		}
	}

	var sequenceValue int
	if err := store.NonconcurrentDB().NewQuery("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '_imtrex_sequences'").Row(&sequenceValue); err != nil {
		t.Fatalf("query sequence table: %v", err)
	}
	if sequenceValue != 1 {
		t.Fatal("_imtrex_sequences table missing")
	}

	settings := store.Settings()
	if settings.Logs.MaxDays != 7 || settings.Logs.LogIP || settings.Logs.LogAuthId {
		t.Fatalf("audit log settings = maxDays:%d logIP:%v logAuthId:%v", settings.Logs.MaxDays, settings.Logs.LogIP, settings.Logs.LogAuthId)
	}
}

func TestCollectionRules(t *testing.T) {
	store := OpenTest(t)

	writeRule := `@request.auth.id != "" && @request.auth.disabled_at = ""`

	for _, name := range expectedCollections {
		collection, err := store.FindCollectionByNameOrId(name)
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		if name == "users" {
			if collection.AuthRule == nil || *collection.AuthRule != "disabled_at = ''" {
				t.Fatalf("users AuthRule = %v", collection.AuthRule)
			}
			if collection.ListRule == nil || *collection.ListRule != "id = @request.auth.id" ||
				collection.ViewRule == nil || *collection.ViewRule != "id = @request.auth.id" {
				t.Fatalf("users list/view rules = %v/%v", collection.ListRule, collection.ViewRule)
			}
			if collection.CreateRule != nil || collection.UpdateRule != nil || collection.DeleteRule != nil || collection.ManageRule != nil {
				t.Fatalf("users write rules must be null")
			}
			continue
		}
		if name == "settings" {
			if collection.ListRule != nil || collection.ViewRule != nil || collection.CreateRule != nil ||
				collection.UpdateRule != nil || collection.DeleteRule != nil {
				t.Fatalf("settings rules must all be null")
			}
			continue
		}
		if !isRule(collection.ListRule, writeRule) || !isRule(collection.ViewRule, writeRule) {
			t.Fatalf("%s read rules = %v/%v, want %q", name, collection.ListRule, collection.ViewRule, writeRule)
		}
		_, writable := writeCollectionNames[name]
		if writable {
			for label, rule := range map[string]*string{"create": collection.CreateRule, "update": collection.UpdateRule, "delete": collection.DeleteRule} {
				if !isRule(rule, writeRule) {
					t.Fatalf("%s %s rule = %v, want %q", name, label, rule, writeRule)
				}
			}
		} else {
			if collection.CreateRule != nil || collection.UpdateRule != nil || collection.DeleteRule != nil {
				t.Fatalf("%s write rules must be null", name)
			}
		}
	}
}

var writeCollectionNames = map[string]struct{}{
	"companies": {}, "company_scope": {}, "assets": {}, "task_categories": {},
	"task_templates": {}, "task_constraints": {}, "task_intercept_rules": {},
	"asset_intercept_rules": {}, "intercept_rules": {}, "agents": {},
	"agent_prompts": {}, "agent_visibility": {}, "agent_skill_visibility": {},
	"agent_triggers": {}, "llm_profiles": {}, "mcp_servers": {},
	"notification_channels": {}, "chat_bridges": {}, "task_credentials": {},
	"traffic_rewrite_rules": {}, "lessons": {},
}

func isRule(rule *string, want string) bool {
	return rule != nil && *rule == want
}

func TestSequences(t *testing.T) {
	store := OpenTest(t)

	collection, err := store.FindCollectionByNameOrId("activity")
	if err != nil {
		t.Fatalf("find activity: %v", err)
	}
	first := core.NewRecord(collection)
	if err := store.Save(first); err != nil {
		t.Fatalf("save first activity: %v", err)
	}
	if first.GetInt("seq") != 1 {
		t.Fatalf("first seq = %d, want 1", first.GetInt("seq"))
	}
	if err := store.Delete(first); err != nil {
		t.Fatalf("delete first activity: %v", err)
	}
	second := core.NewRecord(collection)
	if err := store.Save(second); err != nil {
		t.Fatalf("save second activity: %v", err)
	}
	if second.GetInt("seq") <= first.GetInt("seq") {
		t.Fatalf("seq reused after delete: first=%d second=%d", first.GetInt("seq"), second.GetInt("seq"))
	}
	if second.GetInt("seq") != 2 {
		t.Fatalf("second seq = %d, want 2", second.GetInt("seq"))
	}

	next, err := NextSequence(store, "activity")
	if err != nil {
		t.Fatalf("NextSequence: %v", err)
	}
	if next != 3 {
		t.Fatalf("NextSequence = %d, want 3", next)
	}

	for _, name := range sequencedCollections {
		collection, err := store.FindCollectionByNameOrId(name)
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		if collection.Fields.GetByName("seq") == nil {
			t.Fatalf("%s missing seq field", name)
		}
		hasSeqIndex := slices.ContainsFunc(collection.Indexes, func(raw string) bool {
			index := dbutils.ParseIndex(raw)
			for _, column := range index.Columns {
				if strings.Contains(column.Name, "seq") {
					return true
				}
			}
			return false
		})
		if !hasSeqIndex {
			t.Fatalf("%s missing seq index: %v", name, collection.Indexes)
		}
	}
}
