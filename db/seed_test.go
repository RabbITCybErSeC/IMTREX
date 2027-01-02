package db

import (
	"testing"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestSeed(t *testing.T) {
	dir := tempDataDir(t)
	store, err := Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	agents, err := store.FindAllRecords("agents")
	if err != nil {
		t.Fatalf("find agents: %v", err)
	}
	if len(agents) != 7 {
		t.Fatalf("agent count = %d, want 7", len(agents))
	}
	agentsByKey := map[string]*core.Record{}
	for _, agent := range agents {
		agentsByKey[agent.GetString("key")] = agent
	}
	for _, key := range []string{"goals", "planner", "mainagent", "worker", "auto", "pentest", "retester"} {
		if agentsByKey[key] == nil {
			t.Fatalf("missing agent %s", key)
		}
	}
	if agentsByKey["retester"].GetBool("builtin") {
		t.Fatal("retester must be editable (builtin=false)")
	}
	if !agentsByKey["retester"].GetBool("enabled") {
		t.Fatal("retester must be enabled")
	}
	for _, key := range []string{"planner", "worker", "mainagent", "auto", "pentest"} {
		if !agentsByKey[key].GetBool("interactive_shell") {
			t.Fatalf("%s interactive_shell = false, want true", key)
		}
	}
	if agentsByKey["goals"].GetBool("interactive_shell") {
		t.Fatal("goals interactive_shell = true, want false")
	}
	triggers, err := store.CountRecords("agent_triggers")
	if err != nil {
		t.Fatalf("count triggers: %v", err)
	}
	if triggers != 0 {
		t.Fatalf("agent_triggers count = %d, want 0", triggers)
	}

	promptVars, err := store.FindAllRecords("agent_prompt_vars")
	if err != nil {
		t.Fatalf("find prompt vars: %v", err)
	}
	if len(promptVars) != 8 {
		t.Fatalf("agent_prompt_vars count = %d, want 8", len(promptVars))
	}

	mcpServers, err := store.FindAllRecords("mcp_servers")
	if err != nil {
		t.Fatalf("find mcp servers: %v", err)
	}
	if len(mcpServers) != 2 {
		t.Fatalf("mcp_servers count = %d, want 2", len(mcpServers))
	}
	mcpByName := map[string]*core.Record{}
	for _, server := range mcpServers {
		mcpByName[server.GetString("name")] = server
	}
	browser := mcpByName["browser"]
	if browser == nil || browser.GetString("transport") != "stdio" || browser.GetString("command") != "npx" || browser.GetBool("enabled") {
		t.Fatalf("browser MCP = %+v", browser)
	}
	if browser.GetString("args") != `["@playwright/mcp","--headless"]` {
		t.Fatalf("browser args = %q", browser.GetString("args"))
	}
	scopeSentry := mcpByName["ScopeSentry"]
	if scopeSentry == nil || scopeSentry.GetString("transport") != "http" || scopeSentry.GetBool("enabled") || scopeSentry.GetString("url") != "" {
		t.Fatalf("ScopeSentry MCP = %+v", scopeSentry)
	}

	visibilities, err := store.FindAllRecords("agent_skill_visibility")
	if err != nil {
		t.Fatalf("find skill visibility: %v", err)
	}
	if len(visibilities) != 3 {
		t.Fatalf("agent_skill_visibility count = %d, want 3", len(visibilities))
	}
	visibleAgents := map[string]bool{}
	for _, visibility := range visibilities {
		if visibility.GetString("skill_name") != "api-recon" || !visibility.GetBool("enabled") {
			t.Fatalf("unexpected skill visibility %+v", visibility)
		}
		visibleAgents[visibility.GetString("agent_id")] = true
	}
	for _, key := range []string{"auto", "pentest", "worker"} {
		if !visibleAgents[agentsByKey[key].Id] {
			t.Fatalf("api-recon not visible to %s", key)
		}
	}

	rules, err := store.FindAllRecords("intercept_rules")
	if err != nil {
		t.Fatalf("find intercept rules: %v", err)
	}
	if len(rules) != 20 {
		t.Fatalf("intercept_rules count = %d, want 20", len(rules))
	}
	ruleNames := map[string]*core.Record{}
	for _, rule := range rules {
		ruleNames[rule.GetString("name")] = rule
	}
	for _, name := range []string{
		"[builtin] destructive system commands",
		"[builtin] data exfiltration pipeline",
		"[builtin] deletion endpoint paths",
		"[builtin] SQL DROP DATABASE / TABLE / SCHEMA",
		"[builtin] bulk clear / purge endpoint paths",
	} {
		if ruleNames[name] == nil {
			t.Fatalf("missing intercept rule %q", name)
		}
	}
	exfil := ruleNames["[builtin] data exfiltration pipeline"]
	if exfil == nil || exfil.GetBool("enabled") {
		t.Fatal("data exfiltration pipeline rule must start disabled")
	}
	v3 := ruleNames["[builtin] deletion endpoint paths"]
	if v3 == nil || v3.GetString("pattern") != deleteEndpointPathPattern || !v3.GetBool("enabled") || v3.GetInt("priority") != 80 {
		t.Fatalf("deletion endpoint rule = %+v", v3)
	}

	assetRules, err := store.FindAllRecords("asset_intercept_rules")
	if err != nil {
		t.Fatalf("find asset intercept rules: %v", err)
	}
	if len(assetRules) != 4 {
		t.Fatalf("asset_intercept_rules count = %d, want 4", len(assetRules))
	}
	for _, pattern := range []string{".gov", ".gov.cn", ".edu", ".edu.cn"} {
		found := false
		for _, rule := range assetRules {
			if rule.GetString("pattern") == pattern && rule.GetBool("builtin") && rule.GetBool("enabled") && rule.GetString("kind") == "fuzzy_domain" {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing built-in asset rule %q", pattern)
		}
	}

	for marker, want := range map[string]string{
		"builtin_agents_seed_v1":             "done",
		"interactive_shell_default_v1":       "true",
		"agent_prompt_vars_seed_v1":          "done",
		"finding_retester_seed_v1":           "true",
		"browser_mcp_seed_v1":                "done",
		"scopesentry_mcp_seed_v1":            "done",
		"api_recon_skill_visibility_seed_v1": "done",
		"intercept_default_rules_v1":         "done",
		"intercept_default_rules_v2":         "done",
		"intercept_default_rules_v3":         "done",
		"asset_intercept_default_rules_v1":   "done",
	} {
		value, err := settingValue(store, marker)
		if err != nil {
			t.Fatalf("read marker %s: %v", marker, err)
		}
		if value != want {
			t.Fatalf("marker %s = %q, want %q", marker, value, want)
		}
	}

	if err := store.Delete(ruleNames["[builtin] deletion endpoint paths"]); err != nil {
		t.Fatalf("delete seeded rule: %v", err)
	}
	if err := store.Delete(mcpByName["browser"]); err != nil {
		t.Fatalf("delete seeded browser MCP: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("close reopened store: %v", err)
		}
	})
	reopenedRules, err := reopened.FindAllRecords("intercept_rules")
	if err != nil {
		t.Fatalf("find rules after restart: %v", err)
	}
	if len(reopenedRules) != 19 {
		t.Fatalf("intercept_rules after restart = %d, want 19", len(reopenedRules))
	}
	for _, rule := range reopenedRules {
		if rule.GetString("name") == "[builtin] deletion endpoint paths" {
			t.Fatal("deleted seeded intercept rule was resurrected")
		}
	}
	reopenedMCP, err := reopened.FindAllRecords("mcp_servers")
	if err != nil {
		t.Fatalf("find mcp after restart: %v", err)
	}
	if len(reopenedMCP) != 1 || reopenedMCP[0].GetString("name") != "ScopeSentry" {
		t.Fatalf("mcp_servers after restart = %d entries", len(reopenedMCP))
	}
	reopenedAgents, err := reopened.FindAllRecords("agents")
	if err != nil {
		t.Fatalf("find agents after restart: %v", err)
	}
	if len(reopenedAgents) != 7 {
		t.Fatalf("agents after restart = %d, want 7 (no duplicates)", len(reopenedAgents))
	}
	reopenedVars, err := reopened.FindAllRecords("agent_prompt_vars")
	if err != nil {
		t.Fatalf("find vars after restart: %v", err)
	}
	if len(reopenedVars) != 8 {
		t.Fatalf("agent_prompt_vars after restart = %d, want 8 (no duplicates)", len(reopenedVars))
	}
}
