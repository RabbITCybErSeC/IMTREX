package db

import (
	"database/sql"
	"errors"
	"fmt"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const (
	builtinAgentsSeedMarker     = "builtin_agents_seed_v1"
	builtinAgentsSeedValue      = "done"
	interactiveShellSeedMarker  = "interactive_shell_default_v1"
	agentPromptVarsSeedMarker   = "agent_prompt_vars_seed_v1"
	retesterSeedMarker          = "finding_retester_seed_v1"
	browserMCPSeedMarker        = "browser_mcp_seed_v1"
	scopeSentryMCPSeedMarker    = "scopesentry_mcp_seed_v1"
	skillVisibilitySeedMarker   = "api_recon_skill_visibility_seed_v1"
	interceptRulesV1Marker      = "intercept_default_rules_v1"
	interceptRulesV2Marker      = "intercept_default_rules_v2"
	interceptRulesV3Marker      = "intercept_default_rules_v3"
	assetInterceptRulesV1Marker = "asset_intercept_default_rules_v1"
	seedMarkerDone              = "done"
	seedMarkerTrue              = "true"
	deleteEndpointPathPattern   = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`
)

type builtinAgentSeed struct {
	key              string
	name             string
	description      string
	role             string
	interactiveShell bool
	runSeconds       int
	vars             []promptVarSeed
}

type promptVarSeed struct {
	name    string
	summary string
	example string
	source  string
}

type interceptRuleSeed struct {
	name     string
	pattern  string
	action   string
	message  string
	priority int
	enabled  bool
}

type assetInterceptRuleSeed struct {
	kind    string
	pattern string
	note    string
}

var builtinAgentSeeds = []builtinAgentSeed{
	{
		key:         "goals",
		name:        "Goal decomposition",
		description: "Break a penetration test objective down into several independent, verifiable subgoals.",
		role:        "goals",
		runSeconds:  1200,
		vars: []promptVarSeed{
			{name: "EngagementDescription", summary: "Task description (target under test / background)", example: "test the example.com site", source: "exploration"},
		},
	},
	{
		key:              "planner",
		name:             "Planning",
		description:      "Read the state, judge the goal, and add exploration intents only when there really is an uncovered new direction (one planning loop per task).",
		role:             "planner",
		interactiveShell: true,
		runSeconds:       1200,
		vars: []promptVarSeed{
			{name: "Goal", summary: "The task's overall goal", example: "obtain administrator access to example.com", source: "exploration"},
			{name: "AssetSummary", summary: "Asset count / type distribution summary (optional)", example: "domain:3 ip:5 site:2", source: "distilled"},
		},
	},
	{
		key:              "mainagent",
		name:             "Main",
		description:      "The human interface: observe progress and turn the operator's intent into a hint or a high-priority intent.",
		role:             "main",
		interactiveShell: true,
		runSeconds:       1200,
		vars: []promptVarSeed{
			{name: "Goal", summary: "The current task's goal", example: "obtain administrator access to example.com", source: "exploration"},
			{name: "AssetSummary", summary: "Opening state summary (optional)", example: "domain:3 ip:5", source: "distilled"},
			{name: "FindingsSummary", summary: "Summary of confirmed findings (optional)", example: "high:1 medium:2", source: "distilled"},
		},
	},
	{
		key:              "worker",
		name:             "Execution",
		description:      "Claim one intent, execute it, write the facts/findings discovered back into the knowledge graph, and stop.",
		role:             "worker",
		interactiveShell: true,
		runSeconds:       1200,
		vars: []promptVarSeed{
			{name: "ProxyAddr", summary: "The recording proxy address (drives the if/else wording)", example: "127.0.0.1:8080", source: "runtime"},
			{name: "WorkerName", summary: "The worker's own identifier (optional)", example: "worker-1", source: "runtime"},
		},
	},
	{
		key:              "auto",
		name:             "Auto",
		description:      "Platform operations assistant: manage tasks (create / inspect / pause / hint) and assets with tools, and create or modify skills, custom tools and MCP servers.",
		role:             "assistant",
		interactiveShell: true,
		runSeconds:       1200,
	},
	{
		key:              "pentest",
		name:             "Penetration test",
		description:      "Standalone penetration agent: walks the whole chain alone -- recon -> find the attack surface -> exploit in depth -> verify -> wrap up -- planning, executing and adversarially verifying by itself.",
		role:             "assistant",
		interactiveShell: true,
		runSeconds:       0,
	},
}

var interceptRulesV1 = []interceptRuleSeed{
	{
		name: "[builtin] recursive forced delete rm -rf", priority: 100, enabled: true, action: "deny",
		pattern: `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
		message: "recursive forced deletion (rm -rf / rm --recursive) is forbidden; it can permanently damage the system or the target environment",
	},
	{
		name: "[builtin] deleting critical system directories", priority: 100, enabled: true, action: "deny",
		pattern: `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
		message: "deleting critical system paths is forbidden",
	},
	{
		name: "[builtin] disk formatting mkfs", priority: 100, enabled: true, action: "deny",
		pattern: `\bmkfs\b`,
		message: "formatting a disk (mkfs) is forbidden",
	},
	{
		name: "[builtin] overwriting a disk device with dd", priority: 100, enabled: true, action: "deny",
		pattern: `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
		message: "using dd to overwrite a disk device is forbidden",
	},
	{
		name: "[builtin] fork bomb", priority: 100, enabled: true, action: "deny",
		pattern: `:\(\)\s*\{[^}]*:\|:`,
		message: "running a fork bomb is forbidden",
	},
	{
		name: "[builtin] shutdown / reboot", priority: 100, enabled: true, action: "deny",
		pattern: `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
		message: "running a shutdown or reboot command is forbidden",
	},
	{
		name: "[builtin] killing every process", priority: 100, enabled: true, action: "deny",
		pattern: `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
		message: "kill -9 -1 and killall -9 (killing every process) are forbidden",
	},
	{
		name: "[builtin] disk wiping shred / wipe", priority: 100, enabled: true, action: "deny",
		pattern: `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
		message: "running shred/wipe against a disk device is forbidden",
	},
	{
		name: "[builtin] flushing firewall rules", priority: 100, enabled: true, action: "deny",
		pattern: `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
		message: "flushing firewall rules (iptables -F / nft flush) is forbidden",
	},
	{
		name: "[builtin] SQL DROP DATABASE / TABLE / SCHEMA", priority: 90, enabled: true, action: "deny",
		pattern: `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
		message: "DROP is forbidden; it can irreversibly destroy database objects",
	},
	{
		name: "[builtin] SQL TRUNCATE", priority: 90, enabled: true, action: "deny",
		pattern: `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
		message: "TRUNCATE is forbidden; it can empty every row of a table",
	},
	{
		name: "[builtin] MongoDB drop / dropDatabase", priority: 90, enabled: true, action: "deny",
		pattern: `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
		message: "MongoDB drop operations are forbidden",
	},
	{
		name: "[builtin] Redis FLUSHALL / FLUSHDB", priority: 90, enabled: true, action: "deny",
		pattern: `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
		message: "Redis FLUSHALL / FLUSHDB are forbidden; they can wipe the entire cache",
	},
	{
		name: "[builtin] curl / wget sending a DELETE request", priority: 80, enabled: true, action: "deny",
		pattern: `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
		message: "sending an HTTP DELETE with curl/wget is forbidden; it may delete data on the target system",
	},
	{
		name: "[builtin] Python HTTP client DELETE (requests/httpx/aiohttp)", priority: 80, enabled: true, action: "deny",
		pattern: `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
		message: "sending a DELETE request from a Python HTTP client is forbidden",
	},
	{
		name: "[builtin] declaring the HTTP DELETE method in a script (JS/generic)", priority: 80, enabled: true, action: "deny",
		pattern: `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
		message: "declaring and sending an HTTP DELETE request from a script is forbidden",
	},
	{
		name: "[builtin] bulk clear / purge endpoint paths", priority: 80, enabled: true, action: "deny",
		pattern: `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
		message: "calling bulk clear or destroy endpoints (/clear /wipe /flush /purge and the like) is forbidden",
	},
}

var interceptRulesV2 = []interceptRuleSeed{
	{
		name: "[builtin] destructive system commands", priority: 100, enabled: true, action: "deny",
		pattern: `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
		message: "destructive command refused (rm -rf / / mkfs / dd / fork bomb / shutdown or reboot / overwriting a disk device)",
	},
	{
		name: "[builtin] data exfiltration pipeline", priority: 80, enabled: false, action: "deny",
		pattern: `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
		message: "suspected data exfiltration pipeline refused (command output piped out through curl/wget/nc)",
	},
}

var assetInterceptRulesV1 = []assetInterceptRuleSeed{
	{kind: "fuzzy_domain", pattern: ".gov", note: "[builtin] government sites (.gov)"},
	{kind: "fuzzy_domain", pattern: ".gov.cn", note: "[builtin] government sites (.gov.cn)"},
	{kind: "fuzzy_domain", pattern: ".edu", note: "[builtin] education sites (.edu)"},
	{kind: "fuzzy_domain", pattern: ".edu.cn", note: "[builtin] education sites (.edu.cn)"},
}

// Seed inserts built-in agents, prompt variables, MCP placeholders, skill visibility,
// and safety rules once per database so operator deletions survive restarts.
func Seed(app core.App) error {
	steps := []func(core.App) error{
		seedBuiltinAgents,
		seedAgentPromptVars,
		seedRetester,
		seedMCPPlaceholders,
		seedSkillVisibility,
		seedInterceptRulesV1,
		seedInterceptRulesV2,
		seedInterceptRulesV3,
		seedAssetInterceptRules,
	}
	for _, step := range steps {
		if err := step(app); err != nil {
			return err
		}
	}
	return nil
}

func seedBuiltinAgents(app core.App) error {
	return runSeedOnce(app, builtinAgentsSeedMarker, builtinAgentsSeedValue, func(txApp core.App) error {
		for _, spec := range builtinAgentSeeds {
			existing, err := findByField(txApp, "agents", "key", spec.key)
			if err != nil {
				return err
			}
			if existing != nil {
				continue
			}
			if err := saveNewRecord(txApp, "agents", map[string]any{
				"key":               spec.key,
				"name":              spec.name,
				"description":       spec.description,
				"role":              spec.role,
				"builtin":           true,
				"enabled":           true,
				"interactive_shell": spec.interactiveShell,
				"run_seconds":       spec.runSeconds,
			}); err != nil {
				return fmt.Errorf("seed agent %s: %w", spec.key, err)
			}
		}
		return writeSetting(txApp, interactiveShellSeedMarker, seedMarkerTrue)
	})
}

func seedAgentPromptVars(app core.App) error {
	return runSeedOnce(app, agentPromptVarsSeedMarker, seedMarkerDone, func(txApp core.App) error {
		for _, spec := range builtinAgentSeeds {
			agent, err := findByField(txApp, "agents", "key", spec.key)
			if err != nil {
				return err
			}
			if agent == nil {
				continue
			}
			for _, variable := range spec.vars {
				existing, err := findByFilter(txApp, "agent_prompt_vars", "agent_id = {:agent} && var_name = {:name}", dbx.Params{
					"agent": agent.Id,
					"name":  variable.name,
				})
				if err != nil {
					return err
				}
				if existing != nil {
					continue
				}
				if err := saveNewRecord(txApp, "agent_prompt_vars", map[string]any{
					"agent_id":    agent.Id,
					"var_name":    variable.name,
					"description": variable.summary,
					"example":     variable.example,
					"source":      variable.source,
				}); err != nil {
					return fmt.Errorf("seed agent %s var %s: %w", spec.key, variable.name, err)
				}
			}
		}
		for _, stale := range []string{"EngagementTitle", "CoverageGaps", "Now"} {
			records, err := txApp.FindAllRecords("agent_prompt_vars", nil)
			if err != nil {
				return err
			}
			for _, record := range records {
				if record.GetString("var_name") != stale {
					continue
				}
				if err := txApp.Delete(record); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func seedRetester(app core.App) error {
	return runSeedOnce(app, retesterSeedMarker, seedMarkerTrue, func(txApp core.App) error {
		existing, err := findByField(txApp, "agents", "key", "retester")
		if err != nil {
			return err
		}
		if existing != nil {
			return nil
		}
		return saveNewRecord(txApp, "agents", map[string]any{
			"key":         "retester",
			"name":        "Finding retest",
			"description": "Started by hand from the finding detail page; it reads the original evidence and saves an independent retest conclusion.",
			"role":        "assistant",
			"builtin":     false,
			"enabled":     true,
		})
	})
}

func seedMCPPlaceholders(app core.App) error {
	if err := runSeedOnce(app, browserMCPSeedMarker, seedMarkerDone, func(txApp core.App) error {
		existing, err := findByField(txApp, "mcp_servers", "name", "browser")
		if err != nil || existing != nil {
			return err
		}
		return saveNewRecord(txApp, "mcp_servers", map[string]any{
			"name":      "browser",
			"transport": "stdio",
			"command":   "npx",
			"args":      `["@playwright/mcp","--headless"]`,
			"env":       `{}`,
			"enabled":   false,
		})
	}); err != nil {
		return err
	}
	return runSeedOnce(app, scopeSentryMCPSeedMarker, seedMarkerDone, func(txApp core.App) error {
		existing, err := findByField(txApp, "mcp_servers", "name", "ScopeSentry")
		if err != nil || existing != nil {
			return err
		}
		return saveNewRecord(txApp, "mcp_servers", map[string]any{
			"name":      "ScopeSentry",
			"transport": "http",
			"env":       `{"X-API-Key":""}`,
			"enabled":   false,
		})
	})
}

func seedSkillVisibility(app core.App) error {
	return runSeedOnce(app, skillVisibilitySeedMarker, seedMarkerDone, func(txApp core.App) error {
		for _, key := range []string{"auto", "pentest", "worker"} {
			agent, err := findByField(txApp, "agents", "key", key)
			if err != nil {
				return err
			}
			if agent == nil {
				continue
			}
			existing, err := findByFilter(txApp, "agent_skill_visibility", "agent_id = {:agent} && skill_name = {:skill}", dbx.Params{
				"agent": agent.Id,
				"skill": "api-recon",
			})
			if err != nil {
				return err
			}
			if existing != nil {
				continue
			}
			if err := saveNewRecord(txApp, "agent_skill_visibility", map[string]any{
				"agent_id":   agent.Id,
				"skill_name": "api-recon",
				"enabled":    true,
			}); err != nil {
				return fmt.Errorf("seed skill visibility %s: %w", key, err)
			}
		}
		return nil
	})
}

func seedInterceptRulesV1(app core.App) error {
	return runSeedOnce(app, interceptRulesV1Marker, seedMarkerDone, func(txApp core.App) error {
		for _, rule := range interceptRulesV1 {
			if err := insertInterceptRule(txApp, rule); err != nil {
				return err
			}
		}
		return nil
	})
}

func seedInterceptRulesV2(app core.App) error {
	return runSeedOnce(app, interceptRulesV2Marker, seedMarkerDone, func(txApp core.App) error {
		for _, rule := range interceptRulesV2 {
			if err := insertInterceptRule(txApp, rule); err != nil {
				return err
			}
		}
		return nil
	})
}

func seedInterceptRulesV3(app core.App) error {
	return runSeedOnce(app, interceptRulesV3Marker, seedMarkerDone, func(txApp core.App) error {
		return insertInterceptRule(txApp, interceptRuleSeed{
			name:     "[builtin] deletion endpoint paths",
			pattern:  deleteEndpointPathPattern,
			action:   "deny",
			message:  "calling deletion endpoints (/delete /remove /unlink /erase and the like) is forbidden regardless of the HTTP method -- most applications' delete endpoints can be triggered with GET/POST and really do delete the target's data",
			priority: 80,
			enabled:  true,
		})
	})
}

func seedAssetInterceptRules(app core.App) error {
	return runSeedOnce(app, assetInterceptRulesV1Marker, seedMarkerDone, func(txApp core.App) error {
		for _, rule := range assetInterceptRulesV1 {
			existing, err := findByField(txApp, "asset_intercept_rules", "pattern", rule.pattern)
			if err != nil {
				return err
			}
			if existing != nil {
				continue
			}
			if err := saveNewRecord(txApp, "asset_intercept_rules", map[string]any{
				"enabled": true,
				"kind":    rule.kind,
				"pattern": rule.pattern,
				"note":    rule.note,
				"builtin": true,
			}); err != nil {
				return fmt.Errorf("seed asset rule %q: %w", rule.pattern, err)
			}
		}
		return nil
	})
}

func insertInterceptRule(txApp core.App, rule interceptRuleSeed) error {
	existing, err := findByField(txApp, "intercept_rules", "name", rule.name)
	if err != nil {
		return err
	}
	if existing != nil {
		return nil
	}
	if err := saveNewRecord(txApp, "intercept_rules", map[string]any{
		"name":            rule.name,
		"enabled":         rule.enabled,
		"priority":        rule.priority,
		"match_target":    "tool_input",
		"match_type":      "regex",
		"pattern":         rule.pattern,
		"action":          rule.action,
		"message":         rule.message,
		"timeout_enabled": false,
		"timeout_seconds": 60,
		"timeout_action":  "deny",
	}); err != nil {
		return fmt.Errorf("seed intercept rule %q: %w", rule.name, err)
	}
	return nil
}

func runSeedOnce(app core.App, marker, value string, action func(core.App) error) error {
	current, err := settingValue(app, marker)
	if err != nil {
		return err
	}
	if current == value {
		return nil
	}
	return app.RunInTransaction(func(txApp core.App) error {
		current, err := settingValue(txApp, marker)
		if err != nil {
			return err
		}
		if current == value {
			return nil
		}
		if err := action(txApp); err != nil {
			return err
		}
		return writeSetting(txApp, marker, value)
	})
}

func settingValue(app core.App, key string) (string, error) {
	record, err := findByField(app, "settings", "key", key)
	if err != nil || record == nil {
		return "", err
	}
	return record.GetString("value"), nil
}

func writeSetting(app core.App, key, value string) error {
	record, err := findByField(app, "settings", "key", key)
	if err != nil {
		return err
	}
	if record == nil {
		collection, err := app.FindCollectionByNameOrId("settings")
		if err != nil {
			return err
		}
		record = core.NewRecord(collection)
		record.Set("key", key)
	}
	record.Set("value", value)
	if err := app.Save(record); err != nil {
		return fmt.Errorf("write setting %s: %w", key, err)
	}
	return nil
}

func findByField(app core.App, collectionName, field, value string) (*core.Record, error) {
	record, err := app.FindFirstRecordByData(collectionName, field, value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find %s.%s=%q: %w", collectionName, field, value, err)
	}
	return record, nil
}

func findByFilter(app core.App, collectionName, filter string, params dbx.Params) (*core.Record, error) {
	record, err := app.FindFirstRecordByFilter(collectionName, filter, params)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("find %s (%s): %w", collectionName, filter, err)
	}
	return record, nil
}

func saveNewRecord(app core.App, collectionName string, values map[string]any) error {
	collection, err := app.FindCollectionByNameOrId(collectionName)
	if err != nil {
		return err
	}
	record := core.NewRecord(collection)
	for key, value := range values {
		record.Set(key, value)
	}
	return app.Save(record)
}
