package db

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestSkillBuiltinFrontmatter verifies every bundled Wave 6 skill has valid
// YAML frontmatter whose name matches its directory and a non-empty
// description, so the runtime skill loader exposes them correctly.
func TestSkillBuiltinFrontmatter(t *testing.T) {
	builtinSkills := []string{
		"api-security",
		"bbot-recon",
		"codeaudit",
		"edr-bypass-re",
		"finding-evidence",
		"ghidra",
		"gsc-sast",
		"nuclei-scan",
		"patch-diff",
		"rea",
		"third-party-code-review",
	}
	for _, name := range builtinSkills {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("..", "skills", name, "SKILL.md")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			text := strings.ReplaceAll(string(data), "\r\n", "\n")
			if !strings.HasPrefix(text, "---\n") {
				t.Fatalf("%s: missing YAML frontmatter start", path)
			}
			rest := strings.TrimPrefix(text, "---\n")
			end := strings.Index(rest, "\n---")
			if end < 0 {
				t.Fatalf("%s: missing YAML frontmatter end", path)
			}
			var frontmatter struct {
				Name        string `yaml:"name"`
				Description string `yaml:"description"`
			}
			if err := yaml.Unmarshal([]byte(rest[:end]), &frontmatter); err != nil {
				t.Fatalf("%s: invalid YAML frontmatter: %v", path, err)
			}
			if frontmatter.Name != name {
				t.Errorf("%s: frontmatter name = %q, want %q", path, frontmatter.Name, name)
			}
			if strings.TrimSpace(frontmatter.Description) == "" {
				t.Errorf("%s: frontmatter description is empty", path)
			}
			body := strings.TrimSpace(rest[end+len("\n---"):])
			if body == "" {
				t.Errorf("%s: skill body is empty", path)
			}
		})
	}
}

// TestSkillDisablePersistsAcrossSeed toggles a seeded built-in skill off, then
// replays startup seeding and checks the disabled row stays enabled=false.
func TestSkillDisablePersistsAcrossSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	const (
		agentKey  = "worker"
		skillName = "api-recon"
	)
	ag, err := d.GetAgentByKey(agentKey)
	if err != nil {
		t.Fatal(err)
	}
	if ag == nil {
		t.Fatalf("%s agent missing", agentKey)
	}
	var wasEnabled bool
	priorErr := d.QueryRow(`SELECT enabled FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, ag.ID, skillName).Scan(&wasEnabled)
	hadPriorRow := priorErr == nil
	if priorErr != nil && priorErr != sql.ErrNoRows {
		t.Fatal(priorErr)
	}
	t.Cleanup(func() {
		if hadPriorRow {
			_, _ = d.Exec(`UPDATE agent_skill_visibility SET enabled=$3 WHERE agent_id=$1 AND skill_name=$2`, ag.ID, skillName, wasEnabled)
			return
		}
		_, _ = d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, ag.ID, skillName)
	})

	if err := d.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(ag.ID, skillName, false); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := d.QueryRow(`SELECT enabled FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, ag.ID, skillName).Scan(&enabled); err != nil {
		t.Fatalf("disabled skill row missing: %v", err)
	}
	if enabled {
		t.Fatal("disabled skill row has enabled=true")
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT enabled FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, ag.ID, skillName).Scan(&enabled); err != nil {
		t.Fatalf("disabled skill row missing after seed: %v", err)
	}
	if enabled {
		t.Fatal("startup seed re-enabled a disabled built-in skill")
	}
	names, err := d.AgentSkillNames(ag.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if name == skillName {
			t.Fatalf("disabled skill %q still visible to %s", skillName, agentKey)
		}
	}
}

// TestSkillUsageLedger writes a few rows and checks the three aggregates the
// skills page relies on: per-skill totals (resolved calls only), the miss list,
// and the recent-call list. Rows are namespaced by a unique skill name so the
// shared dev DB stays usable and the test cleans up after itself.
func TestSkillUsageLedger(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const (
		skillA  = "zz-test-skill-a"
		missing = "zz-test-skill-missing"
	)
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE skill IN ($1,$2)`, skillA, missing)
	}
	cleanup()
	defer cleanup()

	rows := []*SkillUsage{
		{Skill: skillA, AgentKey: "worker", TaskID: 991, ExplorationID: 5, IntentID: 7, ArgsLen: 12, Found: true},
		{Skill: skillA, AgentKey: "worker", TaskID: 991, ExplorationID: 5, ArgsLen: 0, Found: true},
		{Skill: skillA, AgentKey: "planner", TaskID: 992, ExplorationID: 6, Found: true},
		{Skill: skillA, AgentKey: "chatbot", SessionID: "conv-1", Found: true},
		{Skill: missing, AgentKey: "worker", TaskID: 991, Found: false},
		{Skill: missing, AgentKey: "worker", TaskID: 991, Found: false},
	}
	for _, r := range rows {
		if err := d.InsertSkillUsage(r); err != nil {
			t.Fatalf("insert %s: %v", r.Skill, err)
		}
	}

	stats, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	var got *SkillStat
	for i := range stats {
		if stats[i].Skill == skillA {
			got = &stats[i]
		}
		if stats[i].Skill == missing {
			t.Fatalf("misses must not appear in SkillStats: %+v", stats[i])
		}
	}
	if got == nil {
		t.Fatalf("skill %s absent from SkillStats", skillA)
	}
	if got.Calls != 4 {
		t.Errorf("calls: want 4, got %d", got.Calls)
	}
	// 991 + 992; the chat row has a NULL task_id and COUNT(DISTINCT) skips NULLs.
	if got.Tasks != 2 {
		t.Errorf("tasks: want 2, got %d", got.Tasks)
	}
	if len(got.Agents) != 3 {
		t.Errorf("agents: want 3 distinct, got %v", got.Agents)
	}
	if got.LastUsed == nil {
		t.Error("last_used must be set")
	}

	miss, err := d.MissingSkillStats(10)
	if err != nil {
		t.Fatal(err)
	}
	var missCalls int
	for _, m := range miss {
		if m.Skill == missing {
			missCalls = m.Calls
		}
	}
	if missCalls != 2 {
		t.Errorf("missing calls: want 2, got %d", missCalls)
	}

	calls, err := d.RecentSkillCalls(skillA, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 {
		t.Fatalf("recent calls: want 4, got %d", len(calls))
	}
	// newest first
	for i := 1; i < len(calls); i++ {
		if calls[i].TS.After(calls[i-1].TS) {
			t.Errorf("recent calls not newest-first at %d", i)
		}
	}

	byTask, err := d.SkillCallsByTask(991)
	if err != nil {
		t.Fatal(err)
	}
	var taskCalls int
	for _, s := range byTask {
		if s.Skill == skillA {
			taskCalls = s.Calls
		}
		if s.Skill == missing {
			t.Errorf("misses must not appear in SkillCallsByTask: %+v", s)
		}
	}
	if taskCalls != 2 {
		t.Errorf("task 991 calls: want 2, got %d", taskCalls)
	}
}
