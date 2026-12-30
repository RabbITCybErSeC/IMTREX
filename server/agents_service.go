package server

import (
	"encoding/json"
	"log"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

type agentService struct {
	server *Server
}

var _ api.AgentService = (*agentService)(nil)

func newAgentService(server *Server) *agentService {
	return &agentService{server: server}
}

func (service *agentService) CheckReady() error {
	_, err := service.server.requirePG()
	return err
}

func (service *agentService) CheckAgentExists(key string) error {
	_, _, err := service.agentByKey(key)
	return err
}

func (service *agentService) CheckAgentEditable(key string) error {
	_, agentRow, err := service.agentByKey(key)
	if err != nil {
		return err
	}
	if agentRow.Builtin {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "a builtin agent's name/description cannot be changed"}
	}
	return nil
}

func (service *agentService) CheckCustomAgent(key string) error {
	_, agentRow, err := service.agentByKey(key)
	if err != nil {
		return err
	}
	if agentRow.Builtin {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "triggers are only supported for custom agents"}
	}
	return nil
}

func (service *agentService) agentByKey(key string) (*db.DB, *db.Agent, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, nil, err
	}
	agentRow, err := pg.GetAgentByKey(key)
	if err != nil {
		return nil, nil, agentDBError(err)
	}
	if agentRow == nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "agent not found"}
	}
	return pg, agentRow, nil
}

func agentDBError(err error) error {
	return &api.ServiceError{Message: err.Error(), Cause: err}
}

func (service *agentService) ListAgents() (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	agents, err := pg.ListAgents()
	if err != nil {
		return nil, agentDBError(err)
	}
	dtos := agentDTOs(agents)
	if mcp, skill, tools, err := pg.AgentBindingCounts(); err == nil {
		for i := range dtos {
			dtos[i].McpCount = mcp[agents[i].ID]
			dtos[i].SkillCount = skill[agents[i].ID]
			dtos[i].ToolCount = tools[agents[i].Key]
		}
	}
	return map[string]any{"agents": dtos}, nil
}

func (service *agentService) CreateAgent(request api.CreateAgentRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	request.Key, request.Name = strings.TrimSpace(request.Key), strings.TrimSpace(request.Name)
	if !reAgentKey.MatchString(request.Key) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "key must start with a lowercase letter and contain only lowercase letters/digits/underscores"}
	}
	if request.Name == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the name must not be empty"}
	}
	if existing, _ := pg.GetAgentByKey(request.Key); existing != nil {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "that key already exists"}
	}
	agentRow, err := pg.CreateAgent(request.Key, request.Name, request.Description)
	if err != nil {
		return nil, agentDBError(err)
	}
	if err := pg.SeedPromptIfEmpty(agentRow.ID, agent.DefaultAssistantPrompt); err != nil {
		log.Printf("[agents] failed to seed the starter prompt for %s: %v", agentRow.Key, err)
	}
	return agentDTO(agentRow), nil
}

func (service *agentService) GetAgent(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	current, _ := pg.CurrentPrompt(agentRow.ID)
	variables, _ := pg.PromptVars(agentRow.ID)
	versions, _ := pg.ListPromptVersions(agentRow.ID)
	if versions == nil {
		versions = []db.PromptVersion{}
	}
	visibility := agentVisibility(pg, agentRow.ID)
	profiles, _ := pg.ListProfiles()
	llmProfiles := make([]map[string]any, 0, len(profiles))
	for _, profile := range profiles {
		llmProfiles = append(llmProfiles, map[string]any{
			"id": profile.ID, "name": profile.Name, "model": profile.Model, "is_default": profile.IsDefault,
		})
	}
	return map[string]any{
		"agent":                                 agentDTO(agentRow),
		"prompt":                                current,
		"variables":                             withGlobalVars(variables),
		"versions":                              versions,
		"visibility":                            visibility,
		"llm_profiles":                          llmProfiles,
		"wrapup_prompt":                         agentRow.WrapupPrompt,
		"wrapup_default":                        agent.WrapupDefault(agentRow.Key),
		"wrapup_max_turns":                      agentRow.WrapupMaxTurns,
		"wrapup_max_turns_default":              agent.WrapupTurnsDefault(agentRow.Key),
		"task_timeout_wrapup_supported":         agent.TaskTimeoutWrapupDefault(agentRow.Key) != "",
		"task_timeout_wrapup_prompt":            agentRow.TaskTimeoutWrapupPrompt,
		"task_timeout_wrapup_default":           agent.TaskTimeoutWrapupDefault(agentRow.Key),
		"task_timeout_wrapup_max_turns":         agentRow.TaskTimeoutWrapupMaxTurns,
		"task_timeout_wrapup_max_turns_default": agent.WrapupTurnsDefault(agentRow.Key),
	}, nil
}

func agentVisibility(pg *db.DB, id int64) map[string]any {
	mcp, _ := pg.AgentVisible(id, "mcp")
	skills, _ := pg.AgentSkillNames(id)
	if skills == nil {
		skills = []string{}
	}
	return map[string]any{"mcp": mcp, "skill": skills}
}

func (service *agentService) UpdateAgent(key string, request api.UpdateAgentRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if agentRow.Builtin {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "a builtin agent's name/description cannot be changed"}
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the name must not be empty"}
	}
	if err := pg.UpdateAgentMeta(agentRow.Key, request.Name, request.Description); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"ok": true}, nil
}

func (service *agentService) DeleteAgent(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if agentRow.Builtin {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "a builtin agent cannot be deleted"}
	}
	if err := pg.DeleteAgent(agentRow.Key); err != nil {
		return nil, agentDBError(err)
	}
	if err := pg.RemoveAgentFromToolBindings(agentRow.Key); err != nil {
		log.Printf("[agents] failed to clean up %s's tool bindings: %v", agentRow.Key, err)
	}
	if err := pg.DeleteTriggersForAgent(agentRow.Key); err != nil {
		log.Printf("[agents] failed to clean up %s's triggers: %v", agentRow.Key, err)
	}
	return map[string]any{"deleted": agentRow.Key}, nil
}

func (service *agentService) SaveAgentConfig(key string, request api.AgentConfigRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	server := service.server
	if request.LLMProfileID != nil {
		var profileID *int64
		if err := json.Unmarshal(request.LLMProfileID, &profileID); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "llm_profile_id is malformed", Cause: err}
		}
		if profileID != nil {
			if _, ok := server.loadProfileConfig(*profileID); !ok {
				return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the specified LLM configuration does not exist or is invalid"}
			}
		}
		if err := pg.SetAgentLLMProfile(agentRow.Key, profileID); err != nil {
			return nil, agentDBError(err)
		}
	}
	if request.MaxTurns != nil {
		if err := pg.SetAgentMaxTurns(agentRow.Key, max(*request.MaxTurns, 0)); err != nil {
			return nil, agentDBError(err)
		}
	}
	if request.RunSeconds != nil {
		if err := pg.SetAgentRunSeconds(agentRow.Key, max(*request.RunSeconds, 0)); err != nil {
			return nil, agentDBError(err)
		}
	}
	if request.WebSearch != nil {
		if err := pg.SetAgentWebSearch(agentRow.Key, *request.WebSearch); err != nil {
			return nil, agentDBError(err)
		}
	}
	if request.InteractiveShell != nil {
		if err := pg.SetAgentInteractiveShell(agentRow.Key, *request.InteractiveShell); err != nil {
			return nil, agentDBError(err)
		}
	}
	// The DB writes all three trigger settings together, so retain omitted values.
	if request.TriggerRunMode != nil || request.TriggerMergeMode != nil || request.TriggerMaxParallel != nil {
		runMode, mergeMode, maxParallel := agentRow.TriggerRunMode, agentRow.TriggerMergeMode, agentRow.TriggerMaxParallel
		if request.TriggerRunMode != nil {
			runMode = *request.TriggerRunMode
		}
		if request.TriggerMergeMode != nil {
			mergeMode = *request.TriggerMergeMode
		}
		if request.TriggerMaxParallel != nil {
			maxParallel = *request.TriggerMaxParallel
		}
		if err := pg.SetAgentTriggerBehavior(agentRow.Key, runMode, mergeMode, maxParallel); err != nil {
			return nil, agentDBError(err)
		}
	}
	if request.LLMProfileID != nil {
		server.invalidateProfileAgents()
	}
	// Task bundles capture operational settings even without a global profile.
	server.invalidateTaskAgents()
	server.cfgMu.Lock()
	config, enabled := server.llmCfg, server.llmOn
	server.cfgMu.Unlock()
	if enabled {
		_ = server.applyLLM(config)
	}
	// The response echoes the requested budgets, not the clamped stored values.
	result := map[string]any{"ok": true}
	if request.MaxTurns != nil {
		result["max_turns"] = *request.MaxTurns
	}
	if request.RunSeconds != nil {
		result["run_seconds"] = *request.RunSeconds
	}
	return result, nil
}

func (service *agentService) SavePrompt(key string, request api.SaveAgentPromptRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	variables, _ := pg.PromptVars(agentRow.ID)
	if invalid := validateTemplate(request.Template, withGlobalVars(variables)); invalid != "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: invalid}
	}
	version, err := pg.SavePrompt(agentRow.ID, request.Template, request.Note, "ui")
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"version": version}, nil
}

func (service *agentService) ResetPrompt(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	template, exists := agent.BuiltinPromptSeeds()[agentRow.Key]
	if !exists {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "this agent has no builtin default prompt, so it cannot be restored"}
	}
	version, err := pg.ResetPromptToDefault(agentRow.ID, template)
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"version": version}, nil
}

func (service *agentService) SaveWrapup(key string, request api.AgentWrapupRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if err := pg.SetAgentWrapupPrompt(agentRow.Key, request.Prompt); err != nil {
		return nil, agentDBError(err)
	}
	if request.MaxTurns != nil {
		if err := pg.SetAgentWrapupMaxTurns(agentRow.Key, max(*request.MaxTurns, 0)); err != nil {
			return nil, agentDBError(err)
		}
	}
	return map[string]any{"ok": true}, nil
}

func (service *agentService) ResetWrapup(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if err := pg.SetAgentWrapupPrompt(agentRow.Key, ""); err != nil {
		return nil, agentDBError(err)
	}
	if err := pg.SetAgentWrapupMaxTurns(agentRow.Key, 0); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{
		"ok":                       true,
		"wrapup_default":           agent.WrapupDefault(agentRow.Key),
		"wrapup_max_turns_default": agent.WrapupTurnsDefault(agentRow.Key),
	}, nil
}

func (service *agentService) SaveTaskTimeoutWrapup(key string, request api.AgentWrapupRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	turns := agentRow.TaskTimeoutWrapupMaxTurns
	if request.MaxTurns != nil {
		turns = max(*request.MaxTurns, 0)
	}
	if err := pg.SetAgentTaskTimeoutWrapup(agentRow.Key, request.Prompt, turns); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"ok": true}, nil
}

func (service *agentService) ResetTaskTimeoutWrapup(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if err := pg.SetAgentTaskTimeoutWrapup(agentRow.Key, "", 0); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{
		"ok":                                    true,
		"task_timeout_wrapup_default":           agent.TaskTimeoutWrapupDefault(agentRow.Key),
		"task_timeout_wrapup_max_turns_default": agent.WrapupTurnsDefault(agentRow.Key),
	}, nil
}

func (service *agentService) ListPromptVersions(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	versions, err := pg.ListPromptVersions(agentRow.ID)
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"versions": versions}, nil
}

func (service *agentService) PromptVars(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	variables, err := pg.PromptVars(agentRow.ID)
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"variables": withGlobalVars(variables)}, nil
}

func (service *agentService) PreviewPrompt(key string, request api.PreviewAgentPromptRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	variables, _ := pg.PromptVars(agentRow.ID)
	if request.Template == "" {
		request.Template, _ = pg.CurrentPrompt(agentRow.ID)
	}
	rendered, err := renderPrompt(request.Template, withGlobalVars(variables), request.Sample)
	if err != nil {
		return map[string]any{"rendered": "", "error": err.Error()}, nil
	}
	return map[string]any{"rendered": rendered}, nil
}

func (service *agentService) ListTriggers(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	triggers, err := pg.ListTriggersFor(agentRow.Key)
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"triggers": triggers}, nil
}

func (service *agentService) CreateTrigger(key string, request api.AgentTriggerRequest) (*db.AgentTrigger, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if agentRow.Builtin {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "triggers are only supported for custom agents"}
	}
	trigger, err := buildAgentTrigger(request)
	if err != nil {
		return nil, err
	}
	trigger.AgentKey = agentRow.Key
	created, err := pg.CreateTrigger(trigger)
	if err != nil {
		return nil, agentDBError(err)
	}
	return created, nil
}

func (service *agentService) UpdateTrigger(id int64, request api.AgentTriggerRequest) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	trigger, err := buildAgentTrigger(request)
	if err != nil {
		return nil, err
	}
	trigger.ID = id
	if err := pg.UpdateTrigger(trigger); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"ok": true}, nil
}

func (service *agentService) DeleteTrigger(id int64) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if err := pg.DeleteTrigger(id); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"deleted": id}, nil
}

func buildAgentTrigger(request api.AgentTriggerRequest) (*db.AgentTrigger, error) {
	request.IntervalSec = max(request.IntervalSec, 0)
	if invalid := validateTrigger(&request); invalid != "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: invalid}
	}
	return &db.AgentTrigger{
		Enabled:            request.Enabled,
		IntervalSec:        request.IntervalSec,
		OnFinding:          request.OnFinding,
		OnGoalMet:          request.OnGoalMet,
		OnTaskTimeout:      request.OnTaskTimeout,
		OnToolCall:         request.OnToolCall,
		OnTaskCreate:       request.OnTaskCreate,
		IntervalMessage:    request.IntervalMessage,
		FindingMessage:     request.FindingMessage,
		GoalMessage:        request.GoalMessage,
		TaskTimeoutMessage: request.TaskTimeoutMessage,
		ToolCallMessage:    request.ToolCallMessage,
		TaskCreateMessage:  request.TaskCreateMessage,
		ToolNames:          request.ToolNames,
	}, nil
}

func (service *agentService) GetAgentVisibility(key string) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	return agentVisibility(pg, agentRow.ID), nil
}

func (service *agentService) SetAgentVisibility(key string, request api.AgentVisibilityRequest) (map[string]any, error) {
	pg, agentRow, err := service.agentByKey(key)
	if err != nil {
		return nil, err
	}
	if err := pg.SetAgentVisibilityKind(agentRow.ID, "mcp", request.MCP); err != nil {
		return nil, agentDBError(err)
	}
	if err := pg.SetAgentSkillVisibility(agentRow.ID, request.Skill); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"ok": true}, nil
}

func (service *agentService) ResourceVisibility(kind string, id int64) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	agents, err := pg.ResourceAgents(kind, id)
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"agents": idStrings(agents)}, nil
}

func (service *agentService) ToggleVisibility(request api.ToggleVisibilityRequest) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if err := pg.ToggleVisibility(request.AgentID, request.Kind, request.ResourceID, request.Visible); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"ok": true}, nil
}

func (service *agentService) SkillVisibility(name string) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	agents, err := pg.SkillAgents(name)
	if err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"agents": idStrings(agents)}, nil
}

func (service *agentService) ToggleSkillVisibility(request api.ToggleSkillVisibilityRequest) (map[string]any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if err := pg.ToggleSkillVisibility(request.AgentID, request.SkillName, request.Visible); err != nil {
		return nil, agentDBError(err)
	}
	return map[string]any{"ok": true}, nil
}
