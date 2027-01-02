package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/egress"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/internal/urlguard"
	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

const (
	settingTrafficRetentionDays = "traffic_retention_days"
	defaultTrafficRetentionDays = 0
	settingNoiseProfile         = egress.SettingNoiseProfile
)

// CommandsSettingsService implements commands, LLM records, token usage, and
// runtime settings operations for the Gin API layer.
type commandsSettingsService struct {
	server *Server
}

func newCommandsSettingsService(server *Server) *commandsSettingsService {
	service := &commandsSettingsService{server: server}
	if server != nil && server.m != nil && server.m.pg != nil {
		notify.SetRenderLimits(
			notifySummaryMaxRunesSetting(server.m.pg),
			notifyAssetsMaxShownSetting(server.m.pg),
		)
	}
	if server != nil && server.m != nil {
		if tr := server.m.Traffic(); tr != nil {
			pg := server.m.pg
			tr.StartRetentionSweep(time.Hour, func() int { return trafficRetentionDaysSetting(pg) })
		}
		syncNoiseProfileSetting(server)
	} else {
		egress.ClearActiveProfile()
	}
	return service
}

func syncNoiseProfileSetting(server *Server) {
	if server == nil || server.m == nil || server.m.pg == nil {
		egress.ClearActiveProfile()
		return
	}
	raw, ok, err := server.m.pg.GetSetting(settingNoiseProfile)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		egress.ClearActiveProfile()
		return
	}
	if !egress.SetActiveProfile(raw) {
		egress.ClearActiveProfile()
	}
}

// trafficRetentionDaysSetting reads the age-based retention window. Zero (the
// default) keeps traffic forever; invalid or negative stored values fall back
// to the default.
func trafficRetentionDaysSetting(pg *db.DB) int {
	if pg == nil {
		return defaultTrafficRetentionDays
	}
	raw, ok, err := pg.GetSetting(settingTrafficRetentionDays)
	if err != nil || !ok {
		return defaultTrafficRetentionDays
	}
	days, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || days < 0 {
		return defaultTrafficRetentionDays
	}
	return days
}

func notifySummaryMaxRunesSetting(pg *db.DB) int {
	return notifyIntSetting(pg, notify.SettingNotifySummaryMaxRunes, notify.DefaultSummaryMaxRunes, notify.SummaryMaxRunesLimit)
}

func notifyAssetsMaxShownSetting(pg *db.DB) int {
	return notifyIntSetting(pg, notify.SettingNotifyAssetsMaxShown, notify.DefaultAssetsMaxShown, notify.AssetsMaxShownLimit)
}

func notifyIntSetting(pg *db.DB, key string, fallback, maxValue int) int {
	if pg == nil {
		return fallback
	}
	raw, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 || n > maxValue {
		return fallback
	}
	return n
}

func (service *commandsSettingsService) ListCommands(task string, keyword string, page int, size int) (any, int64, error) {
	records, total, err := service.server.m.PG().ListCommands(commandTaskFilter(task), keyword, page, size)
	if err != nil {
		return nil, 0, &api.ServiceError{Cause: err}
	}
	return records, int64(total), nil
}

func (service *commandsSettingsService) ToolStats(task string, keyword string) (any, error) {
	pg := service.server.m.PG()
	if pg == nil {
		return []db.ToolStat{}, nil
	}
	stats, err := pg.ToolStats(commandTaskFilter(task), keyword)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return stats, nil
}

func (service *commandsSettingsService) ListLLMRecords(model string, session string, task string, page int, size int) (any, int64, error) {
	records, total, err := service.server.m.PG().ListLLMRecords(model, session, task, page, size)
	if err != nil {
		return nil, 0, &api.ServiceError{Cause: err}
	}
	return records, int64(total), nil
}

func (service *commandsSettingsService) DeleteLLMRecords(task string) (int64, error) {
	trimmed := strings.TrimSpace(task)
	if trimmed == "" {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "missing task"}
	}
	deleted, err := service.server.m.PG().DeleteLLMRecords(trimmed)
	if err != nil {
		return 0, &api.ServiceError{Cause: err}
	}
	return deleted, nil
}

func (service *commandsSettingsService) LLMTasks() (any, error) {
	tasks, err := service.server.m.PG().LLMTasks()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return tasks, nil
}

func (service *commandsSettingsService) TokenByModel(task string) (any, error) {
	trimmed := strings.TrimSpace(task)
	if trimmed == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "missing task"}
	}
	pg := service.server.m.PG()
	if pg == nil {
		return []db.ModelTokenStat{}, nil
	}
	models, err := pg.TokenByModel(trimmed)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return models, nil
}

func (service *commandsSettingsService) GetLLMRecord(id string) (any, error) {
	record, err := service.server.m.PG().GetLLMRecord(id)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "not found", Cause: err}
	}
	return record, nil
}

func (service *commandsSettingsService) UsageStats(days int) (any, any, error) {
	pg := service.server.m.PG()
	if pg == nil {
		return []db.ProfileUsage{}, []db.ProfileDayUsage{}, nil
	}
	byProfile, err := pg.UsageByProfile()
	if err != nil {
		return nil, nil, &api.ServiceError{Cause: err}
	}
	daily, err := pg.UsageDaily(days)
	if err != nil {
		return nil, nil, &api.ServiceError{Cause: err}
	}
	return byProfile, daily, nil
}

func (service *commandsSettingsService) GetSettings() map[string]any {
	return service.withNotifyLimits(service.server.settingsPayload())
}

func (service *commandsSettingsService) withNotifyLimits(payload map[string]any) map[string]any {
	if payload == nil {
		payload = map[string]any{}
	}
	var pg *db.DB
	if service.server != nil && service.server.m != nil {
		pg = service.server.m.pg
	}
	payload[settingNotifySummaryMaxRunes] = notifySummaryMaxRunesSetting(pg)
	payload[settingNotifyAssetsMaxShown] = notifyAssetsMaxShownSetting(pg)
	payload[settingTrafficRetentionDays] = trafficRetentionDaysSetting(pg)
	payload[settingNoiseProfile] = egress.ActiveProfile().Name
	return payload
}

func (service *commandsSettingsService) NoiseStatus() (any, error) {
	active := egress.ActiveProfile()
	return map[string]any{
		"profile":  active.Name,
		"limits":   active,
		"profiles": egress.ProfileList(),
		"hosts":    egress.Default().Stats(),
	}, nil
}

func (service *commandsSettingsService) UpdateSettings(req api.UpdateSettingsRequest) (map[string]any, error) {
	manager := service.server.m
	if req.ConstraintsInjectPlanner != nil {
		if err := manager.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := manager.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NoaCompaction != nil {
		if err := manager.SetNoaCompaction(*req.NoaCompaction); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NotifyEnabled != nil {
		if err := manager.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NotifyBaseURL != nil {
		// Trim trailing slash so back-links do not produce double-slash paths.
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the back-link address must start with http:// or https://"}
		}
		if err := manager.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NotifyDigestMins != nil {
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the digest period must be between 1 and 1440 minutes"}
		}
		if err := manager.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NotifySummaryMaxRunes != nil {
		if *req.NotifySummaryMaxRunes < 0 || *req.NotifySummaryMaxRunes > notify.SummaryMaxRunesLimit {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("notify_summary_max_runes must be between 0 and %d", notify.SummaryMaxRunesLimit)}
		}
		if err := manager.pg.SetSetting(settingNotifySummaryMaxRunes, strconv.Itoa(*req.NotifySummaryMaxRunes)); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NotifyAssetsMaxShown != nil {
		if *req.NotifyAssetsMaxShown < 0 || *req.NotifyAssetsMaxShown > notify.AssetsMaxShownLimit {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("notify_assets_max_shown must be between 0 and %d", notify.AssetsMaxShownLimit)}
		}
		if err := manager.pg.SetSetting(settingNotifyAssetsMaxShown, strconv.Itoa(*req.NotifyAssetsMaxShown)); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NotifySummaryMaxRunes != nil || req.NotifyAssetsMaxShown != nil {
		notify.SetRenderLimits(
			notifySummaryMaxRunesSetting(manager.pg),
			notifyAssetsMaxShownSetting(manager.pg),
		)
	}
	if req.Workers != nil {
		if err := manager.SetWorkers(*req.Workers); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Partial PUT falls back to current values so changing one does not reset the other.
		currentOn, currentLimit := manager.ConcurrencyLimit()
		if currentLimit == 0 {
			currentLimit = defaultConcurrencyLimit
		}
		enabled, limit := currentOn, currentLimit
		if req.ConcurrencyEnabled != nil {
			enabled = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := manager.SetConcurrency(enabled, limit); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
		go service.server.reconcileConcurrency()
	}
	if req.PythonInterp != nil {
		if err := manager.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.LLMRecord != nil {
		if err := manager.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}

	changed := false
	if req.LLMPoolEnabled != nil {
		if err := manager.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		changed = true
	}
	if req.LLMPoolBindFallback != nil {
		if err := manager.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		service.server.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := manager.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.TrafficCapture != nil {
		if err := manager.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		changed = true
	}
	if req.TrafficRetentionDays != nil {
		if *req.TrafficRetentionDays < 0 {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: settingTrafficRetentionDays + " must be 0 or greater"}
		}
		if err := manager.pg.SetSetting(settingTrafficRetentionDays, strconv.Itoa(*req.TrafficRetentionDays)); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
	}
	if req.NoiseProfile != nil {
		profile, ok := egress.ParseProfile(*req.NoiseProfile)
		if !ok {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "noise_profile must be one of off, quiet, balanced, aggressive"}
		}
		if err := manager.pg.SetSetting(settingNoiseProfile, profile.Name); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		egress.SetActiveProfile(profile.Name)
	}
	if req.GlobalProxy != nil {
		incomingProxy := strings.TrimSpace(*req.GlobalProxy)
		existingProxy := manager.GlobalProxy()
		if incomingProxy == "" || !urlguard.IsMaskedProxyURL(incomingProxy) || incomingProxy != urlguard.MaskProxyURL(existingProxy) {
			if err := applyManualGlobalProxy(manager, *req.GlobalProxy); err != nil {
				return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
			}
			changed = true
		}
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		enabled, backend, _, _, storedWebSearchProxy := manager.WebSearch()
		if req.WebSearchEnabled != nil {
			enabled = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		webSearchProxy := req.WebSearchProxy
		if webSearchProxy != nil {
			incomingProxy := strings.TrimSpace(*webSearchProxy)
			if incomingProxy != "" && urlguard.IsMaskedProxyURL(incomingProxy) && incomingProxy == urlguard.MaskProxyURL(storedWebSearchProxy) {
				webSearchProxy = nil
			}
		}
		if err := manager.SetWebSearch(enabled, backend, req.BraveKey, req.TavilyKey, webSearchProxy); err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		changed = true
	}
	if changed {
		service.server.cfgMu.Lock()
		cfg, llmOn := service.server.llmCfg, service.server.llmOn
		service.server.cfgMu.Unlock()
		if llmOn {
			if err := service.server.applyLLM(cfg); err != nil {
				return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "provider init failed: " + err.Error(), Cause: err}
			}
		}
	}
	return service.withNotifyLimits(service.server.settingsPayload()), nil
}

func (service *commandsSettingsService) TestWebSearch(ctx context.Context, req api.TestWebSearchRequest) (map[string]any, error) {
	manager := service.server.m
	_, backend, storedBraveKey, storedTavilyKey, storedProxy := manager.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	storedProxy = strings.TrimSpace(storedProxy)
	proxy := strings.TrimSpace(req.Proxy)
	if proxy != "" && urlguard.IsMaskedProxyURL(proxy) && proxy == urlguard.MaskProxyURL(storedProxy) {
		proxy = storedProxy
	}
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}

	usingStoredSecret := false
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "brave-free":
		usingStoredSecret = strings.TrimSpace(req.BraveKey) == "" && strings.TrimSpace(storedBraveKey) != ""
	case "tavily":
		usingStoredSecret = strings.TrimSpace(req.TavilyKey) == "" && strings.TrimSpace(storedTavilyKey) != ""
	case deepSeekWebSearchBackend:
		usingStoredSecret = true
	}
	if usingStoredSecret && proxy != "" && proxy != storedProxy {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "cannot override proxy when reusing a stored API key"}
	}
	if err := validateEgressURL(ctx, proxy, true); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid proxy: " + err.Error(), Cause: err}
	}

	cfg := actool.WebSearchConfig{
		Backend:      backend,
		BraveAPIKey:  braveKey,
		TavilyAPIKey: tavilyKey,
		Proxy:        proxy,
	}
	wall := 30 * time.Second
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = manager.deepSeekSearchCreds()
		if err := validateEgressURL(ctx, cfg.DeepSeekBaseURL, false); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid base_url: " + err.Error(), Cause: err}
		}
		wall = 120 * time.Second
		// Vague queries like "test" cause DeepSeek to skip web search and answer directly.
		probeQuery = "DeepSeek company official website"
	}

	probeCtx, cancel := context.WithTimeout(ctx, wall)
	defer cancel()
	results, err := actool.WebSearchProbe(probeCtx, cfg, probeQuery, 3)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error(), "backend": backend}, nil
	}
	if len(results) == 0 {
		return map[string]any{"ok": false, "error": "the search returned 0 results (it may be rate-limited, or the proxy is unreachable)", "backend": backend}, nil
	}
	return map[string]any{"ok": true, "count": len(results), "backend": backend}, nil
}

func (service *commandsSettingsService) DetectPython() (string, error) {
	pythonPath := detectPython()
	if pythonPath == "" {
		return "", &api.ServiceError{Kind: api.ErrNotFound, Message: "no python was detected (neither python3 nor python is on PATH)"}
	}
	if err := service.server.m.pg.SetSetting(settingPythonInterp, pythonPath); err != nil {
		return "", &api.ServiceError{Cause: err}
	}
	return pythonPath, nil
}
