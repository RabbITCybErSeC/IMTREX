package server

import (
	"context"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/report"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

const readinessPingTimeout = 2 * time.Second

type systemService struct {
	server      *Server
	updateCache *updateStatusCache
}

func newSystemService(server *Server) *systemService {
	return &systemService{server: server, updateCache: &updateStatusCache{}}
}

func (service *systemService) Health(token string) api.HealthResponse {
	if service.server != nil && len(service.server.jwtKey) > 0 && service.server.VerifyToken(token) {
		return api.HealthResponse{
			OK:      true,
			Service: "imtrex",
			Version: BuildVersion,
		}
	}
	return api.HealthResponse{OK: true}
}

func (service *systemService) Stats(taskID string) (map[string]any, error) {
	out := map[string]any{
		"engine_mode":    "idle",
		"llm_configured": service.server != nil && service.server.engine != nil && service.server.engine.Ready(),
	}
	if service.server == nil || service.server.m == nil {
		if taskID != "" && taskID != "active" {
			return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
		}
		return out, nil
	}

	if tr := service.server.m.Traffic(); tr != nil {
		count, _ := tr.Count()
		out["traffic"] = count
		out["traffic_enabled"] = true
	}
	if counts, err := service.server.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, count := range counts {
			total += count
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	task := service.server.m.ResolveTask(taskID)
	if task == nil {
		if taskID != "" && taskID != "active" {
			return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
		}
		return out, nil
	}

	out["llm_configured"] = service.server.engine.ReadyFor(task)
	explorationStats, _ := task.Store.Stats()
	out["exploration"] = explorationStats

	intents, _ := task.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, intent := range intents {
		if intent.State == "running" {
			inFlight++
		}
	}
	goals, _ := task.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, goal := range goals {
		if goal.State == "met" {
			goalsMet++
		}
	}

	lastActivity := service.server.engine.LastActivity(task.ID)
	paused := service.server.engine.IsPaused(task.ID)
	activeCalls := service.server.engine.ActiveLLMCalls(task.ID)
	running := service.server.engine.ReadyFor(task) && service.server.engine.Started(task.ID) && !paused
	// Only a persisted running intent without an active LLM call counts as stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && lastActivity > 0 && time.Now().Unix()-lastActivity > 120

	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode
	out["active_task"] = map[string]any{
		"id":            task.ID,
		"description":   task.Description,
		"goal":          task.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": lastActivity,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	return out, nil
}

func (service *systemService) Logs(since int64, limit int) api.LogsResponse {
	lines, cursor := logSink.recent(since, limit)
	return api.LogsResponse{Items: lines, Cursor: cursor}
}

func (service *systemService) LogsHistory(before int64, limit int) (api.LogsHistoryResponse, error) {
	if service.server.m.pg == nil {
		return api.LogsHistoryResponse{Items: []api.LogLine{}, HasMore: false}, nil
	}
	if limit > 500 {
		limit = 500
	}
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = service.server.m.pg.RecentLogs(limit)
	} else {
		rows, err = service.server.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		return api.LogsHistoryResponse{}, &api.ServiceError{Cause: err}
	}
	items := make([]api.LogLine, 0, len(rows))
	for _, row := range rows {
		items = append(items, api.LogLine{
			DBID:  row.ID,
			TS:    row.CreatedAt.Format(time.RFC3339),
			Level: row.Level,
			Tag:   row.Tag,
			Text:  row.Text,
		})
	}
	return api.LogsHistoryResponse{Items: items, HasMore: len(rows) == limit}, nil
}

func (service *systemService) StreamLogs(since int64) ([]api.LogLine, int64, <-chan api.LogLine, func()) {
	// Subscribe before reading recent lines so events emitted concurrently are not lost.
	ch, unsubscribe := logSink.subscribe()
	lines, cursor := logSink.recent(since, 1000)
	return lines, cursor, ch, unsubscribe
}

func (service *systemService) Audit(taskID string) (*api.AuditResponse, error) {
	task := service.server.m.ResolveTask(taskID)
	if task == nil {
		return nil, nil
	}
	return &api.AuditResponse{
		Entries:      task.Guard.Audit(),
		Attributions: task.Guard.Attributions(),
	}, nil
}

func (service *systemService) RunGC() int {
	return 0
}

func (service *systemService) Report(taskID string) (string, error) {
	task := service.server.m.ResolveTask(taskID)
	if task == nil {
		return "", &api.ServiceError{Kind: api.ErrNotFound, Message: "no active task"}
	}
	findings, _ := task.Store.ListByKind(db.KindFinding, 1000)
	counts := map[string]int{}
	for _, assetType := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		nodes, _ := service.server.m.Assets().QueryByType(assetType, 100000, 0)
		if len(nodes) > 0 {
			counts[assetType] = len(nodes)
		}
	}
	return report.Markdown(report.Input{
		Title:       task.Description,
		Goal:        task.Goal,
		GeneratedAt: time.Now(),
		AssetCounts: counts,
		Findings:    findings,
	}), nil
}

func (service *systemService) Ready(ctx context.Context) bool {
	if service == nil || service.server == nil {
		return false
	}
	pg := service.server.pgDB()
	if pg == nil {
		return false
	}
	pingContext, cancel := context.WithTimeout(ctx, readinessPingTimeout)
	defer cancel()
	return pg.PingContext(pingContext) == nil
}

var defaultUpdateStatusCache = &updateStatusCache{}

func (service *systemService) UpdateStatus(ctx context.Context) api.UpdateStatusResponse {
	current := BuildVersion
	if service == nil {
		return api.UpdateStatusResponse{Current: current}
	}
	cache := service.updateCache
	if cache == nil {
		cache = defaultUpdateStatusCache
	}
	proxy := ""
	if service.server != nil && service.server.m != nil {
		proxy = service.server.m.GlobalProxy()
	}
	return cache.status(ctx, current, proxy)
}
