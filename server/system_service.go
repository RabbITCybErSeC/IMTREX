package server

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/report"
	"github.com/RabbITCybErSeC/IMTREX/selfupdate"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

type systemService struct {
	server *Server
}

func newSystemService(server *Server) *systemService {
	return &systemService{server: server}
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

func (service *systemService) CheckUpdate(ctx context.Context, force bool) api.UpdateCheckResponse {
	current := BuildVersion
	mode := "binary"
	if selfupdate.InDocker() {
		mode = "docker"
	}
	boot := bootUpdateState()
	resp := api.UpdateCheckResponse{
		Current:    current,
		Mode:       mode,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		HasBackup:  selfupdate.HasBackup(),
		Repo:       selfupdate.Repo,
		BootNotice: boot.Detail,
		RolledBack: boot.RolledBack,
	}

	client := selfupdate.NewClient(service.globalProxy())
	rel, err := relCache.get(ctx, client, force)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}

	latest := rel.TagName
	notes := rel.Body
	htmlURL := rel.HTMLURL
	asset := selfupdate.AssetName(latest, runtime.GOOS, runtime.GOARCH)
	resp.Latest = &latest
	resp.Notes = &notes
	resp.HTMLURL = &htmlURL
	resp.Asset = &asset
	if !rel.PublishedAt.IsZero() {
		publishedAt := rel.PublishedAt.Format(time.RFC3339)
		resp.PublishedAt = &publishedAt
	}

	if matchedAsset, ok := rel.FindAsset(asset); ok {
		available := true
		size := matchedAsset.Size
		resp.AssetAvailable = &available
		resp.Size = &size
	} else {
		available := false
		resp.AssetAvailable = &available
	}

	cmp, comparable := selfupdate.CompareVersions(current, latest)
	hasUpdate := comparable && cmp < 0
	resp.Comparable = &comparable
	resp.HasUpdate = &hasUpdate
	if !comparable {
		reason := fmt.Sprintf("the current version %q is not a formal release, so one-click update is disabled", current)
		resp.Reason = &reason
	}
	return resp
}

func (service *systemService) ApplyUpdate(ctx context.Context) (string, error) {
	current := BuildVersion
	client := selfupdate.NewClient(service.globalProxy())
	rel, err := relCache.get(ctx, client, false)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUpstream, Message: err.Error(), Cause: err}
	}
	cmp, comparable := selfupdate.CompareVersions(current, rel.TagName)
	if !comparable {
		return "", &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("the current version %q is not a formal release, so one-click update is disabled", current),
		}
	}
	if cmp >= 0 {
		return "", &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("you are already on the latest version %s", current),
		}
	}
	if !updHub.begin(rel.TagName) {
		return "", &api.ServiceError{Kind: api.ErrConflict, Message: "an update is already in progress"}
	}

	stageCtx := context.Background()
	if service.server != nil && service.server.ctx != nil {
		// Use the server lifecycle context so client disconnect after 202 does not abort the download.
		stageCtx = service.server.ctx
	}
	go func() {
		stageErr := selfupdate.Stage(stageCtx, client, rel, current, func(phase selfupdate.Phase, percent int, msg string) {
			updHub.publish(phase, percent, msg)
		})
		updHub.finish(stageErr)
		if stageErr != nil {
			log.Printf("[update] the update failed: %v", stageErr)
			return
		}
		log.Printf("[update] %s -> %s staged, exiting shortly to complete the swap", current, rel.TagName)
		time.Sleep(1500 * time.Millisecond)
		requestRestart()
	}()

	return rel.TagName, nil
}

func (service *systemService) RollbackUpdate() error {
	if _, running := updHub.snapshot(); running {
		return &api.ServiceError{Kind: api.ErrConflict, Message: "an update is in progress, so it cannot roll back"}
	}
	if err := selfupdate.Rollback(); err != nil {
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	log.Printf("[update] manually rolled back to the previous version, exiting shortly to complete the switch")
	go func() {
		time.Sleep(500 * time.Millisecond)
		requestRestart()
	}()
	return nil
}

func (service *systemService) StreamUpdate() (api.UpdateProgress, <-chan api.UpdateProgress, func()) {
	ch, unsubscribe := updHub.subscribe()
	current, _ := updHub.snapshot()
	return current, ch, unsubscribe
}

func (service *systemService) globalProxy() string {
	return service.server.m.GlobalProxy()
}
