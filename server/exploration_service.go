package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/sharedbrowser"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
)

// ExplorationService implements exploration graph, activity SSE, token stats,
// and recorded traffic operations for the Gin API layer.
type explorationService struct {
	server *Server
}

func newExplorationService(server *Server) *explorationService {
	if server != nil && server.m != nil {
		if trafficStore := server.m.Traffic(); trafficStore != nil {
			trafficStore.EnsureReplayNonceStripping()
		}
	}
	return &explorationService{server: server}
}

func (service *explorationService) Frontier(taskQuery string, limit int) any {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return []any{}
	}
	frontier, _ := task.Store.Frontier(limit)
	return taskNodeDTOs(frontier)
}

func (service *explorationService) Intents(taskQuery string, limit int, before int64, hasBefore bool, hasPage bool) (any, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return []any{}, nil
	}
	cappedLimit := min(limit, 500)
	if !hasBefore && !hasPage {
		intents, err := task.Store.ListByKind(db.KindIntent, cappedLimit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", task.ID, cappedLimit, err)
			return nil, &api.ServiceError{Cause: err}
		}
		return taskNodeDTOs(intents), nil
	}

	items, hasMore, err := taskIntentHistoryPage(task.Store, before, cappedLimit, false, "")
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", task.ID, before, cappedLimit, err)
		return nil, &api.ServiceError{Cause: err}
	}
	sources, err := task.Store.DirectSourceStores()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	for _, source := range sources {
		sourceItems, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, cappedLimit, true, source.Task.TaskID)
		if sourceErr != nil {
			return nil, &api.ServiceError{Cause: sourceErr}
		}
		items = append(items, sourceItems...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Seq > items[j].Seq })
	if len(items) > cappedLimit {
		items = items[:cappedLimit]
		hasMore = true
	}
	return map[string]any{"items": taskNodeDTOs(items), "has_more": hasMore}, nil
}

func (service *explorationService) Graph(taskQuery string) (map[string]any, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return map[string]any{"nodes": []any{}, "edges": []any{}}, nil
	}
	nodes, err := task.Store.Nodes(2000)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	edges, err := task.Store.Edges(5000)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	sources, err := task.Store.DirectSourceStores()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			return nil, &api.ServiceError{Cause: nodeErr}
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			return nil, &api.ServiceError{Cause: edgeErr}
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	return map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)}, nil
}

func (service *explorationService) Nodes(query api.ExplorationNodesQuery) (map[string]any, error) {
	task := service.server.m.ResolveTask(query.Task)
	if task == nil {
		return map[string]any{
			"items": []any{}, "total": 0, "page": query.Page, "size": query.Size,
			"edges": []any{}, "refs": map[string]any{},
		}, nil
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(query.Kind),
		States: csvValues(query.State),
		Query:  query.Keyword,
		Asc:    query.Order == "asc",
	}
	nodes, total, err := task.Store.NodesPage(filter, query.Page, query.Size)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	ids := make([]string, 0, len(nodes))
	onPage := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		ids = append(ids, node.ID)
		onPage[node.ID] = true
	}
	edges, err := task.Store.EdgesTouching(ids)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	neighbourSet := map[string]bool{}
	for _, edge := range edges {
		if !onPage[edge.From] {
			neighbourSet[edge.From] = true
		}
		if !onPage[edge.To] {
			neighbourSet[edge.To] = true
		}
	}
	neighbourIDs := make([]string, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := task.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, node := range neighbours {
		refs[node.ID] = taskNodeDTO(node)
	}
	return map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   query.Page,
		"size":   query.Size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": service.server.nodeAnchoredAssets(task, append(ids, neighbourIDs...)),
	}, nil
}

func (service *explorationService) Activity(taskQuery string, since int64, limit int, intentID *string) (any, int64, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return []any{}, 0, nil
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentID != nil {
		items, cursor, err = task.Store.ActivityListWithSources(*intentID, since, limit)
	} else {
		items, cursor, err = task.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", task.ID, since, limit, intentID, err)
		return nil, 0, &api.ServiceError{Cause: err}
	}
	return activityDTOs(items), cursor, nil
}

func (service *explorationService) ActivityHistory(taskQuery string, session string, before int64, limit int) (map[string]any, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	filter, ok := parseActivitySession(session)
	if !ok {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad session"}
	}
	if filter.Main && filter.MainSeg == nil {
		seg, err := task.Store.CurrentMainSeg()
		if err != nil {
			return nil, &api.ServiceError{Cause: err}
		}
		filter.MainSeg = &seg
	}
	cappedLimit := min(limit, 500)
	store, sourceTaskID, err := activitySessionStore(task, filter)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if store == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "session not found"}
	}
	// Keep the SSE join cursor on the local task even when viewing an inherited session.
	snapshot, err := task.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", task.ID, session, err)
		return nil, &api.ServiceError{Cause: err}
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID != "" {
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, cappedLimit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, cappedLimit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", task.ID, session, before, cappedLimit, err)
		return nil, &api.ServiceError{Cause: err}
	}
	if sourceTaskID != "" {
		for index := range items {
			items[index].SourceTaskID = sourceTaskID
			items[index].Inherited = true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].Seq
	}
	return map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	}, nil
}

func (service *explorationService) MainSessions(taskQuery string) (any, int, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return nil, 0, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	list, err := task.Store.ListMainSessions()
	if err != nil {
		return nil, 0, &api.ServiceError{Cause: err}
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq
	}
	return list, current, nil
}

func (service *explorationService) NewMainSession(taskQuery string) (map[string]any, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	if service.server.engine.IsDeleting(task.ID) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a new session cannot be created"}
	}
	session, err := task.Store.NewMainSession()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return map[string]any{
		"seq":        session.Seq,
		"created_at": rfc3339(session.CreatedAt),
		"current":    session.Seq,
	}, nil
}

func (service *explorationService) StreamActivity(taskQuery string, intentID *string) (*api.ActivityStreamSession, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	// Subscribe before replaying DB backlog so events arriving mid-replay are buffered.
	updates, unsubscribe := service.server.engine.Broadcaster().Subscribe(task.ID)
	return &api.ActivityStreamSession{
		ReplayBatch: func(since int64, batchSize int) ([]api.ActivitySSEEvent, int64, error) {
			items, cursor, err := task.Store.ActivityList(intentID, since, batchSize)
			if err != nil {
				log.Printf("[activity/stream] task=%s replay since=%d: %v", task.ID, since, err)
				return nil, since, err
			}
			events := make([]api.ActivitySSEEvent, 0, len(items))
			for _, item := range items {
				payload, _ := json.Marshal(activityDTO(item))
				events = append(events, api.ActivitySSEEvent{ID: item.Seq, Data: payload})
			}
			return events, cursor, nil
		},
		Updates: updates,
		Format: func(item db.Activity) (api.ActivitySSEEvent, bool) {
			if intentID != nil && (item.NodeID == nil || *item.NodeID != *intentID) {
				return api.ActivitySSEEvent{}, false
			}
			payload, _ := json.Marshal(activityDTO(item))
			return api.ActivitySSEEvent{ID: item.Seq, Data: payload}, true
		},
		Unsubscribe: unsubscribe,
	}, nil
}

func (service *explorationService) ActivityDetail(taskQuery string, seq int64) (string, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return "", &api.ServiceError{Kind: api.ErrNotFound, Message: "no task"}
	}
	detail, err := taskActivityDetail(task, seq)
	if err != nil {
		return "", &api.ServiceError{Cause: err}
	}
	return detail, nil
}

func (service *explorationService) TokenStats(taskQuery string) (map[string]any, error) {
	task := service.server.m.ResolveTask(taskQuery)
	if task == nil {
		return map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		}, nil
	}
	stats, err := task.Store.TokenStatsByWorker()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	sessions, err := task.Store.TokenStatsBySession()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	total, err := task.Store.TokenTotal()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return map[string]any{
		"workers":  stats,
		"sessions": sessions,
		"total":    tokenTotalDTO(total),
	}, nil
}

func (service *explorationService) TokenDailyStats(days int) (any, error) {
	if service.server.m.pg == nil {
		return []any{}, nil
	}
	buckets, err := service.server.m.pg.TokenDailyAll(days)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	return buckets, nil
}

func (service *explorationService) ConversationTokens() (any, error) {
	if service.server.m.pg == nil {
		return []any{}, nil
	}
	rows, err := service.server.m.pg.ConversationTokenSummaries()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return rows, nil
}

func (service *explorationService) GetTraffic(query api.TrafficPageQuery) map[string]any {
	trafficStore := service.server.m.Traffic()
	enabled := service.server.m.TrafficEnabled()
	proxy := service.server.m.ProxyAddr()
	if !enabled {
		proxy = maskTrafficProxyPassword(proxy)
	}
	if trafficStore == nil {
		payload := map[string]any{"enabled": false, "exchanges": []any{}}
		if proxy != "" {
			payload["proxy"] = proxy
		}
		return payload
	}
	exchanges, matched, _ := trafficStore.Page(traffic.PageQuery{
		Host:    query.Host,
		Method:  query.Method,
		Query:   query.Keyword,
		Body:    query.Body,
		Path:    query.Path,
		Status:  query.Status,
		RespMin: query.RespMin,
		RespMax: query.RespMax,
		Sort:    query.Sort,
		Order:   query.Order,
		TaskID:  query.TaskID,
	}, query.Page, query.Size)
	count, _ := trafficStore.Count()
	return map[string]any{
		"enabled":   enabled,
		"proxy":     proxy,
		"count":     count,
		"total":     matched,
		"page":      query.Page,
		"size":      query.Size,
		"exchanges": trafficDTOs(exchanges),
	}
}

const maskedTrafficProxyPassword = "**masked**"

// maskTrafficProxyPassword hides only the password portion of a proxy URL so
// GET /api/traffic can describe the capture-off egress path without exposing
// credentials.
func maskTrafficProxyPassword(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.User == nil {
		return trimmed
	}
	if _, hasPassword := parsed.User.Password(); !hasPassword {
		return trimmed
	}
	username := parsed.User.Username()
	parsed.User = nil
	prefix := parsed.Scheme + "://"
	protected := ":" + maskedTrafficProxyPassword + "@"
	return prefix + url.User(username).String() + protected + strings.TrimPrefix(parsed.String(), prefix)
}

func (service *explorationService) IngestTrafficCapture(ctx context.Context, batch sharedbrowser.CaptureBatch) (int, error) {
	if service == nil || service.server == nil || service.server.m == nil {
		return 0, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic capture is unavailable"}
	}
	store := service.server.m.Traffic()
	if store == nil {
		return 0, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic capture is unavailable"}
	}
	imported := 0
	for _, exchange := range batch.Exchanges {
		rec := traffic.ExternalExchange{
			TS: exchange.Timestamp, TaskID: batch.TaskID, Method: exchange.Method, URL: exchange.URL,
			Status: exchange.Status, ContentType: exchange.ContentType,
			ReqBody: []byte(exchange.RequestBody), RespBody: []byte(exchange.ResponseBody),
			ReqHeaders: headerMapToHTTP(exchange.RequestHeaders), RespHeaders: headerMapToHTTP(exchange.ResponseHeaders),
		}
		if rec.TS == 0 {
			rec.TS = batch.CapturedAt
		}
		if err := store.RecordExternal(rec); err != nil {
			return imported, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
		imported++
	}
	return imported, nil
}

func headerMapToHTTP(values map[string]string) http.Header {
	if len(values) == 0 {
		return nil
	}
	header := make(http.Header, len(values))
	for key, value := range values {
		header.Set(key, value)
	}
	return header
}

func (service *explorationService) GetTrafficStream(query api.TrafficStreamQuery) (map[string]any, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return map[string]any{"messages": []traffic.StreamMessage{}, "cursor": int64(0)}, nil
	}
	messages, cursor := trafficStore.StreamMessages(traffic.StreamQuery{
		Since:     query.Since,
		Direction: query.Direction,
		TaskID:    query.TaskID,
		Limit:     query.Limit,
	})
	if messages == nil {
		messages = []traffic.StreamMessage{}
	}
	return map[string]any{"messages": messages, "cursor": cursor}, nil
}

func (service *explorationService) RunTrafficRetention() (int64, int, error) {
	return service.RunTrafficRetentionDays(-1)
}

func (service *explorationService) RunTrafficRetentionDays(overrideDays int) (int64, int, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return 0, 0, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	days := overrideDays
	if days < 0 {
		days = trafficRetentionDaysSetting(service.server.m.pg)
	}
	if days <= 0 {
		return 0, 0, nil
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	deleted, err := trafficStore.DeleteOlderThan(cutoff)
	if err != nil {
		return 0, days, &api.ServiceError{Cause: err}
	}
	return deleted, days, nil
}

func (service *explorationService) GetTrafficHosts() (any, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return []any{}, nil
	}
	hosts, err := trafficStore.Hosts()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return hosts, nil
}

func (service *explorationService) DeleteTraffic(host string) (int64, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return 0, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "missing host"}
	}
	deleted, err := trafficStore.DeleteHost(trimmed)
	if err != nil {
		return 0, &api.ServiceError{Cause: err}
	}
	return int64(deleted), nil
}

func (service *explorationService) DeleteTrafficHosts(rawHosts []string) (int64, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return 0, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	hosts := make([]string, 0, len(rawHosts))
	for _, host := range rawHosts {
		if trimmed := strings.TrimSpace(host); trimmed != "" {
			hosts = append(hosts, trimmed)
		}
	}
	if len(hosts) == 0 {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "missing hosts"}
	}
	deleted, err := trafficStore.DeleteHostsExact(hosts)
	if err != nil {
		return 0, &api.ServiceError{Cause: err}
	}
	return int64(deleted), nil
}

func (service *explorationService) DeleteAllTraffic() (int64, int64, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return 0, 0, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	deleted, reclaimed, err := trafficStore.DeleteAll()
	if err != nil {
		return 0, 0, &api.ServiceError{Cause: err}
	}
	return int64(deleted), reclaimed, nil
}

func (service *explorationService) GetTrafficExchange(id string) (any, any, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	if id == "" {
		return nil, nil, &api.ServiceError{Kind: api.ErrValidation, Message: "missing id"}
	}
	reqData, respData, err := trafficStore.Get(id)
	if err != nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
	}
	return reqData, respData, nil
}

func (service *explorationService) GetTrafficBlob(hash string) (io.ReadCloser, int64, error) {
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return nil, 0, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	trimmed := strings.TrimSpace(hash)
	if trimmed == "" {
		return nil, 0, &api.ServiceError{Kind: api.ErrValidation, Message: "missing hash"}
	}
	reader, size, err := trafficStore.Blob(trimmed)
	if err != nil {
		return nil, 0, &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
	}
	return reader, size, nil
}
