package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/sharedbrowser"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
	"github.com/gin-gonic/gin"
)

const (
	maxTrafficCaptureBodyBytes = 32 << 20
	maxTrafficCaptureExchanges = 500
)

// ExplorationService defines business operations for exploration graph, activity
// streaming, token statistics, and recorded traffic.
type ExplorationService interface {
	Frontier(task string, limit int) any
	Intents(task string, limit int, before int64, hasBefore bool, hasPage bool) (any, error)
	Graph(task string) (map[string]any, error)
	Nodes(query ExplorationNodesQuery) (map[string]any, error)
	Activity(task string, since int64, limit int, intentID *string) (any, int64, error)
	ActivityHistory(task string, session string, before int64, limit int) (map[string]any, error)
	MainSessions(task string) (any, int, error)
	NewMainSession(task string) (map[string]any, error)
	StreamActivity(task string, intentID *string) (*ActivityStreamSession, error)
	ActivityDetail(task string, seq int64) (string, error)

	TokenStats(task string) (map[string]any, error)
	TokenDailyStats(days int) (any, error)
	ConversationTokens() (any, error)

	GetTraffic(query TrafficPageQuery) map[string]any
	GetTrafficHosts() (any, error)
	DeleteTraffic(host string) (int64, error)
	DeleteTrafficHosts(hosts []string) (int64, error)
	DeleteAllTraffic() (int64, int64, error)
	GetTrafficExchange(id string) (any, any, error)
	GetTrafficBlob(hash string) (io.ReadCloser, int64, error)
}

// ExplorationNodesQuery carries filters and pagination for GET /api/exploration/nodes.
type ExplorationNodesQuery struct {
	Task    string
	Page    int
	Size    int
	Kind    string
	State   string
	Keyword string
	Order   string
}

// TrafficPageQuery carries filters and pagination for GET /api/traffic.
type TrafficPageQuery struct {
	Page    int
	Size    int
	Host    string
	Method  string
	Keyword string
	Body    string
	Path    string
	Status  string
	RespMin int64
	RespMax int64
	Sort    string
	Order   string
	TaskID  string
	Company string
}

// TrafficReplayRequest carries a stored exchange id with optional operator edits.
type TrafficReplayRequest struct {
	ID         string          `json:"id,omitempty"`
	ExchangeID string          `json:"exchange_id,omitempty"`
	Method     string          `json:"method,omitempty"`
	URL        string          `json:"url,omitempty"`
	Headers    json.RawMessage `json:"headers,omitempty"`
	Body       *string         `json:"body,omitempty"`
	BodyBase64 string          `json:"body_base64,omitempty"`
	ApplyRules bool            `json:"apply_rules,omitempty"`
	TaskID     string          `json:"task_id,omitempty"`
}

// TrafficStreamQuery carries filters for GET /api/traffic/stream.
type TrafficStreamQuery struct {
	Direction string
	TaskID    string
	Since     int64
	Limit     int
}

// trafficStreamService is an optional extension for streaming traffic
// messages; simple test doubles that only implement ExplorationService still
// compile and return an empty snapshot.
type trafficStreamService interface {
	GetTrafficStream(query TrafficStreamQuery) (map[string]any, error)
}

// trafficRetentionService is an optional extension for on-demand retention.
type trafficRetentionService interface {
	RunTrafficRetention() (int64, int, error)
}

type trafficRetentionDaysService interface {
	RunTrafficRetentionDays(days int) (int64, int, error)
}

type trafficReplayService interface {
	ReplayTraffic(ctx context.Context, request TrafficReplayRequest) (map[string]any, error)
}

type trafficHARService interface {
	ImportTrafficHAR(raw []byte) (traffic.HARImportResult, error)
	ExportTrafficHAR(ctx context.Context, query TrafficPageQuery) ([]byte, traffic.HARExportMeta, error)
}

type trafficCaptureService interface {
	IngestTrafficCapture(ctx context.Context, batch sharedbrowser.CaptureBatch) (int, error)
}

// ActivitySSEEvent represents one activity record framed for SSE delivery.
type ActivitySSEEvent struct {
	ID   int64
	Data []byte
}

// ActivityStreamSession provides DB backlog replay and live activity updates.
type ActivityStreamSession struct {
	ReplayBatch func(since int64, batchSize int) ([]ActivitySSEEvent, int64, error)
	Updates     <-chan db.Activity
	Format      func(db.Activity) (ActivitySSEEvent, bool)
	Unsubscribe func()
}

// ExplorationHandler adapts Gin requests to ExplorationService.
type ExplorationHandler struct {
	service ExplorationService
}

// NewExplorationHandler creates an ExplorationHandler.
func NewExplorationHandler(service ExplorationService) *ExplorationHandler {
	return &ExplorationHandler{service: service}
}

// RegisterRoutes mounts all 20 exploration, activity, token, and traffic routes onto engine.
func (handler *ExplorationHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/exploration/frontier", handler.frontier)
	engine.GET("/api/exploration/intents", handler.intents)
	engine.GET("/api/exploration/graph", handler.graph)
	engine.GET("/api/exploration/nodes", handler.nodes)
	engine.GET("/api/exploration/activity", handler.activity)
	engine.GET("/api/exploration/activity/history", handler.activityHistory)
	engine.GET("/api/exploration/activity/stream", handler.streamActivity)
	engine.GET("/api/exploration/activity/:seq", handler.activityDetail)
	engine.GET("/api/exploration/main-sessions", handler.mainSessions)
	engine.POST("/api/exploration/main-session/new", handler.newMainSession)

	engine.GET("/api/exploration/tokens", handler.tokenStats)
	engine.GET("/api/tokens/daily", handler.tokenDailyStats)
	engine.GET("/api/tokens/conversations", handler.conversationTokens)

	engine.GET("/api/traffic", handler.getTraffic)
	engine.POST("/api/traffic", handler.postTrafficCapture)
	engine.GET("/api/traffic/stream", handler.getTrafficStream)
	engine.GET("/api/traffic/hosts", handler.getTrafficHosts)
	engine.POST("/api/traffic/retention/run", handler.runTrafficRetention)
	engine.DELETE("/api/traffic", handler.deleteTraffic)
	engine.DELETE("/api/traffic/hosts", handler.deleteTrafficHosts)
	engine.DELETE("/api/traffic/all", handler.deleteAllTraffic)
	engine.GET("/api/traffic/exchange", handler.getTrafficExchange)
	engine.GET("/api/traffic/blob", handler.getTrafficBlob)
	engine.POST("/api/traffic/replay", handler.replayTraffic)
	engine.POST("/api/traffic/import/har", handler.importTrafficHAR)
	engine.GET("/api/traffic/export/har", handler.exportTrafficHAR)
}

func (handler *ExplorationHandler) frontier(ginCtx *gin.Context) {
	limit := queryIntDefault(ginCtx, "limit", 100)
	WriteJSON(ginCtx, http.StatusOK, handler.service.Frontier(ginCtx.Query("task"), limit))
}

func (handler *ExplorationHandler) intents(ginCtx *gin.Context) {
	limit := queryIntDefault(ginCtx, "limit", 300)
	before := int64(queryIntDefault(ginCtx, "before", 0))
	payload, err := handler.service.Intents(
		ginCtx.Query("task"),
		limit,
		before,
		ginCtx.Query("before") != "",
		ginCtx.Query("page") != "",
	)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) graph(ginCtx *gin.Context) {
	payload, err := handler.service.Graph(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) nodes(ginCtx *gin.Context) {
	payload, err := handler.service.Nodes(ExplorationNodesQuery{
		Task:    ginCtx.Query("task"),
		Page:    queryIntDefault(ginCtx, "page", 1),
		Size:    queryIntDefault(ginCtx, "size", 20),
		Kind:    ginCtx.Query("kind"),
		State:   ginCtx.Query("state"),
		Keyword: ginCtx.Query("q"),
		Order:   ginCtx.Query("order"),
	})
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) activity(ginCtx *gin.Context) {
	since := int64(queryIntDefault(ginCtx, "since", 0))
	limit := queryIntDefault(ginCtx, "limit", 300)
	var intentPtr *string
	if rawIntent := ginCtx.Query("intent"); rawIntent != "" {
		parsed := rawIntent
		intentPtr = &parsed
	}
	items, cursor, err := handler.service.Activity(ginCtx.Query("task"), since, limit, intentPtr)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"items": items, "cursor": cursor})
}

func (handler *ExplorationHandler) activityHistory(ginCtx *gin.Context) {
	before := int64(queryIntDefault(ginCtx, "before", 0))
	limit := queryIntDefault(ginCtx, "limit", 200)
	payload, err := handler.service.ActivityHistory(
		ginCtx.Query("task"),
		ginCtx.Query("session"),
		before,
		limit,
	)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) mainSessions(ginCtx *gin.Context) {
	sessions, current, err := handler.service.MainSessions(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"sessions": sessions, "current": current})
}

func (handler *ExplorationHandler) newMainSession(ginCtx *gin.Context) {
	payload, err := handler.service.NewMainSession(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) streamActivity(ginCtx *gin.Context) {
	var intentPtr *string
	if rawIntent := ginCtx.Query("intent"); rawIntent != "" {
		parsed := rawIntent
		intentPtr = &parsed
	}
	session, err := handler.service.StreamActivity(ginCtx.Query("task"), intentPtr)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if session.Unsubscribe != nil {
		defer session.Unsubscribe()
	}

	flusher, ok := prepareSSE(ginCtx)
	if !ok {
		return
	}

	since := int64(queryIntDefault(ginCtx, "since", 0))
	if lastEventID := ginCtx.GetHeader("Last-Event-ID"); lastEventID != "" {
		if parsed, parseErr := strconv.ParseInt(lastEventID, 10, 64); parseErr == nil {
			since = parsed
		}
	}

	const replayBatch = 500
	if session.ReplayBatch != nil {
		for {
			events, cursor, err := session.ReplayBatch(since, replayBatch)
			if err != nil {
				return
			}
			for _, event := range events {
				writeActivitySSEEvent(ginCtx, flusher, event)
			}
			if cursor > since {
				since = cursor
			}
			if len(events) < replayBatch {
				break
			}
		}
	}
	flusher.Flush()

	ctx := ginCtx.Request.Context()
	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-session.Updates:
			if !ok {
				return
			}
			if session.Format == nil {
				continue
			}
			event, include := session.Format(item)
			if !include || event.ID <= since {
				continue
			}
			since = event.ID
			writeActivitySSEEvent(ginCtx, flusher, event)
		case <-ping.C:
			writeSSEPing(ginCtx, flusher)
		}
	}
}

func (handler *ExplorationHandler) activityDetail(ginCtx *gin.Context) {
	seq, _ := strconv.ParseInt(ginCtx.Param("seq"), 10, 64)
	detail, err := handler.service.ActivityDetail(ginCtx.Query("task"), seq)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"detail": detail})
}

func (handler *ExplorationHandler) tokenStats(ginCtx *gin.Context) {
	payload, err := handler.service.TokenStats(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) tokenDailyStats(ginCtx *gin.Context) {
	days := queryIntDefault(ginCtx, "days", 30)
	buckets, err := handler.service.TokenDailyStats(days)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, buckets)
}

func (handler *ExplorationHandler) conversationTokens(ginCtx *gin.Context) {
	rows, err := handler.service.ConversationTokens()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, rows)
}

func (handler *ExplorationHandler) getTraffic(ginCtx *gin.Context) {
	payload := handler.service.GetTraffic(TrafficPageQuery{
		Page:    queryIntDefault(ginCtx, "page", 0),
		Size:    queryIntDefault(ginCtx, "size", 100),
		Host:    ginCtx.Query("host"),
		Method:  ginCtx.Query("method"),
		Keyword: ginCtx.Query("q"),
		Body:    ginCtx.Query("body"),
		Path:    ginCtx.Query("path"),
		Status:  ginCtx.Query("status"),
		RespMin: int64(queryIntDefault(ginCtx, "resp_min", -1)),
		RespMax: int64(queryIntDefault(ginCtx, "resp_max", -1)),
		Sort:    ginCtx.Query("sort"),
		Order:   ginCtx.Query("order"),
		TaskID:  ginCtx.Query("task_id"),
		Company: ginCtx.Query("company"),
	})
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) postTrafficCapture(ginCtx *gin.Context) {
	capture, ok := handler.service.(trafficCaptureService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "traffic capture is unavailable"})
		return
	}
	var batch sharedbrowser.CaptureBatch
	if err := BindJSON(ginCtx, maxTrafficCaptureBodyBytes, &batch); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if len(batch.Exchanges) == 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "exchanges must not be empty"})
		return
	}
	if len(batch.Exchanges) > maxTrafficCaptureExchanges {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: fmt.Sprintf("at most %d exchanges may be submitted at once", maxTrafficCaptureExchanges)})
		return
	}
	imported, err := capture.IngestTrafficCapture(ginCtx.Request.Context(), batch)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"imported": imported})
}

func (handler *ExplorationHandler) getTrafficStream(ginCtx *gin.Context) {
	direction, err := traffic.NormalizeStreamDirection(ginCtx.Query("direction"))
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: err.Error()})
		return
	}
	query := TrafficStreamQuery{
		Direction: direction,
		TaskID:    ginCtx.Query("task_id"),
		Since:     int64(queryIntDefault(ginCtx, "since", 0)),
		Limit:     queryIntDefault(ginCtx, "limit", 200),
	}
	if streamer, ok := handler.service.(trafficStreamService); ok {
		payload, err := streamer.GetTrafficStream(query)
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		if acceptsEventStream(ginCtx) {
			writeTrafficStreamSSE(ginCtx, payload)
			return
		}
		WriteJSON(ginCtx, http.StatusOK, payload)
		return
	}
	payload := map[string]any{
		"messages":  []traffic.StreamMessage{},
		"cursor":    int64(0),
		"direction": direction,
	}
	if acceptsEventStream(ginCtx) {
		writeTrafficStreamSSE(ginCtx, payload)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func acceptsEventStream(ginCtx *gin.Context) bool {
	return strings.Contains(strings.ToLower(ginCtx.GetHeader("Accept")), "text/event-stream")
}

func writeTrafficStreamSSE(ginCtx *gin.Context, payload map[string]any) {
	flusher, ok := prepareSSE(ginCtx)
	if !ok {
		return
	}
	messages, _ := payload["messages"].([]traffic.StreamMessage)
	for _, message := range messages {
		encoded, err := json.Marshal(message)
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(ginCtx.Writer, "id: %d\ndata: %s\n\n", message.Seq, encoded)
		flusher.Flush()
	}
}

func (handler *ExplorationHandler) runTrafficRetention(ginCtx *gin.Context) {
	if rawDays := strings.TrimSpace(ginCtx.Query("days")); rawDays != "" {
		days, err := strconv.Atoi(rawDays)
		if err != nil || days < 0 {
			WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "days must be a non-negative integer"})
			return
		}
		if runner, ok := handler.service.(trafficRetentionDaysService); ok {
			deleted, usedDays, err := runner.RunTrafficRetentionDays(days)
			if err != nil {
				WriteError(ginCtx, err)
				return
			}
			WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted, "retention_days": usedDays})
			return
		}
	}
	if runner, ok := handler.service.(trafficRetentionService); ok {
		deleted, days, err := runner.RunTrafficRetention()
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted, "retention_days": days})
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": int64(0), "retention_days": 0})
}

func (handler *ExplorationHandler) getTrafficHosts(ginCtx *gin.Context) {
	hosts, err := handler.service.GetTrafficHosts()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"hosts": hosts})
}

func (handler *ExplorationHandler) deleteTraffic(ginCtx *gin.Context) {
	deleted, err := handler.service.DeleteTraffic(ginCtx.Query("host"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted})
}

func (handler *ExplorationHandler) deleteTrafficHosts(ginCtx *gin.Context) {
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := BindJSON(ginCtx, 0, &req); err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid body", Cause: err})
		return
	}
	deleted, err := handler.service.DeleteTrafficHosts(req.Hosts)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted})
}

func (handler *ExplorationHandler) deleteAllTraffic(ginCtx *gin.Context) {
	deleted, reclaimed, err := handler.service.DeleteAllTraffic()
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted, "reclaimed": reclaimed})
}

func (handler *ExplorationHandler) getTrafficExchange(ginCtx *gin.Context) {
	reqData, respData, err := handler.service.GetTrafficExchange(ginCtx.Query("id"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"req": reqData, "resp": respData})
}

func (handler *ExplorationHandler) replayTraffic(ginCtx *gin.Context) {
	var request TrafficReplayRequest
	if err := BindJSON(ginCtx, traffic.MaxHARImportBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if strings.TrimSpace(request.TaskID) == "" {
		request.TaskID = ginCtx.Query("task_id")
	}
	replayer, ok := handler.service.(trafficReplayService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "traffic replay is unavailable"})
		return
	}
	payload, err := replayer.ReplayTraffic(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *ExplorationHandler) importTrafficHAR(ginCtx *gin.Context) {
	importer, ok := handler.service.(trafficHARService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "HAR import is unavailable"})
		return
	}
	if ginCtx.Request == nil || ginCtx.Request.Body == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "request body is required"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(ginCtx.Request.Body, traffic.MaxHARImportBytes+1))
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrTooLarge, Message: "the HAR file could not be read or exceeds 32 MiB", Cause: err})
		return
	}
	if int64(len(raw)) > traffic.MaxHARImportBytes {
		WriteError(ginCtx, &ServiceError{Kind: ErrTooLarge, Message: "the HAR file is larger than 32 MiB"})
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "request body is required"})
		return
	}
	result, err := importer.ImportTrafficHAR(raw)
	if err != nil {
		if errors.Is(err, traffic.ErrHARTooLarge) {
			WriteError(ginCtx, &ServiceError{Kind: ErrTooLarge, Message: err.Error(), Cause: err})
			return
		}
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: err.Error(), Cause: err})
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *ExplorationHandler) exportTrafficHAR(ginCtx *gin.Context) {
	exporter, ok := handler.service.(trafficHARService)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "HAR export is unavailable"})
		return
	}
	query := TrafficPageQuery{
		Host:    ginCtx.Query("host"),
		Method:  ginCtx.Query("method"),
		Keyword: ginCtx.Query("q"),
		Body:    ginCtx.Query("body"),
		Path:    ginCtx.Query("path"),
		Status:  ginCtx.Query("status"),
		RespMin: int64(queryIntDefault(ginCtx, "resp_min", -1)),
		RespMax: int64(queryIntDefault(ginCtx, "resp_max", -1)),
		Sort:    ginCtx.Query("sort"),
		Order:   ginCtx.Query("order"),
		TaskID:  ginCtx.Query("task_id"),
		Company: ginCtx.Query("company"),
	}
	raw, meta, err := exporter.ExportTrafficHAR(ginCtx.Request.Context(), query)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	ginCtx.Header("Content-Disposition", `attachment; filename="imtrex-traffic.har"`)
	ginCtx.Header("X-IMTREX-HAR-Truncated", strconv.FormatBool(meta.Truncated))
	ginCtx.Header("X-IMTREX-HAR-Truncated-Reason", meta.TruncatedReason)
	ginCtx.Header("X-IMTREX-HAR-Total-Matched", strconv.Itoa(meta.TotalMatched))
	ginCtx.Header("X-IMTREX-HAR-Entries", strconv.Itoa(meta.Entries))
	ginCtx.Data(http.StatusOK, "application/json; charset=utf-8", raw)
}

func (handler *ExplorationHandler) getTrafficBlob(ginCtx *gin.Context) {
	hash := strings.TrimSpace(ginCtx.Query("hash"))
	reader, size, err := handler.service.GetTrafficBlob(hash)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	defer reader.Close()

	ginCtx.Header("Content-Type", "application/octet-stream")
	ginCtx.Header("Content-Length", strconv.FormatInt(size, 10))
	ginCtx.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	ginCtx.Status(http.StatusOK)
	if _, copyErr := io.Copy(ginCtx.Writer, reader); copyErr != nil {
		log.Printf("[traffic] downloading blob %s was interrupted: %v", hash, copyErr)
	}
}

func writeActivitySSEEvent(ginCtx *gin.Context, flusher http.Flusher, event ActivitySSEEvent) {
	_, _ = fmt.Fprintf(ginCtx.Writer, "id: %d\ndata: %s\n\n", event.ID, event.Data)
	flusher.Flush()
}
