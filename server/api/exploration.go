package api

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/gin-gonic/gin"
)

// ExplorationService defines business operations for exploration graph, activity
// streaming, token statistics, and recorded traffic.
type ExplorationService interface {
	Frontier(task string, limit int) any
	Intents(task string, limit int, before int64, hasBefore bool, hasPage bool) (any, error)
	Graph(task string) (map[string]any, error)
	Nodes(query ExplorationNodesQuery) (map[string]any, error)
	Activity(task string, since int64, limit int, intentID *int64) (any, int64, error)
	ActivityHistory(task string, session string, before int64, limit int) (map[string]any, error)
	MainSessions(task string) (any, int, error)
	NewMainSession(task string) (map[string]any, error)
	StreamActivity(task string, intentID *int64) (*ActivityStreamSession, error)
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
	engine.GET("/api/traffic/hosts", handler.getTrafficHosts)
	engine.DELETE("/api/traffic", handler.deleteTraffic)
	engine.DELETE("/api/traffic/hosts", handler.deleteTrafficHosts)
	engine.DELETE("/api/traffic/all", handler.deleteAllTraffic)
	engine.GET("/api/traffic/exchange", handler.getTrafficExchange)
	engine.GET("/api/traffic/blob", handler.getTrafficBlob)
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
	var intentPtr *int64
	if rawIntent := ginCtx.Query("intent"); rawIntent != "" {
		if parsed, err := strconv.ParseInt(rawIntent, 10, 64); err == nil {
			intentPtr = &parsed
		}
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
	var intentPtr *int64
	if rawIntent := ginCtx.Query("intent"); rawIntent != "" {
		if parsed, err := strconv.ParseInt(rawIntent, 10, 64); err == nil {
			intentPtr = &parsed
		}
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
	})
	WriteJSON(ginCtx, http.StatusOK, payload)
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
