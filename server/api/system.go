package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/guard"
	"github.com/gin-gonic/gin"
)

const ssePingInterval = 20 * time.Second

// SystemService defines health, stats, logging, audit, GC, and report operations.
type SystemService interface {
	Health(token string) HealthResponse
	Stats(taskID string) (map[string]any, error)
	Logs(since int64, limit int) LogsResponse
	LogsHistory(before int64, limit int) (LogsHistoryResponse, error)
	StreamLogs(since int64) (initial []LogLine, cursor int64, updates <-chan LogLine, unsubscribe func())
	Audit(taskID string) (*AuditResponse, error)
	RunGC() int
	Report(taskID string) (string, error)
}

type readinessService interface {
	Ready(ctx context.Context) bool
}

type updateStatusService interface {
	UpdateStatus(ctx context.Context) UpdateStatusResponse
}

// legacyUpdateService keeps older SystemService test doubles compiling while
// the production service no longer implements in-app self-update operations.
type legacyUpdateService interface {
	CheckUpdate(ctx context.Context, force bool) UpdateCheckResponse
	ApplyUpdate(ctx context.Context) (string, error)
	RollbackUpdate() error
	StreamUpdate() (current UpdateProgress, updates <-chan UpdateProgress, unsubscribe func())
}

// HealthResponse is returned by GET /api/health.
type HealthResponse struct {
	OK      bool   `json:"ok"`
	Service string `json:"service,omitempty"`
	Version string `json:"version,omitempty"`
}

// UpdateStatusResponse is returned by GET /api/system/update-status.
type UpdateStatusResponse struct {
	Enabled     bool   `json:"enabled"`
	Current     string `json:"current"`
	Latest      string `json:"latest,omitempty"`
	HasUpdate   bool   `json:"has_update"`
	Comparable  *bool  `json:"comparable,omitempty"`
	HTMLURL     string `json:"html_url,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	Error       string `json:"error,omitempty"`
}

// LogLine mirrors one captured backend log entry for /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  string `json:"db_id,omitempty"`
	TS    string `json:"ts"`
	Level string `json:"level"`
	Tag   string `json:"tag"`
	Text  string `json:"text"`
}

// LogsResponse is returned by GET /api/logs.
type LogsResponse struct {
	Items  []LogLine `json:"items"`
	Cursor int64     `json:"cursor"`
}

// LogsHistoryResponse is returned by GET /api/logs/history.
type LogsHistoryResponse struct {
	Items   []LogLine `json:"items"`
	HasMore bool      `json:"has_more"`
}

// AuditEntry records one guard-gated tool call for GET /api/audit.
type AuditEntry = guard.AuditEntry

// AuditResponse is returned by GET /api/audit when a task is resolved.
type AuditResponse struct {
	Entries      []AuditEntry   `json:"entries"`
	Attributions map[string]int `json:"attributions"`
}

// UpdateCheckResponse is returned by GET /api/update/check.
type UpdateCheckResponse struct {
	Current        string  `json:"current"`
	Mode           string  `json:"mode"`
	OS             string  `json:"os"`
	Arch           string  `json:"arch"`
	HasBackup      bool    `json:"has_backup"`
	Repo           string  `json:"repo"`
	BootNotice     string  `json:"boot_notice"`
	RolledBack     bool    `json:"rolled_back"`
	Error          string  `json:"error,omitempty"`
	Latest         *string `json:"latest,omitempty"`
	Notes          *string `json:"notes,omitempty"`
	HTMLURL        *string `json:"html_url,omitempty"`
	PublishedAt    *string `json:"published_at,omitempty"`
	Asset          *string `json:"asset,omitempty"`
	AssetAvailable *bool   `json:"asset_available,omitempty"`
	Size           *int64  `json:"size,omitempty"`
	Comparable     *bool   `json:"comparable,omitempty"`
	HasUpdate      *bool   `json:"has_update,omitempty"`
	Reason         *string `json:"reason,omitempty"`
}

// UpdateProgress is one progress event streamed over GET /api/update/stream.
type UpdateProgress struct {
	Phase   string `json:"phase"`
	Percent int    `json:"percent"`
	Message string `json:"message"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// SystemHandler adapts Gin system, log, report, health, and readiness requests to SystemService.
type SystemHandler struct {
	service       SystemService
	legacyUpdates legacyUpdateService
}

// NewSystemHandler constructs a SystemHandler backed by service.
func NewSystemHandler(service SystemService) *SystemHandler {
	handler := &SystemHandler{service: service}
	if legacy, ok := service.(legacyUpdateService); ok {
		handler.legacyUpdates = legacy
	}
	return handler
}

// RegisterRoutes mounts system, health, readiness, logs, audit, GC, report, and update-status routes.
func (handler *SystemHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/health", handler.health)
	engine.GET("/api/ready", handler.ready)
	engine.GET("/api/stats", handler.stats)
	engine.GET("/api/logs", handler.logs)
	engine.GET("/api/logs/history", handler.logsHistory)
	engine.GET("/api/logs/stream", handler.streamLogs)
	engine.GET("/api/audit", handler.audit)
	engine.POST("/api/gc", handler.gc)
	engine.GET("/api/report", handler.report)
	engine.GET("/api/system/update-status", handler.updateStatus)
	if handler.legacyUpdates != nil {
		engine.GET("/api/update/check", handler.updateCheck)
		engine.POST("/api/update/apply", handler.updateApply)
		engine.POST("/api/update/rollback", handler.updateRollback)
		engine.GET("/api/update/stream", handler.updateStream)
	}
}

func (handler *SystemHandler) health(ginCtx *gin.Context) {
	token := ExtractToken(ginCtx.Request)
	WriteJSON(ginCtx, http.StatusOK, handler.service.Health(token))
}

func (handler *SystemHandler) ready(ginCtx *gin.Context) {
	ready := false
	if service, ok := handler.service.(readinessService); ok && service != nil {
		ready = service.Ready(ginCtx.Request.Context())
	}
	if ready {
		WriteJSON(ginCtx, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	WriteJSON(ginCtx, http.StatusServiceUnavailable, map[string]bool{"ok": false})
}

func (handler *SystemHandler) updateStatus(ginCtx *gin.Context) {
	if service, ok := handler.service.(updateStatusService); ok && service != nil {
		WriteJSON(ginCtx, http.StatusOK, service.UpdateStatus(ginCtx.Request.Context()))
		return
	}
	WriteJSON(ginCtx, http.StatusOK, UpdateStatusResponse{})
}

func (handler *SystemHandler) stats(ginCtx *gin.Context) {
	payload, err := handler.service.Stats(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *SystemHandler) logs(ginCtx *gin.Context) {
	since := int64(queryIntDefault(ginCtx, "since", 0))
	limit := queryIntDefault(ginCtx, "limit", 500)
	WriteJSON(ginCtx, http.StatusOK, handler.service.Logs(since, limit))
}

func (handler *SystemHandler) logsHistory(ginCtx *gin.Context) {
	before := int64(queryIntDefault(ginCtx, "before", 0))
	limit := queryIntDefault(ginCtx, "limit", 200)
	payload, err := handler.service.LogsHistory(before, limit)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *SystemHandler) streamLogs(ginCtx *gin.Context) {
	flusher, ok := prepareSSE(ginCtx)
	if !ok {
		return
	}
	since := int64(queryIntDefault(ginCtx, "since", 0))
	initial, cursor, updates, unsubscribe := handler.service.StreamLogs(since)
	if unsubscribe != nil {
		defer unsubscribe()
	}

	for _, line := range initial {
		writeSSEEvent(ginCtx, flusher, line)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := ginCtx.Request.Context()
	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-updates:
			if !ok {
				return
			}
			if line.Seq <= since {
				continue
			}
			since = line.Seq
			writeSSEEvent(ginCtx, flusher, line)
		case <-ping.C:
			writeSSEPing(ginCtx, flusher)
		}
	}
}

func (handler *SystemHandler) audit(ginCtx *gin.Context) {
	payload, err := handler.service.Audit(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if payload == nil {
		WriteJSON(ginCtx, http.StatusOK, []any{})
		return
	}
	WriteJSON(ginCtx, http.StatusOK, payload)
}

func (handler *SystemHandler) gc(ginCtx *gin.Context) {
	removed := handler.service.RunGC()
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"removed": removed})
}

func (handler *SystemHandler) report(ginCtx *gin.Context) {
	markdown, err := handler.service.Report(ginCtx.Query("task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	ginCtx.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(markdown))
}

func (handler *SystemHandler) updateCheck(ginCtx *gin.Context) {
	force := ginCtx.Query("force") != ""
	resp := handler.legacyUpdates.CheckUpdate(ginCtx.Request.Context(), force)
	WriteJSON(ginCtx, http.StatusOK, resp)
}

func (handler *SystemHandler) updateApply(ginCtx *gin.Context) {
	target, err := handler.legacyUpdates.ApplyUpdate(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, map[string]any{"ok": true, "target": target})
}

func (handler *SystemHandler) updateRollback(ginCtx *gin.Context) {
	if err := handler.legacyUpdates.RollbackUpdate(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusAccepted, map[string]any{"ok": true})
}

func (handler *SystemHandler) updateStream(ginCtx *gin.Context) {
	flusher, ok := prepareSSE(ginCtx)
	if !ok {
		return
	}
	current, updates, unsubscribe := handler.legacyUpdates.StreamUpdate()
	if unsubscribe != nil {
		defer unsubscribe()
	}

	// Send the current snapshot first so refreshed clients immediately see an in-flight upgrade.
	writeSSEEvent(ginCtx, flusher, current)

	ctx := ginCtx.Request.Context()
	ping := time.NewTicker(ssePingInterval)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-updates:
			if !ok {
				return
			}
			writeSSEEvent(ginCtx, flusher, event)
		case <-ping.C:
			writeSSEPing(ginCtx, flusher)
		}
	}
}

func prepareSSE(ginCtx *gin.Context) (http.Flusher, bool) {
	flusher, ok := ginCtx.Writer.(http.Flusher)
	if !ok {
		WriteError(ginCtx, &ServiceError{Message: "streaming unsupported"})
		return nil, false
	}
	ginCtx.Header("Content-Type", "text/event-stream")
	ginCtx.Header("Cache-Control", "no-cache")
	ginCtx.Header("Connection", "keep-alive")
	ginCtx.Header("X-Accel-Buffering", "no")
	ginCtx.Status(http.StatusOK)
	return flusher, true
}

func writeSSEEvent(ginCtx *gin.Context, flusher http.Flusher, payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(ginCtx.Writer, "data: %s\n\n", encoded)
	flusher.Flush()
}

func writeSSEPing(ginCtx *gin.Context, flusher http.Flusher) {
	_, _ = fmt.Fprint(ginCtx.Writer, ": ping\n\n")
	flusher.Flush()
}
