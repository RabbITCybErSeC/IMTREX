package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

const (
	MaxFindingDeepenBodyBytes  int64 = 32 << 10
	MaxFindingRetestBodyBytes  int64 = 64 << 10
	MaxFindingTrafficBodyBytes int64 = 1 << 20
)

// FindingFilter carries shared filter criteria across findings list, groups,
// asset tree, and export endpoints.
type FindingFilter struct {
	Severity           string
	Status             string
	VulnClass          string
	TaskID             string
	Query              string
	Sort               string
	AssetScope         string
	VerificationStatus string
	ReportState        string
	CompanyID          int64
	CompanyInvalid     bool
}

// FindingListQuery specifies parameters for GET /api/exploration/findings.
type FindingListQuery struct {
	Task      string
	Paginated bool
	Page      int
	Limit     int
	Filter    FindingFilter
}

// FindingListResult holds either a bare finding slice or a paginated page.
type FindingListResult struct {
	Paginated bool
	Items     []FindingDTO
	Total     int
	Page      int
	PageSize  int
}

// FindingPage is the paginated response envelope for GET /api/exploration/findings.
type FindingPage struct {
	Items    []FindingDTO `json:"items"`
	Total    int          `json:"total"`
	Page     int          `json:"page"`
	PageSize int          `json:"page_size"`
}

// TrafficEvidenceSnapshot represents a frozen HTTP request/response snapshot.
type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

// FindingTrafficBinding associates a finding with a traffic evidence snapshot.
type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

// FindingTraffic is the bounded traffic evidence summary for a finding.
type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

// FindingAssetDTO is a pre-labelled asset anchored to a finding.
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// FindingDTO represents a vulnerability finding returned by findings APIs.
type FindingDTO struct {
	TrafficCount          int                     `json:"traffic_count"`
	EvidenceVersion       int64                   `json:"evidence_version"`
	ReportEvidenceVersion int64                   `json:"report_evidence_version"`
	ReportStale           bool                    `json:"report_stale"`
	TrafficBindings       []FindingTrafficBinding `json:"traffic_bindings,omitempty"`

	ID                  string `json:"id"`
	FindingID           string `json:"finding_id,omitempty"`
	VulnClass           string `json:"vulnclass"`
	Name                string `json:"name,omitempty"`
	Severity            string `json:"severity"`
	Status              string `json:"status"`
	Summary             string `json:"summary"`
	Evidence            string `json:"evidence"`
	Report              string `json:"report,omitempty"`
	POELevel            int    `json:"poe_level"`
	VerificationStatus  string `json:"verification_status"`
	VerificationNote    string `json:"verification_note"`
	Counterevidence     string `json:"counterevidence"`
	ConfidenceRationale string `json:"confidence_rationale"`
	ReportState         string `json:"report_state"`

	IntentID        string            `json:"intent_id,omitempty"`
	ParamID         string            `json:"param_id,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"`
	SourceTaskID    string            `json:"source_task_id,omitempty"`
	Inherited       bool              `json:"inherited,omitempty"`
	Assets          []FindingAssetDTO `json:"assets,omitempty"`
	TS              string            `json:"ts"`
}

// FindingTaskOption is one task entry inside FindingStats.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// FindingStats is the whole-table aggregate response for GET /api/exploration/findings/stats.
type FindingStats struct {
	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Critical    int                 `json:"critical"`
	High        int                 `json:"high"`
	Medium      int                 `json:"medium"`
	Low         int                 `json:"low"`
	VulnClasses []string            `json:"vulnclasses"`
	Tasks       []FindingTaskOption `json:"tasks"`
}

// FindingExportQuery holds parameters for GET /api/exploration/findings/export.
type FindingExportQuery struct {
	Scope  string
	Format string
	IDs    string
	Filter FindingFilter
}

// FindingExportResult carries an exported payload for download.
type FindingExportResult struct {
	ContentType string
	Filename    string
	ModTime     time.Time
	Data        []byte
	Content     io.ReadSeekCloser
	Cleanup     func()
}

// FindingLineageNode represents an ancestor node in a finding's exploration DAG.
type FindingLineageNode struct {
	ID           string `json:"id"`
	Type         string `json:"type"`
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"`
}

// FindingLineageEdge represents a directed edge in a finding's exploration DAG.
type FindingLineageEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

// FindingLineageResult is the response payload for GET /api/exploration/findings/:id/lineage.
type FindingLineageResult struct {
	Nodes []FindingLineageNode `json:"nodes"`
	Edges []FindingLineageEdge `json:"edges"`
}

// PatchFindingRequest is the request payload for PATCH /api/exploration/findings/:id.
type PatchFindingRequest struct {
	Status              *string `json:"status"`
	Severity            *string `json:"severity"`
	Name                *string `json:"name"`
	VulnClass           *string `json:"vulnclass"`
	POELevel            *int    `json:"poe_level"`
	Counterevidence     *string `json:"counterevidence"`
	ConfidenceRationale *string `json:"confidence_rationale"`
	ReportState         *string `json:"report_state"`
	VerificationStatus  *string `json:"verification_status"`
	VerificationNote    *string `json:"verification_note"`
}

// BulkFindingUpdateRequest is the payload for PATCH /api/findings/bulk.
type BulkFindingUpdateRequest struct {
	IDs         []int64
	Status      *string
	ReportState *string
}

// UnmarshalJSON accepts finding ids as either JSON numbers or numeric strings.
func (request *BulkFindingUpdateRequest) UnmarshalJSON(data []byte) error {
	var raw struct {
		IDs         json.RawMessage `json:"ids"`
		FindingIDs  json.RawMessage `json:"finding_ids"`
		Status      *string         `json:"status"`
		ReportState *string         `json:"report_state"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	idList := raw.IDs
	if len(idList) == 0 || string(idList) == "null" {
		idList = raw.FindingIDs
	}
	ids, err := parseFindingIDList(idList)
	if err != nil {
		return err
	}
	request.IDs = ids
	request.Status = raw.Status
	request.ReportState = raw.ReportState
	return nil
}

func parseFindingIDList(raw json.RawMessage) ([]int64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("ids must be an array of finding ids")
	}
	ids := make([]int64, 0, len(items))
	for _, item := range items {
		var number int64
		if err := json.Unmarshal(item, &number); err == nil {
			ids = append(ids, number)
			continue
		}
		var text string
		if err := json.Unmarshal(item, &text); err != nil {
			return nil, fmt.Errorf("each finding id must be a number or numeric string")
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad finding id: %s", text)
		}
		ids = append(ids, parsed)
	}
	return ids, nil
}

// BulkFindingUpdateResult is the response payload for PATCH /api/findings/bulk.
type BulkFindingUpdateResult struct {
	Updated int `json:"updated"`
}

// BulkFindingUpdater is the optional service operation behind PATCH /api/findings/bulk.
type BulkFindingUpdater interface {
	BulkUpdateFindings(ctx context.Context, request BulkFindingUpdateRequest) (BulkFindingUpdateResult, error)
}

// FindingStatsFilterer is the optional service operation behind GET /api/exploration/findings/stats
// when a company filter is supplied.
type FindingStatsFilterer interface {
	FindingStatsForFilter(ctx context.Context, filter FindingFilter) (*FindingStats, error)
}

// CompanyQuery is the validated result of a ?company= or ?company_id= query parameter.
type CompanyQuery struct {
	Provided bool
	Valid    bool
	ID       int64
}

func parseCompanyQuery(ginCtx *gin.Context) CompanyQuery {
	if ginCtx == nil || ginCtx.Request == nil || ginCtx.Request.URL == nil {
		return CompanyQuery{}
	}
	query := ginCtx.Request.URL.Query()
	raw := ""
	provided := false
	for _, name := range []string{"company", "company_id"} {
		if query.Has(name) {
			provided = true
			raw = strings.TrimSpace(query.Get(name))
			break
		}
	}
	if !provided {
		return CompanyQuery{}
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || parsed <= 0 {
		return CompanyQuery{Provided: true}
	}
	return CompanyQuery{Provided: true, Valid: true, ID: parsed}
}

// FindingGroup represents one task bucket in GET /api/exploration/findings/groups.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"`
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// FindingGroupsPage is the response payload for GET /api/exploration/findings/groups.
type FindingGroupsPage struct {
	Items        []FindingGroup `json:"items"`
	Total        int            `json:"total"`
	FindingTotal int            `json:"finding_total"`
	Page         int            `json:"page"`
	PageSize     int            `json:"page_size"`
}

// FindingAssetNode is one node in the findings asset hierarchy tree.
type FindingAssetNode struct {
	Key         string    `json:"key"`
	Parent      string    `json:"parent,omitempty"`
	Kind        string    `json:"kind"`
	Label       string    `json:"label"`
	AssetID     int64     `json:"asset_id,omitempty"`
	CompanyID   int64     `json:"company_id,omitempty"`
	Self        int       `json:"self"`
	Total       int       `json:"total"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	Medium      int       `json:"medium"`
	Low         int       `json:"low"`
	LastFoundAt time.Time `json:"last_found_at"`
}

// FindingAssetTree is the response payload for GET /api/exploration/findings/asset-tree.
type FindingAssetTree struct {
	Nodes        []FindingAssetNode `json:"nodes"`
	FindingTotal int                `json:"finding_total"`
	Truncated    bool               `json:"truncated"`
	DroppedKinds []string           `json:"dropped_kinds,omitempty"`
}

// DeepenFindingRequest is the request payload for POST /api/exploration/findings/:id/deepen.
type DeepenFindingRequest struct {
	Description string `json:"description"`
}

// DeepenFindingResult is the response payload for POST /api/exploration/findings/:id/deepen.
type DeepenFindingResult struct {
	TaskID   string `json:"task_id"`
	IntentID string `json:"intent_id"`
	State    string `json:"state"`
	Queued   bool   `json:"queued"`
}

// FindingRetest represents a finding retest record.
type FindingRetest struct {
	ID             int64      `json:"id"`
	FindingID      int64      `json:"finding_id"`
	ConversationID *int64     `json:"conversation_id"`
	Status         string     `json:"status"`
	Verdict        string     `json:"verdict"`
	Notes          string     `json:"notes"`
	Summary        string     `json:"summary"`
	Evidence       string     `json:"evidence"`
	Error          string     `json:"error"`
	CreatedAt      time.Time  `json:"created_at"`
	StartedAt      *time.Time `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at"`
}

// ActiveFindingRetest represents a pending or running finding retest.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

// StartFindingRetestRequest is the request payload for POST /api/exploration/findings/:id/retests.
type StartFindingRetestRequest struct {
	Notes string `json:"notes"`
}

// StartFindingRetestResult is the response payload for POST /api/exploration/findings/:id/retests.
type StartFindingRetestResult struct {
	Retest  *FindingRetest `json:"retest"`
	Created bool           `json:"created"`
}

// TrafficRef identifies a captured exchange to bind to a finding.
type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

// BindFindingTrafficRequest is the request payload for POST /api/exploration/findings/:id/traffic.
type BindFindingTrafficRequest struct {
	Refs []TrafficRef `json:"traffic_refs"`
}

// EditFindingTrafficRequest is the request payload for PATCH/DELETE/PUT traffic binding edits.
type EditFindingTrafficRequest struct {
	Version *int64   `json:"version"`
	Role    *string  `json:"role"`
	Note    *string  `json:"note"`
	Order   []string `json:"binding_ids"`
}

// EvidencePreview is a bounded UTF-8 or binary preview chunk of a captured body.
type EvidencePreview struct {
	Content    string `json:"content"`
	Offset     int64  `json:"offset"`
	Total      int64  `json:"total"`
	NextOffset int64  `json:"next_offset"`
	Truncated  bool   `json:"truncated"`
	Binary     bool   `json:"binary"`
}

// FindingTrafficDetail is the response payload for GET /api/exploration/findings/:id/traffic/:binding_id.
type FindingTrafficDetail struct {
	Binding  FindingTrafficBinding `json:"binding"`
	Request  EvidencePreview       `json:"request"`
	Response EvidencePreview       `json:"response"`
}

// FindingTrafficBodyDownload carries a streaming evidence body download.
type FindingTrafficBodyDownload struct {
	Reader   io.ReadCloser
	Length   int64
	Filename string
}

// FindingService defines domain operations for findings, groups, retests, and traffic evidence.
type FindingService interface {
	ListFindings(ctx context.Context, query FindingListQuery) (FindingListResult, error)
	FindingStats(ctx context.Context) (*FindingStats, error)
	ExportFindings(ctx context.Context, query FindingExportQuery) (FindingExportResult, error)
	GetFinding(ctx context.Context, findingID int64, contextTaskID string) (FindingDTO, error)
	FindingLineage(ctx context.Context, findingID int64) (FindingLineageResult, error)
	PatchFinding(ctx context.Context, findingID int64, request PatchFindingRequest) (FindingDTO, error)
	DeleteFinding(ctx context.Context, findingID int64) error

	FindingGroups(ctx context.Context, filter FindingFilter, page, limit int) (FindingGroupsPage, error)
	FindingAssetTree(ctx context.Context, filter FindingFilter) (*FindingAssetTree, error)
	DeepenFinding(ctx context.Context, findingID int64, description string) (DeepenFindingResult, error)

	ListActiveRetests(ctx context.Context) ([]ActiveFindingRetest, error)
	ListFindingRetests(ctx context.Context, findingID int64) ([]FindingRetest, error)
	StartFindingRetest(ctx context.Context, findingID int64, notes string) (StartFindingRetestResult, error)

	GetFindingTraffic(ctx context.Context, findingID int64, contextTaskID string) (*FindingTraffic, error)
	BindFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, refs []TrafficRef) (*FindingTraffic, error)
	UpdateFindingTrafficBinding(ctx context.Context, findingID, bindingID int64, contextTaskID string, version int64, role, note *string, remove bool) (*FindingTraffic, error)
	ReorderFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, version int64, order []int64) (*FindingTraffic, error)
	GetFindingTrafficDetail(ctx context.Context, findingID, bindingID int64, contextTaskID string) (FindingTrafficDetail, error)
	GetFindingTrafficBodyPreview(ctx context.Context, findingID, bindingID int64, contextTaskID, side string, offset, length int64) (EvidencePreview, error)
	DownloadFindingTrafficBody(ctx context.Context, findingID, bindingID int64, contextTaskID, side string) (FindingTrafficBodyDownload, error)
}

// FindingHandler serves finding, group, retest, and traffic evidence HTTP routes.
type FindingHandler struct {
	service             FindingService
	maxDeepenBodyBytes  int64
	maxRetestBodyBytes  int64
	maxTrafficBodyBytes int64
}

// NewFindingHandler constructs a FindingHandler backed by service.
func NewFindingHandler(service FindingService) *FindingHandler {
	return &FindingHandler{
		service:             service,
		maxDeepenBodyBytes:  MaxFindingDeepenBodyBytes,
		maxRetestBodyBytes:  MaxFindingRetestBodyBytes,
		maxTrafficBodyBytes: MaxFindingTrafficBodyBytes,
	}
}

// RegisterRoutes mounts all 20 finding, group, retest, and traffic evidence routes on engine.
func (handler *FindingHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/exploration/findings", handler.listFindings)
	engine.GET("/api/exploration/findings/stats", handler.findingStats)
	engine.GET("/api/exploration/findings/export", handler.findingsExport)
	engine.GET("/api/exploration/findings/groups", handler.findingGroups)
	engine.GET("/api/exploration/findings/asset-tree", handler.findingAssetTree)
	engine.GET("/api/exploration/findings/retests/active", handler.listActiveRetests)

	engine.PATCH("/api/findings/bulk", handler.bulkUpdateFindings)
	engine.PATCH("/api/exploration/findings/bulk", handler.bulkUpdateFindings)
	engine.GET("/api/exploration/findings/:id", handler.getFinding)
	engine.GET("/api/exploration/findings/:id/lineage", handler.findingLineage)
	engine.PATCH("/api/exploration/findings/:id", handler.patchFinding)
	engine.DELETE("/api/exploration/findings/:id", handler.deleteFinding)
	engine.POST("/api/exploration/findings/:id/deepen", handler.deepenFinding)
	engine.GET("/api/exploration/findings/:id/retests", handler.listFindingRetests)
	engine.POST("/api/exploration/findings/:id/retests", handler.startFindingRetest)

	trafficBase := "/api/exploration/findings/:id/traffic"
	engine.GET(trafficBase, handler.getFindingTraffic)
	engine.POST(trafficBase, handler.bindFindingTraffic)
	engine.PUT(trafficBase+"/order", handler.reorderFindingTraffic)
	engine.PATCH(trafficBase+"/:binding_id", handler.patchFindingTraffic)
	engine.DELETE(trafficBase+"/:binding_id", handler.deleteFindingTraffic)
	engine.GET(trafficBase+"/:binding_id", handler.getFindingTrafficDetail)
	engine.GET(trafficBase+"/:binding_id/body", handler.getFindingTrafficBody)
}

func (handler *FindingHandler) listFindings(ginCtx *gin.Context) {
	pageRaw := ginCtx.Query("page")
	limitRaw := ginCtx.Query("limit")
	paginated := pageRaw != "" || limitRaw != ""
	page := queryIntWithBounds(pageRaw, 1, 0)
	limit := queryIntWithBounds(limitRaw, 20, 200)
	filter := findingFilterFromContext(ginCtx)
	if filter.CompanyInvalid {
		if paginated {
			WriteJSON(ginCtx, http.StatusOK, FindingPage{
				Items:    []FindingDTO{},
				Total:    0,
				Page:     page,
				PageSize: limit,
			})
			return
		}
		WriteJSON(ginCtx, http.StatusOK, []FindingDTO{})
		return
	}
	result, err := handler.service.ListFindings(ginCtx.Request.Context(), FindingListQuery{
		Task:      ginCtx.Query("task"),
		Paginated: paginated,
		Page:      page,
		Limit:     limit,
		Filter:    filter,
	})
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if !result.Paginated {
		WriteJSON(ginCtx, http.StatusOK, result.Items)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, FindingPage{
		Items:    result.Items,
		Total:    result.Total,
		Page:     result.Page,
		PageSize: result.PageSize,
	})
}

func emptyFindingStats() *FindingStats {
	return &FindingStats{
		VulnClasses: []string{},
		Tasks:       []FindingTaskOption{},
	}
}

func (handler *FindingHandler) findingStats(ginCtx *gin.Context) {
	filter := findingFilterFromContext(ginCtx)
	if filter.CompanyInvalid {
		WriteJSON(ginCtx, http.StatusOK, emptyFindingStats())
		return
	}
	if filter.CompanyID > 0 {
		filterer, ok := handler.service.(FindingStatsFilterer)
		if !ok {
			WriteJSON(ginCtx, http.StatusOK, emptyFindingStats())
			return
		}
		stats, err := filterer.FindingStatsForFilter(ginCtx.Request.Context(), filter)
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		WriteJSON(ginCtx, http.StatusOK, stats)
		return
	}
	stats, err := handler.service.FindingStats(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, stats)
}

func (handler *FindingHandler) findingsExport(ginCtx *gin.Context) {
	result, err := handler.service.ExportFindings(ginCtx.Request.Context(), FindingExportQuery{
		Scope:  ginCtx.Query("scope"),
		Format: ginCtx.Query("format"),
		IDs:    ginCtx.Query("ids"),
		Filter: findingFilterFromContext(ginCtx),
	})
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	if result.Cleanup != nil {
		defer result.Cleanup()
	}
	if result.Content != nil {
		defer result.Content.Close()
	}
	ginCtx.Header("Content-Type", result.ContentType)
	ginCtx.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, result.Filename))
	if result.Content != nil {
		http.ServeContent(ginCtx.Writer, ginCtx.Request, result.Filename, result.ModTime, result.Content)
		return
	}
	ginCtx.Status(http.StatusOK)
	_, _ = ginCtx.Writer.Write(result.Data)
}

func (handler *FindingHandler) findingGroups(ginCtx *gin.Context) {
	page := queryIntWithBounds(ginCtx.Query("page"), 1, 0)
	limit := queryIntWithBounds(ginCtx.Query("limit"), 10, 100)
	filter := findingFilterFromContext(ginCtx)
	if filter.CompanyInvalid {
		WriteJSON(ginCtx, http.StatusOK, FindingGroupsPage{
			Items:        []FindingGroup{},
			Total:        0,
			FindingTotal: 0,
			Page:         page,
			PageSize:     limit,
		})
		return
	}
	result, err := handler.service.FindingGroups(ginCtx.Request.Context(), filter, page, limit)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *FindingHandler) findingAssetTree(ginCtx *gin.Context) {
	filter := findingFilterFromContext(ginCtx)
	if filter.CompanyInvalid {
		WriteJSON(ginCtx, http.StatusOK, &FindingAssetTree{
			Nodes:        []FindingAssetNode{},
			FindingTotal: 0,
		})
		return
	}
	tree, err := handler.service.FindingAssetTree(ginCtx.Request.Context(), filter)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, tree)
}

func (handler *FindingHandler) listActiveRetests(ginCtx *gin.Context) {
	items, err := handler.service.ListActiveRetests(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"retests": items})
}

func (handler *FindingHandler) getFinding(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	dto, err := handler.service.GetFinding(ginCtx.Request.Context(), findingID, strings.TrimSpace(ginCtx.Query("context_task")))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, dto)
}

func (handler *FindingHandler) findingLineage(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	lineage, err := handler.service.FindingLineage(ginCtx.Request.Context(), findingID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, lineage)
}

func (handler *FindingHandler) patchFinding(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	var request PatchFindingRequest
	if err := BindJSON(ginCtx, 0, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	updated, err := handler.service.PatchFinding(ginCtx.Request.Context(), findingID, request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, updated)
}

func (handler *FindingHandler) bulkUpdateFindings(ginCtx *gin.Context) {
	var request BulkFindingUpdateRequest
	if err := BindJSON(ginCtx, handler.maxTrafficBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if len(request.IDs) == 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "no findings selected"})
		return
	}
	if len(request.IDs) > db.MaxBulkFindingIDs {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: fmt.Sprintf("at most %d findings may be updated at once", db.MaxBulkFindingIDs)})
		return
	}
	for _, id := range request.IDs {
		if id <= 0 {
			WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid finding id"})
			return
		}
	}
	if request.Status == nil && request.ReportState == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "nothing to update: provide status and/or report_state"})
		return
	}
	if request.Status != nil && !db.ValidFindingStatus(*request.Status) {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad status: " + *request.Status})
		return
	}
	if request.ReportState != nil && !db.ValidReportState(*request.ReportState) {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "bad report_state: " + *request.ReportState})
		return
	}
	updater, ok := handler.service.(BulkFindingUpdater)
	if !ok {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnavailable, Message: "bulk finding updates are unavailable"})
		return
	}
	result, err := updater.BulkUpdateFindings(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *FindingHandler) deleteFinding(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	if err := handler.service.DeleteFinding(ginCtx.Request.Context(), findingID); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": true, "id": findingID})
}

func (handler *FindingHandler) deepenFinding(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	var request DeepenFindingRequest
	if err := BindJSON(ginCtx, handler.maxDeepenBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.DeepenFinding(ginCtx.Request.Context(), findingID, request.Description)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *FindingHandler) listFindingRetests(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	items, err := handler.service.ListFindingRetests(ginCtx.Request.Context(), findingID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"retests": items})
}

func (handler *FindingHandler) startFindingRetest(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "bad finding id")
	if !ok {
		return
	}
	var request StartFindingRetestRequest
	if err := BindJSON(ginCtx, handler.maxRetestBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.StartFindingRetest(ginCtx.Request.Context(), findingID, request.Notes)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	status := http.StatusOK
	if result.Created {
		status = http.StatusAccepted
	}
	WriteJSON(ginCtx, status, result)
}

func (handler *FindingHandler) getFindingTraffic(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "invalid finding id")
	if !ok {
		return
	}
	traffic, err := handler.service.GetFindingTraffic(ginCtx.Request.Context(), findingID, ginCtx.Query("context_task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, traffic)
}

func (handler *FindingHandler) bindFindingTraffic(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "invalid finding id")
	if !ok {
		return
	}
	var request BindFindingTrafficRequest
	if err := BindJSON(ginCtx, handler.maxTrafficBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if len(request.Refs) == 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "please select some traffic"})
		return
	}
	traffic, err := handler.service.BindFindingTraffic(ginCtx.Request.Context(), findingID, ginCtx.Query("context_task"), request.Refs)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, traffic)
}

func (handler *FindingHandler) reorderFindingTraffic(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "invalid finding id")
	if !ok {
		return
	}
	var request EditFindingTrafficRequest
	if err := BindJSON(ginCtx, handler.maxTrafficBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if request.Version == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "version and a valid request body are required"})
		return
	}
	if request.Order == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "binding_ids is required"})
		return
	}
	order := make([]int64, 0, len(request.Order))
	for _, rawID := range request.Order {
		parsedID, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || parsedID <= 0 {
			WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid binding id"})
			return
		}
		order = append(order, parsedID)
	}
	traffic, err := handler.service.ReorderFindingTraffic(
		ginCtx.Request.Context(),
		findingID,
		ginCtx.Query("context_task"),
		*request.Version,
		order,
	)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, traffic)
}

func (handler *FindingHandler) patchFindingTraffic(ginCtx *gin.Context) {
	handler.mutateFindingTrafficBinding(ginCtx, false)
}

func (handler *FindingHandler) deleteFindingTraffic(ginCtx *gin.Context) {
	handler.mutateFindingTrafficBinding(ginCtx, true)
}

func (handler *FindingHandler) mutateFindingTrafficBinding(ginCtx *gin.Context, remove bool) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "invalid finding id")
	if !ok {
		return
	}
	bindingID, ok := parsePositivePathInt64(ginCtx, "binding_id", "invalid binding id")
	if !ok {
		return
	}
	var request EditFindingTrafficRequest
	if err := BindJSON(ginCtx, handler.maxTrafficBodyBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if request.Version == nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "version and a valid request body are required"})
		return
	}
	traffic, err := handler.service.UpdateFindingTrafficBinding(
		ginCtx.Request.Context(),
		findingID,
		bindingID,
		ginCtx.Query("context_task"),
		*request.Version,
		request.Role,
		request.Note,
		remove,
	)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, traffic)
}

func (handler *FindingHandler) getFindingTrafficDetail(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "invalid finding id")
	if !ok {
		return
	}
	bindingID, ok := parsePositivePathInt64(ginCtx, "binding_id", "invalid binding id")
	if !ok {
		return
	}
	detail, err := handler.service.GetFindingTrafficDetail(ginCtx.Request.Context(), findingID, bindingID, ginCtx.Query("context_task"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, detail)
}

func (handler *FindingHandler) getFindingTrafficBody(ginCtx *gin.Context) {
	findingID, ok := parsePositivePathInt64(ginCtx, "id", "invalid finding id")
	if !ok {
		return
	}
	bindingID, ok := parsePositivePathInt64(ginCtx, "binding_id", "invalid binding id")
	if !ok {
		return
	}
	side := ginCtx.Query("side")
	contextTaskID := ginCtx.Query("context_task")

	if ginCtx.Query("download") == "1" {
		download, err := handler.service.DownloadFindingTrafficBody(ginCtx.Request.Context(), findingID, bindingID, contextTaskID, side)
		if err != nil {
			WriteError(ginCtx, err)
			return
		}
		defer download.Reader.Close()

		ginCtx.Header("Content-Type", "application/octet-stream")
		ginCtx.Header("X-Content-Type-Options", "nosniff")
		ginCtx.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, download.Filename))
		ginCtx.Header("Content-Length", strconv.FormatInt(download.Length, 10))
		ginCtx.Status(http.StatusOK)
		_, _ = io.Copy(ginCtx.Writer, download.Reader)
		return
	}

	offset, ok := parseQueryInt64(ginCtx, "offset", 0)
	if !ok {
		return
	}
	length, ok := parseQueryInt64(ginCtx, "length", 8192)
	if !ok {
		return
	}
	preview, err := handler.service.GetFindingTrafficBodyPreview(ginCtx.Request.Context(), findingID, bindingID, contextTaskID, side, offset, length)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, preview)
}

func findingFilterFromContext(ginCtx *gin.Context) FindingFilter {
	company := parseCompanyQuery(ginCtx)
	return FindingFilter{
		Severity:           ginCtx.Query("severity"),
		Status:             ginCtx.Query("status"),
		VulnClass:          ginCtx.Query("vulnclass"),
		TaskID:             ginCtx.Query("task_id"),
		Query:              ginCtx.Query("q"),
		Sort:               ginCtx.Query("sort"),
		AssetScope:         strings.TrimSpace(ginCtx.Query("asset_scope")),
		VerificationStatus: strings.TrimSpace(ginCtx.Query("verification_status")),
		ReportState:        strings.TrimSpace(ginCtx.Query("report_state")),
		CompanyID:          company.ID,
		CompanyInvalid:     company.Provided && !company.Valid,
	}
}

func parseQueryInt64(ginCtx *gin.Context, name string, fallback int64) (int64, bool) {
	raw := ginCtx.Query(name)
	if raw == "" {
		return fallback, true
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrUnprocessable, Message: err.Error(), Cause: err})
		return 0, false
	}
	return parsed, true
}

func queryIntWithBounds(raw string, fallback, upperBound int) int {
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		parsed = fallback
	}
	if upperBound > 0 && parsed > upperBound {
		parsed = upperBound
	}
	return parsed
}
