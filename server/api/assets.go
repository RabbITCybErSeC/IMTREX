package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

const MaxCompanyMutationBodyBytes int64 = 2 << 20

// ScopeInput is the structured or legacy scope entry submitted via company APIs.
type ScopeInput struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
}

// CompanyScopeInputs accepts both [{kind,value}] and legacy ["example.com"] inputs.
type CompanyScopeInputs []ScopeInput

// UnmarshalJSON decodes either string rules or structured {kind,value} rules.
func (items *CompanyScopeInputs) UnmarshalJSON(data []byte) error {
	var rawItems []json.RawMessage
	if err := json.Unmarshal(data, &rawItems); err != nil {
		return err
	}
	parsed := make([]ScopeInput, 0, len(rawItems))
	for index, raw := range rawItems {
		var legacy string
		if err := json.Unmarshal(raw, &legacy); err == nil {
			parsed = append(parsed, ScopeInput{Value: legacy})
			continue
		}
		var structured ScopeInput
		if err := json.Unmarshal(raw, &structured); err != nil {
			return fmt.Errorf("scope[%d] must be a string or {kind,value}", index)
		}
		parsed = append(parsed, structured)
	}
	*items = parsed
	return nil
}

// Company represents a company record returned by company APIs.
type Company struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	NKey      string  `json:"nkey"`
	Logo      *string `json:"logo,omitempty"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// CompanyScopeRule represents one normalized company scope rule.
type CompanyScopeRule struct {
	ID        int64  `json:"id"`
	CompanyID int64  `json:"company_id"`
	Kind      string `json:"kind"`
	Domain    string `json:"domain,omitempty"`
	Net       string `json:"net,omitempty"`
	Value     string `json:"value,omitempty"`
	Raw       string `json:"raw"`
	Reason    string `json:"reason,omitempty"`
}

// CompanyWithScope extends Company with its scope rules and attributed asset count.
type CompanyWithScope struct {
	Company
	Scope      []CompanyScopeRule `json:"scope"`
	AssetCount int                `json:"asset_count"`
}

// CompanyDetail is the response payload for GET /api/companies/:id.
type CompanyDetail struct {
	Company *Company           `json:"company"`
	Scope   []CompanyScopeRule `json:"scope"`
}

// CreateCompanyRequest is the request payload for POST /api/companies.
type CreateCompanyRequest struct {
	Name  string             `json:"name"`
	Logo  string             `json:"logo"`
	Scope CompanyScopeInputs `json:"scope"`
}

// CreateCompanyResult is the response payload for POST /api/companies.
type CreateCompanyResult struct {
	ID           int64    `json:"id"`
	Created      bool     `json:"created"`
	ScopeAdded   int      `json:"scope_added"`
	ScopeSkipped int      `json:"scope_skipped"`
	ScopeInvalid int      `json:"scope_invalid"`
	ScopeErrors  []string `json:"scope_errors,omitempty"`
}

// UpdateCompanyScopeRequest is the request payload for POST /api/companies/:id/scope.
type UpdateCompanyScopeRequest struct {
	Scope  CompanyScopeInputs `json:"scope"`
	Reason string             `json:"reason"`
	Reset  bool               `json:"reset"`
}

// UpdateCompanyScopeResult is the response payload for POST /api/companies/:id/scope.
type UpdateCompanyScopeResult struct {
	Added    int      `json:"added"`
	Skipped  int      `json:"skipped"`
	Invalid  int      `json:"invalid"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// DeleteCompanyRequest is the optional request payload for DELETE /api/companies/:id.
type DeleteCompanyRequest struct {
	DeleteAssets bool `json:"delete_assets"`
}

// DeleteCompanyResult is the response payload for DELETE /api/companies/:id.
type DeleteCompanyResult struct {
	Deleted       int   `json:"deleted"`
	AssetsDeleted int64 `json:"assets_deleted"`
}

// PortService describes an open port entry attached to an IP asset.
type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// Asset represents a row in the unified assets table.
type Asset struct {
	ID                int64            `json:"id"`
	Type              string           `json:"type"`
	CompanyID         *int64           `json:"company_id,omitempty"`
	TaskIDs           []int64          `json:"task_ids"`
	Domain            string           `json:"domain,omitempty"`
	RootDomain        string           `json:"root_domain,omitempty"`
	IP                string           `json:"ip,omitempty"`
	CSegment          string           `json:"c_segment,omitempty"`
	Port              *int             `json:"port,omitempty"`
	ICP               string           `json:"icp,omitempty"`
	BoundDomains      []string         `json:"bound_domains,omitempty"`
	OpenPorts         []map[string]any `json:"open_ports,omitempty"`
	RecordType        string           `json:"record_type,omitempty"`
	RecordValue       []string         `json:"record_value,omitempty"`
	BundleID          string           `json:"bundle_id,omitempty"`
	AppName           string           `json:"app_name,omitempty"`
	Category          string           `json:"category,omitempty"`
	AppDescription    string           `json:"app_description,omitempty"`
	AppICP            string           `json:"app_icp,omitempty"`
	URL               string           `json:"url,omitempty"`
	ServiceType       string           `json:"service_type,omitempty"`
	ServiceName       string           `json:"service_name,omitempty"`
	FaviconMMH3       string           `json:"favicon_mmh3,omitempty"`
	StatusCode        *int             `json:"status_code,omitempty"`
	ContentLength     *int64           `json:"content_length,omitempty"`
	PageTitle         string           `json:"page_title,omitempty"`
	Technologies      []string         `json:"technologies,omitempty"`
	Auth              []map[string]any `json:"auth,omitempty"`
	Method            string           `json:"method,omitempty"`
	Params            []map[string]any `json:"params,omitempty"`
	Extra             map[string]any   `json:"extra,omitempty"`
	LastSeen          string           `json:"last_seen"`
	TaskSource        string           `json:"task_source,omitempty"`
	TaskSourceSummary string           `json:"task_source_summary,omitempty"`
	TaskSourceNodeID  *int64           `json:"task_source_node_id,omitempty"`
}

// AssetListQuery filters and pages GET /api/assets.
type AssetListQuery struct {
	Type      string
	DSL       string
	CompanyID int64
	TaskID    int64
	Limit     int
	Offset    int
}

// AssetListResult is the response payload for GET /api/assets.
type AssetListResult struct {
	Count  int      `json:"count"`
	Total  int      `json:"total"`
	Assets []*Asset `json:"assets"`
}

// DeleteAssetsRequest is the request payload for DELETE /api/assets.
type DeleteAssetsRequest struct {
	IDs []int64 `json:"ids"`
}

// InsertAssetItem is one element in POST /api/assets.
type InsertAssetItem struct {
	Type          string           `json:"type"`
	Domain        string           `json:"domain"`
	ICP           string           `json:"icp"`
	RecordType    string           `json:"record_type"`
	RecordValue   []string         `json:"record_value"`
	IP            string           `json:"ip"`
	BoundDomains  []string         `json:"bound_domains"`
	OpenPorts     []PortService    `json:"open_ports"`
	AppName       string           `json:"app_name"`
	BundleID      string           `json:"bundle_id"`
	Category      string           `json:"category"`
	Description   string           `json:"description"`
	AppICP        string           `json:"app_icp"`
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceIP     string           `json:"service_ip"`
	Port          int              `json:"port"`
	ServiceName   string           `json:"service_name"`
	Method        string           `json:"method"`
	Params        []map[string]any `json:"params"`
}

// InsertAssetsRequest is the request payload for POST /api/assets.
type InsertAssetsRequest struct {
	TaskID int64             `json:"task_id"`
	Assets []InsertAssetItem `json:"assets"`
}

// InsertAssetResult records one successfully upserted asset in POST /api/assets.
type InsertAssetResult struct {
	Index int    `json:"index"`
	ID    int64  `json:"id"`
	Type  string `json:"type"`
}

// InsertAssetError records one failed item in POST /api/assets.
type InsertAssetError struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

// InsertAssetsResult is the response payload for POST /api/assets.
type InsertAssetsResult struct {
	Results []InsertAssetResult `json:"results"`
	Errors  []InsertAssetError  `json:"errors"`
}

// ScopeSentryStatus is the response payload for GET /api/sync/scopesentry/status.
type ScopeSentryStatus struct {
	Exists     bool     `json:"exists"`
	Configured bool     `json:"configured"`
	Enabled    bool     `json:"enabled"`
	Reachable  bool     `json:"reachable"`
	Tools      []string `json:"tools"`
	URL        *string  `json:"url,omitempty"`
}

// ScopeSentryDatasourceRequest is the request payload for POST /api/sync/scopesentry/datasource.
type ScopeSentryDatasourceRequest struct {
	URL    string `json:"url"`
	APIKey string `json:"api_key"`
}

// ScopeSentryDatasourceResult is the response payload for POST /api/sync/scopesentry/datasource.
type ScopeSentryDatasourceResult struct {
	ID      int64 `json:"id"`
	Enabled bool  `json:"enabled"`
}

// ScopeSentryListQuery holds pagination and search parameters for ScopeSentry lists.
type ScopeSentryListQuery struct {
	Page   int
	Size   int
	Search string
}

// ScopeSentryProjectsResult is the response payload for GET /api/sync/scopesentry/projects.
type ScopeSentryProjectsResult struct {
	Projects json.RawMessage `json:"projects"`
	Tag      map[string]int  `json:"tag"`
}

// ScopeSentryTasksResult is the response payload for GET /api/sync/scopesentry/tasks.
type ScopeSentryTasksResult struct {
	Tasks json.RawMessage `json:"tasks"`
}

// ScopeSentrySyncRequest is the request payload for POST /api/sync/scopesentry/sync.
type ScopeSentrySyncRequest struct {
	Dimension     string   `json:"dimension"`
	Targets       []string `json:"targets"`
	AssetTypes    []string `json:"asset_types"`
	CreateCompany bool     `json:"create_company"`
	PageSize      int      `json:"page_size"`
}

// ScopeSentrySyncResult is the response payload for POST /api/sync/scopesentry/sync.
type ScopeSentrySyncResult struct {
	Synced    map[string]int `json:"synced"`
	Companies []string       `json:"companies"`
	Warnings  []string       `json:"warnings"`
	Errors    []string       `json:"errors"`
}

// AssetService defines domain operations for assets, companies, and ScopeSentry sync.
type AssetService interface {
	ListAssets(ctx context.Context, query AssetListQuery) (AssetListResult, error)
	AssetCounts(ctx context.Context, taskID int64) (map[string]int, error)
	InsertAssets(ctx context.Context, request InsertAssetsRequest) (InsertAssetsResult, error)
	DeleteAssets(ctx context.Context, ids []int64) (int64, error)

	ListCompanies(ctx context.Context) ([]*CompanyWithScope, error)
	CreateCompany(ctx context.Context, request CreateCompanyRequest) (CreateCompanyResult, error)
	GetCompany(ctx context.Context, companyID int64) (CompanyDetail, error)
	DeleteCompany(ctx context.Context, companyID int64, deleteAssets bool) (DeleteCompanyResult, error)
	UpdateCompanyScope(ctx context.Context, companyID int64, request UpdateCompanyScopeRequest) (UpdateCompanyScopeResult, error)
	ReattributeCompanies(ctx context.Context) error

	ScopeSentryStatus(ctx context.Context) (ScopeSentryStatus, error)
	ScopeSentryDatasource(ctx context.Context, request ScopeSentryDatasourceRequest) (ScopeSentryDatasourceResult, error)
	ScopeSentryProjects(ctx context.Context, query ScopeSentryListQuery) (ScopeSentryProjectsResult, error)
	ScopeSentryTasks(ctx context.Context, query ScopeSentryListQuery) (ScopeSentryTasksResult, error)
	ScopeSentrySync(ctx context.Context, request ScopeSentrySyncRequest) (ScopeSentrySyncResult, error)
}

// AssetHandler serves asset, company, and ScopeSentry sync HTTP endpoints.
type AssetHandler struct {
	service             AssetService
	maxMutationBodySize int64
}

// NewAssetHandler constructs an AssetHandler backed by service.
func NewAssetHandler(service AssetService) *AssetHandler {
	return &AssetHandler{
		service:             service,
		maxMutationBodySize: MaxCompanyMutationBodyBytes,
	}
}

// RegisterRoutes mounts asset, company, and ScopeSentry sync routes on engine.
func (handler *AssetHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/assets", handler.listAssets)
	engine.GET("/api/assets/counts", handler.assetCounts)
	engine.POST("/api/assets", handler.insertAssets)
	engine.DELETE("/api/assets", handler.deleteAssets)

	engine.GET("/api/companies", handler.listCompanies)
	engine.POST("/api/companies", handler.createCompany)
	engine.GET("/api/companies/:id", handler.getCompany)
	engine.DELETE("/api/companies/:id", handler.deleteCompany)
	engine.POST("/api/companies/:id/scope", handler.updateCompanyScope)
	engine.POST("/api/companies/reattribute", handler.reattributeCompanies)

	engine.GET("/api/sync/scopesentry/status", handler.scopeSentryStatus)
	engine.POST("/api/sync/scopesentry/datasource", handler.scopeSentryDatasource)
	engine.GET("/api/sync/scopesentry/projects", handler.scopeSentryProjects)
	engine.GET("/api/sync/scopesentry/tasks", handler.scopeSentryTasks)
	engine.POST("/api/sync/scopesentry/sync", handler.scopeSentrySync)
}

func (handler *AssetHandler) listAssets(ginCtx *gin.Context) {
	limit, _ := strconv.Atoi(ginCtx.Query("limit"))
	offset, _ := strconv.Atoi(ginCtx.Query("offset"))
	companyID, _ := strconv.ParseInt(ginCtx.Query("company_id"), 10, 64)
	taskID, _ := strconv.ParseInt(ginCtx.Query("task_id"), 10, 64)

	result, err := handler.service.ListAssets(ginCtx.Request.Context(), AssetListQuery{
		Type:      ginCtx.Query("type"),
		DSL:       ginCtx.Query("dsl"),
		CompanyID: companyID,
		TaskID:    taskID,
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) assetCounts(ginCtx *gin.Context) {
	taskID, _ := strconv.ParseInt(ginCtx.Query("task_id"), 10, 64)
	counts, err := handler.service.AssetCounts(ginCtx.Request.Context(), taskID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, counts)
}

func (handler *AssetHandler) insertAssets(ginCtx *gin.Context) {
	var request InsertAssetsRequest
	if err := BindJSON(ginCtx, 0, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.InsertAssets(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) deleteAssets(ginCtx *gin.Context) {
	var request DeleteAssetsRequest
	if err := BindJSON(ginCtx, 0, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	if len(request.IDs) == 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "ids required"})
		return
	}
	deleted, err := handler.service.DeleteAssets(ginCtx.Request.Context(), request.IDs)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"deleted": deleted})
}

func (handler *AssetHandler) listCompanies(ginCtx *gin.Context) {
	companies, err := handler.service.ListCompanies(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, companies)
}

func (handler *AssetHandler) createCompany(ginCtx *gin.Context) {
	var request CreateCompanyRequest
	if err := BindJSON(ginCtx, handler.maxMutationBodySize, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.CreateCompany(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusCreated, result)
}

func (handler *AssetHandler) getCompany(ginCtx *gin.Context) {
	companyID, err := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid id"})
		return
	}
	detail, err := handler.service.GetCompany(ginCtx.Request.Context(), companyID)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, detail)
}

func (handler *AssetHandler) deleteCompany(ginCtx *gin.Context) {
	companyID, err := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid id"})
		return
	}
	var request DeleteCompanyRequest
	if err := bindOptionalJSON(ginCtx, handler.maxMutationBodySize, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.DeleteCompany(ginCtx.Request.Context(), companyID, request.DeleteAssets)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) updateCompanyScope(ginCtx *gin.Context) {
	companyID, err := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid company id"})
		return
	}
	var request UpdateCompanyScopeRequest
	if err := BindJSON(ginCtx, handler.maxMutationBodySize, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.UpdateCompanyScope(ginCtx.Request.Context(), companyID, request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) reattributeCompanies(ginCtx *gin.Context) {
	if err := handler.service.ReattributeCompanies(ginCtx.Request.Context()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (handler *AssetHandler) scopeSentryStatus(ginCtx *gin.Context) {
	status, err := handler.service.ScopeSentryStatus(ginCtx.Request.Context())
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, status)
}

func (handler *AssetHandler) scopeSentryDatasource(ginCtx *gin.Context) {
	var request ScopeSentryDatasourceRequest
	if err := bindOptionalJSON(ginCtx, handler.maxMutationBodySize, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ScopeSentryDatasource(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) scopeSentryProjects(ginCtx *gin.Context) {
	result, err := handler.service.ScopeSentryProjects(ginCtx.Request.Context(), ScopeSentryListQuery{
		Page:   queryPositiveInt(ginCtx, "page", 1),
		Size:   queryPositiveInt(ginCtx, "size", 50),
		Search: ginCtx.Query("search"),
	})
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) scopeSentryTasks(ginCtx *gin.Context) {
	result, err := handler.service.ScopeSentryTasks(ginCtx.Request.Context(), ScopeSentryListQuery{
		Page:   queryPositiveInt(ginCtx, "page", 1),
		Size:   queryPositiveInt(ginCtx, "size", 50),
		Search: ginCtx.Query("search"),
	})
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *AssetHandler) scopeSentrySync(ginCtx *gin.Context) {
	var request ScopeSentrySyncRequest
	if err := BindJSON(ginCtx, 0, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.service.ScopeSentrySync(ginCtx.Request.Context(), request)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

// bindOptionalJSON accepts an empty request body (io.EOF) while still enforcing
// maxBytes and rejecting malformed or trailing JSON tokens.
func bindOptionalJSON(ginCtx *gin.Context, maxBytes int64, dst any) error {
	if ginCtx.Request == nil || ginCtx.Request.Body == nil {
		return nil
	}
	if maxBytes > 0 {
		ginCtx.Request.Body = http.MaxBytesReader(ginCtx.Writer, ginCtx.Request.Body, maxBytes)
	}
	decoder := json.NewDecoder(ginCtx.Request.Body)
	if err := decoder.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return classifyJSONError(err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return &ServiceError{Kind: ErrValidation, Message: "invalid JSON: multiple values"}
		}
		return classifyJSONError(err)
	}
	return nil
}

func queryPositiveInt(ginCtx *gin.Context, key string, fallback int) int {
	raw := ginCtx.Query(key)
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
