package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/mcphttp"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

var _ api.AssetService = (*assetService)(nil)

type assetService struct {
	server *Server
}

func newAssetService(server *Server) *assetService {
	return &assetService{server: server}
}

// resolveAssetCompanyFilter reports whether the requested company filter is
// invalid or refers to a company that does not exist.
func (service *assetService) resolveAssetCompanyFilter(pg *db.DB, query api.AssetListQuery) (bool, error) {
	if query.CompanyInvalid {
		return true, nil
	}
	if query.CompanyID == "" {
		return false, nil
	}
	company, err := pg.Companies().GetCompany(query.CompanyID)
	if err != nil {
		return false, &api.ServiceError{Cause: err}
	}
	return company == nil, nil
}

func combineCompanyDSL(dsl string, companyID string) string {
	companyClause := fmt.Sprintf("company_id==%q", companyID)
	trimmed := strings.TrimSpace(dsl)
	if trimmed == "" {
		return companyClause
	}
	return companyClause + " AND (" + trimmed + ")"
}

func (service *assetService) ListAssets(_ context.Context, query api.AssetListQuery) (api.AssetListResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.AssetListResult{}, err
	}
	empty, err := service.resolveAssetCompanyFilter(pg, query)
	if err != nil {
		return api.AssetListResult{}, err
	}
	if empty {
		return api.AssetListResult{Count: 0, Total: 0, Assets: []*api.Asset{}}, nil
	}
	store := pg.Assets()

	limit := query.Limit
	if limit <= 0 {
		limit = defaultAssetPageSize
	} else if limit > maxAssetPageSize {
		limit = maxAssetPageSize
	}
	offset := max(query.Offset, 0)

	assetType := query.Type
	var rows []*db.Asset
	// Count first so offsets past the tail return an empty page without scanning rows.
	total := 0
	useDSL := query.DSL != "" || (query.CompanyID != "" && query.TaskID != "")

	if useDSL {
		dsl := query.DSL
		if dsl != "" {
			if err := db.ValidateDSL(dsl); err != nil {
				return api.AssetListResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error()}
			}
		}
		if query.CompanyID != "" {
			dsl = combineCompanyDSL(dsl, query.CompanyID)
		}
		if err := db.ValidateDSL(dsl); err != nil {
			return api.AssetListResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error()}
		}
		total, err = store.CountDSL(dsl, assetType, query.TaskID)
		if err == nil && offset < total {
			rows, err = store.QueryDSL(dsl, assetType, query.TaskID, limit, offset)
		}
	} else {
		switch {
		case query.CompanyID != "":
			total, err = store.CountByCompany(query.CompanyID, assetType)
			if err == nil && offset < total {
				rows, err = store.QueryByCompany(query.CompanyID, assetType, limit, offset)
			}
		case query.TaskID != "":
			total, err = store.CountByTask(query.TaskID, assetType)
			if err == nil && offset < total {
				rows, err = store.QueryByTask(query.TaskID, assetType, limit, offset)
			}
		default:
			if assetType == "" {
				assetType = "root_domain"
			}
			total, err = store.CountByType(assetType)
			if err == nil && offset < total {
				rows, err = store.QueryByType(assetType, limit, offset)
			}
		}
	}

	if err != nil {
		return api.AssetListResult{}, &api.ServiceError{Cause: err}
	}
	assets := mapDBAssets(rows)
	return api.AssetListResult{
		Count:  len(assets),
		Total:  total,
		Assets: assets,
	}, nil
}

func (service *assetService) AssetCounts(_ context.Context, taskID string) (map[string]int, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	store := pg.Assets()
	var counts map[string]int
	if taskID != "" {
		counts, err = store.CountsByTypeForTask(taskID)
	} else {
		counts, err = store.CountsByType()
	}
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return counts, nil
}

func (service *assetService) AssetCountsForCompany(_ context.Context, companyID, taskID string) (map[string]int, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	empty, err := service.resolveAssetCompanyFilter(pg, api.AssetListQuery{CompanyID: companyID})
	if err != nil {
		return nil, err
	}
	if empty {
		return map[string]int{}, nil
	}
	assets, err := pg.Assets().QueryByCompany(companyID, "", 0, 0)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	counts := map[string]int{}
	for _, asset := range assets {
		if asset == nil {
			continue
		}
		if taskID != "" && !slices.Contains(asset.TaskIDs, taskID) {
			continue
		}
		counts[asset.Type]++
	}
	return counts, nil
}

func (service *assetService) InsertAssets(_ context.Context, request api.InsertAssetsRequest) (api.InsertAssetsResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.InsertAssetsResult{}, err
	}
	store := pg.Assets()

	var results []api.InsertAssetResult
	var errs []api.InsertAssetError

	for index, item := range request.Assets {
		id, err := upsertAssetItem(store, request.TaskID, item)
		if err != nil {
			errs = append(errs, api.InsertAssetError{Index: index, Error: err.Error()})
			continue
		}
		if request.TaskID != "" {
			_ = store.SetTaskAssetSource(request.TaskID, id, "api", "registered through the asset API", nil)
		}
		results = append(results, api.InsertAssetResult{Index: index, ID: id, Type: item.Type})
	}
	return api.InsertAssetsResult{
		Results: results,
		Errors:  errs,
	}, nil
}

func (service *assetService) DeleteAssets(_ context.Context, ids []string) (int64, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return 0, err
	}
	store := pg.Assets()
	if len(ids) == 0 {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "ids required"}
	}
	deleted, err := store.DeleteByIDs(ids)
	if err != nil {
		return 0, &api.ServiceError{Cause: err}
	}
	return deleted, nil
}

func (service *assetService) ListCompanies(_ context.Context) ([]*api.CompanyWithScope, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	store := pg.Companies()
	rows, err := store.ListCompanies()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if rows == nil {
		return nil, nil
	}
	companies := make([]*api.CompanyWithScope, 0, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		companies = append(companies, &api.CompanyWithScope{
			Company:    mapDBCompany(row.Company),
			Scope:      mapDBScopeRules(row.Scope),
			AssetCount: row.AssetCount,
		})
	}
	return companies, nil
}

func (service *assetService) CreateCompany(_ context.Context, request api.CreateCompanyRequest) (api.CreateCompanyResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.CreateCompanyResult{}, err
	}
	store := pg.Companies()
	name := strings.TrimSpace(request.Name)
	if name == "" {
		return api.CreateCompanyResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "name required"}
	}
	inputs := mapScopeInputs(request.Scope)
	if err := db.ValidateCompanyScopeInputBounds(inputs); err != nil {
		return api.CreateCompanyResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error()}
	}
	id, added, skipped, invalid, scopeErrs, err := store.CreateCompanyWithScope(name, request.Logo, inputs, "api")
	if err != nil {
		if errors.Is(err, db.ErrCompanyNameConflict) {
			return api.CreateCompanyResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: "that company name already exists"}
		}
		var validationErr *db.CompanyScopeValidationError
		if errors.As(err, &validationErr) {
			return api.CreateCompanyResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: validationErr.Error()}
		}
		return api.CreateCompanyResult{}, &api.ServiceError{Cause: err}
	}
	if err := store.ApproveAllCompanyScope(id); err != nil {
		return api.CreateCompanyResult{}, &api.ServiceError{Cause: err}
	}
	return api.CreateCompanyResult{
		ID:           id,
		Created:      true,
		ScopeAdded:   added,
		ScopeSkipped: skipped,
		ScopeInvalid: invalid,
		ScopeErrors:  scopeErrs,
	}, nil
}

func (service *assetService) GetCompany(_ context.Context, companyID string) (api.CompanyDetail, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.CompanyDetail{}, err
	}
	store := pg.Companies()
	company, err := store.GetCompany(companyID)
	if err != nil {
		return api.CompanyDetail{}, &api.ServiceError{Cause: err}
	}
	if company == nil {
		return api.CompanyDetail{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "company not found"}
	}
	scope, err := store.GetScope(companyID)
	if err != nil {
		return api.CompanyDetail{}, &api.ServiceError{Cause: err}
	}
	mappedCompany := mapDBCompany(*company)
	return api.CompanyDetail{
		Company: &mappedCompany,
		Scope:   mapDBScopeRules(scope),
	}, nil
}

func (service *assetService) DeleteCompany(_ context.Context, companyID string, deleteAssets bool) (api.DeleteCompanyResult, error) {
	if _, err := service.server.requirePG(); err != nil {
		return api.DeleteCompanyResult{}, err
	}
	assetsDeleted, err := service.server.m.DeleteCompanyWithAssets(companyID, deleteAssets)
	if err != nil {
		if errors.Is(err, db.ErrCompanyNotFound) {
			return api.DeleteCompanyResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "company not found"}
		}
		return api.DeleteCompanyResult{}, &api.ServiceError{Cause: err}
	}
	return api.DeleteCompanyResult{
		Deleted:       1,
		AssetsDeleted: assetsDeleted,
	}, nil
}

func (service *assetService) UpdateCompanyScope(_ context.Context, companyID string, request api.UpdateCompanyScopeRequest) (api.UpdateCompanyScopeResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.UpdateCompanyScopeResult{}, err
	}
	store := pg.Companies()
	inputs := mapScopeInputs(request.Scope)
	if err := db.ValidateCompanyScopeInputBounds(inputs); err != nil {
		return api.UpdateCompanyScopeResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error()}
	}

	var added, skipped, invalid int
	var scopeErrs []string
	var mutationErr error
	if request.Reset {
		added, invalid, scopeErrs, mutationErr = store.UpdateScopeInputsChecked(companyID, inputs, request.Reason)
	} else {
		added, skipped, invalid, scopeErrs, mutationErr = store.AddScopeInputsChecked(companyID, inputs, request.Reason)
	}
	if mutationErr != nil {
		if errors.Is(mutationErr, db.ErrCompanyNotFound) {
			return api.UpdateCompanyScopeResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "company not found"}
		}
		var validationErr *db.CompanyScopeValidationError
		if errors.As(mutationErr, &validationErr) {
			return api.UpdateCompanyScopeResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: validationErr.Error()}
		}
		return api.UpdateCompanyScopeResult{}, &api.ServiceError{Cause: mutationErr}
	}
	if request.Reset {
		if err := store.ApproveAllCompanyScope(companyID); err != nil {
			return api.UpdateCompanyScopeResult{}, &api.ServiceError{Cause: err}
		}
	} else if err := store.ApproveCompanyScopeInputs(companyID, inputs); err != nil {
		return api.UpdateCompanyScopeResult{}, &api.ServiceError{Cause: err}
	}

	result := api.UpdateCompanyScopeResult{
		Added:   added,
		Skipped: skipped,
		Invalid: invalid,
		Errors:  scopeErrs,
	}
	// Pre-existing malformed IP rows do not fault the committed rule change, but
	// must still be surfaced so operators see why IP/CIDR matching skips them.
	if warning, err := store.MalformedIPAssetWarning(); err == nil && warning != "" {
		result.Warnings = []string{warning}
	}
	return result, nil
}

func (service *assetService) ReattributeCompanies(_ context.Context) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	store := pg.Companies()
	if err := store.RecomputeAttribution(); err != nil {
		return &api.ServiceError{Cause: err}
	}
	return nil
}

func (service *assetService) ScopeSentryStatus(ctx context.Context) (api.ScopeSentryStatus, error) {
	if _, err := service.server.requirePG(); err != nil {
		return api.ScopeSentryStatus{}, err
	}
	mcpServer, err := service.server.findMCPByName(scopeSentryMCPName)
	if err != nil {
		return api.ScopeSentryStatus{}, &api.ServiceError{Cause: err}
	}
	status := api.ScopeSentryStatus{
		Exists: mcpServer != nil,
		Tools:  []string{},
	}
	if mcpServer == nil {
		return status, nil
	}

	configured := mcpServer.URL != "" && envHasValue(mcpServer.Env)
	serverURL := mcpServer.URL
	status.Configured = configured
	status.Enabled = mcpServer.Enabled
	status.URL = &serverURL
	if mcpServer.Tools != nil {
		status.Tools = mcpServer.Tools
	}
	if configured && mcpServer.Enabled {
		probeCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		if client, dialErr := mcphttp.New(probeCtx, mcpServer.Name, mcpServer.URL, jsonStrMap(mcpServer.Env), mcpServer.Insecure); dialErr == nil {
			if _, toolsErr := client.Tools(probeCtx); toolsErr == nil {
				status.Reachable = true
			}
			_ = client.Close()
		}
	}
	return status, nil
}

func (service *assetService) ScopeSentryDatasource(ctx context.Context, request api.ScopeSentryDatasourceRequest) (api.ScopeSentryDatasourceResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.ScopeSentryDatasourceResult{}, err
	}

	serverURL := strings.TrimSpace(request.URL)
	apiKey := strings.TrimSpace(request.APIKey)

	mcpServer, err := service.server.findMCPByName(scopeSentryMCPName)
	if err != nil {
		return api.ScopeSentryDatasourceResult{}, &api.ServiceError{Cause: err}
	}
	if mcpServer == nil {
		mcpServer = &db.MCPServer{
			Name:      scopeSentryMCPName,
			Transport: "http",
			Env:       json.RawMessage(`{"X-API-Key":""}`),
		}
	}
	if serverURL != "" {
		mcpServer.URL = serverURL
	}
	if apiKey != "" {
		envJSON, _ := json.Marshal(map[string]string{"X-API-Key": apiKey})
		mcpServer.Env = envJSON
	}
	mcpServer.Enabled = mcpServer.URL != "" && envHasValue(mcpServer.Env)

	id, err := pg.SaveMCP(mcpServer)
	if err != nil {
		return api.ScopeSentryDatasourceResult{}, &api.ServiceError{Cause: err}
	}
	mcpServer.ID = id
	if mcpServer.Enabled {
		discoverCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_ = service.server.discoverAndCacheMCP(discoverCtx, mcpServer)
		cancel()
	}
	return api.ScopeSentryDatasourceResult{ID: id, Enabled: mcpServer.Enabled}, nil
}

func (service *assetService) ScopeSentryProjects(ctx context.Context, query api.ScopeSentryListQuery) (api.ScopeSentryProjectsResult, error) {
	if _, err := service.server.requirePG(); err != nil {
		return api.ScopeSentryProjectsResult{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	client, err := service.server.scopeSentryClient(callCtx)
	if err != nil {
		return api.ScopeSentryProjectsResult{}, &api.ServiceError{Kind: api.ErrUpstream, Message: err.Error(), Cause: err}
	}
	defer client.Close()

	args := map[string]any{
		"pageIndex": positiveOrDefault(query.Page, 1),
		"pageSize":  positiveOrDefault(query.Size, 50),
	}
	if query.Search != "" {
		args["search"] = query.Search
	}
	rawText, err := client.Call(callCtx, "list_projects_data", args)
	if err != nil {
		return api.ScopeSentryProjectsResult{}, &api.ServiceError{
			Kind:    api.ErrUpstream,
			Message: "list_projects_data failed: " + err.Error(),
			Cause:   err,
		}
	}
	var envelope struct {
		Result map[string]json.RawMessage `json:"result"`
		Tag    map[string]int             `json:"tag"`
	}
	if err := json.Unmarshal([]byte(rawText), &envelope); err != nil {
		return api.ScopeSentryProjectsResult{}, &api.ServiceError{
			Kind:    api.ErrUpstream,
			Message: "failed to parse the project list: " + err.Error(),
			Cause:   err,
		}
	}
	projects := json.RawMessage("[]")
	if raw, ok := envelope.Result["All"]; ok && len(raw) > 0 {
		projects = raw
	}
	return api.ScopeSentryProjectsResult{
		Projects: projects,
		Tag:      envelope.Tag,
	}, nil
}

func (service *assetService) ScopeSentryTasks(ctx context.Context, query api.ScopeSentryListQuery) (api.ScopeSentryTasksResult, error) {
	if _, err := service.server.requirePG(); err != nil {
		return api.ScopeSentryTasksResult{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	client, err := service.server.scopeSentryClient(callCtx)
	if err != nil {
		return api.ScopeSentryTasksResult{}, &api.ServiceError{Kind: api.ErrUpstream, Message: err.Error(), Cause: err}
	}
	defer client.Close()

	args := map[string]any{
		"pageIndex": positiveOrDefault(query.Page, 1),
		"pageSize":  positiveOrDefault(query.Size, 50),
	}
	if query.Search != "" {
		args["search"] = query.Search
	}
	rawText, err := client.Call(callCtx, "list_tasks", args)
	if err != nil {
		return api.ScopeSentryTasksResult{}, &api.ServiceError{
			Kind:    api.ErrUpstream,
			Message: "list_tasks failed: " + err.Error(),
			Cause:   err,
		}
	}
	var envelope struct {
		List json.RawMessage `json:"list"`
	}
	if err := json.Unmarshal([]byte(rawText), &envelope); err != nil {
		return api.ScopeSentryTasksResult{}, &api.ServiceError{
			Kind:    api.ErrUpstream,
			Message: "failed to parse the task list: " + err.Error(),
			Cause:   err,
		}
	}
	tasks := envelope.List
	if len(tasks) == 0 {
		tasks = json.RawMessage("[]")
	}
	return api.ScopeSentryTasksResult{Tasks: tasks}, nil
}

func (service *assetService) ScopeSentrySync(ctx context.Context, request api.ScopeSentrySyncRequest) (api.ScopeSentrySyncResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.ScopeSentrySyncResult{}, err
	}
	assetStore := pg.Assets()
	companyStore := pg.Companies()
	if request.Dimension != "project" && request.Dimension != "task" {
		return api.ScopeSentrySyncResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "dimension must be project or task"}
	}
	if len(request.Targets) == 0 {
		return api.ScopeSentrySyncResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "targets must not be empty"}
	}
	assetTypes := request.AssetTypes
	if len(assetTypes) == 0 {
		assetTypes = []string{"subdomain", "service", "app"}
	}
	pageSize := request.PageSize
	if pageSize <= 0 || pageSize > 500 {
		pageSize = syncDefaultPage
	}

	syncCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	client, err := service.server.scopeSentryClient(syncCtx)
	if err != nil {
		return api.ScopeSentrySyncResult{}, &api.ServiceError{Kind: api.ErrUpstream, Message: err.Error(), Cause: err}
	}
	defer client.Close()

	synced := map[string]int{"subdomain": 0, "app": 0, "service": 0, "ip": 0}
	var companies []string
	var warnings, errs []string
	madeCompany := false

	for _, target := range request.Targets {
		filter := map[string]any{}
		switch request.Dimension {
		case "project":
			filter["project"] = []string{target}
			if request.CreateCompany {
				name, roots, metaErr := service.server.ssProjectMeta(syncCtx, client, target)
				if metaErr != nil {
					warnings = append(warnings, fmt.Sprintf("failed to fetch the details of project %s: %v", target, metaErr))
				} else if name != "" {
					companyID, upsertErr := companyStore.UpsertByName(name)
					if upsertErr != nil {
						warnings = append(warnings, fmt.Sprintf("failed to create the company %s: %v", name, upsertErr))
					} else {
						companies = append(companies, name)
						madeCompany = true
						if len(roots) > 0 {
							companyStore.AddScope(companyID, roots, "scopesentry:"+name)
						}
					}
				}
			}
		case "task":
			filter["task"] = []string{target}
		}

		for _, assetType := range assetTypes {
			ssType, ok := map[string]string{"subdomain": "subdomain", "service": "asset", "app": "app"}[assetType]
			if !ok {
				warnings = append(warnings, "unknown asset type, skipped: "+assetType)
				continue
			}
			items, truncated, fetchErr := service.server.ssPageAll(syncCtx, client, ssType, filter, pageSize)
			if fetchErr != nil {
				errs = append(errs, fmt.Sprintf("%s(%s) failed to fetch: %v", assetType, target, fetchErr))
				continue
			}
			if truncated {
				warnings = append(warnings, fmt.Sprintf("%s(%s) reached the cap of %d and was truncated", assetType, target, syncMaxPerType))
			}
			for _, raw := range items {
				if ingestErr := service.server.ssIngest(assetStore, assetType, raw, synced); ingestErr != "" {
					errs = append(errs, ingestErr)
				}
			}
		}
	}

	// Recompute after all assets are ingested so new scope rules attach to newly synced rows.
	if madeCompany {
		_ = companyStore.RecomputeAttribution()
	}

	return api.ScopeSentrySyncResult{
		Synced:    synced,
		Companies: companies,
		Warnings:  warnings,
		Errors:    errs,
	}, nil
}

func upsertAssetItem(store *db.AssetStore, taskID string, item api.InsertAssetItem) (string, error) {
	switch item.Type {
	case "root_domain":
		return store.UpsertRootDomain(db.UpsertRootDomainReq{Domain: item.Domain, ICP: item.ICP, TaskID: taskID})
	case "ip":
		ports := make([]db.PortService, len(item.OpenPorts))
		for index, port := range item.OpenPorts {
			ports[index] = db.PortService{Port: port.Port, Service: port.Service}
		}
		return store.UpsertIP(db.UpsertIPReq{IP: item.IP, BoundDomains: item.BoundDomains, OpenPorts: ports, TaskID: taskID})
	case "subdomain":
		return store.UpsertSubdomain(db.UpsertSubdomainReq{
			Domain:      item.Domain,
			RecordType:  item.RecordType,
			RecordValue: item.RecordValue,
			ICP:         item.ICP,
			TaskID:      taskID,
		})
	case "app":
		return store.UpsertApp(db.UpsertAppReq{
			Name:        item.AppName,
			BundleID:    item.BundleID,
			Category:    item.Category,
			Description: item.Description,
			ICP:         item.AppICP,
			TaskID:      taskID,
		})
	case "service":
		if item.URL != "" {
			serviceIP := item.ServiceIP
			if serviceIP == "" {
				serviceIP = item.IP
			}
			return store.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL:           item.URL,
				Technologies:  item.Technologies,
				StatusCode:    item.StatusCode,
				ContentLength: item.ContentLength,
				PageTitle:     item.PageTitle,
				FaviconMMH3:   item.FaviconMMH3,
				Auth:          item.Auth,
				IP:            serviceIP,
				TaskID:        taskID,
			})
		}
		return store.UpsertOtherService(db.UpsertOtherServiceReq{
			Domain:      item.Domain,
			IP:          item.IP,
			Port:        item.Port,
			ServiceName: item.ServiceName,
			Auth:        item.Auth,
			TaskID:      taskID,
		})
	case "endpoint":
		serviceIP := item.ServiceIP
		if serviceIP == "" {
			serviceIP = item.IP
		}
		return store.UpsertEndpoint(db.UpsertEndpointReq{
			URL:    item.URL,
			Method: item.Method,
			Params: item.Params,
			IP:     serviceIP,
			TaskID: taskID,
		})
	default:
		return "", fmt.Errorf("unknown type: %s", item.Type)
	}
}

func mapScopeInputs(inputs api.CompanyScopeInputs) []db.ScopeInput {
	out := make([]db.ScopeInput, len(inputs))
	for index, item := range inputs {
		out[index] = db.ScopeInput{Kind: item.Kind, Value: item.Value}
	}
	return out
}

func mapDBCompany(company db.Company) api.Company {
	return api.Company{
		ID:        company.ID,
		Name:      company.Name,
		NKey:      company.NKey,
		Logo:      company.Logo,
		CreatedAt: company.CreatedAt,
		UpdatedAt: company.UpdatedAt,
	}
}

func mapDBScopeRules(rules []db.ScopeRule) []api.CompanyScopeRule {
	if rules == nil {
		return nil
	}
	out := make([]api.CompanyScopeRule, len(rules))
	for index, rule := range rules {
		out[index] = api.CompanyScopeRule{
			ID:        rule.ID,
			CompanyID: rule.CompanyID,
			Kind:      rule.Kind,
			Domain:    rule.Domain,
			Net:       rule.Net,
			Value:     rule.Value,
			Raw:       rule.Raw,
			Reason:    rule.Reason,
		}
	}
	return out
}

func mapDBAssets(rows []*db.Asset) []*api.Asset {
	assets := make([]*api.Asset, 0, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		assets = append(assets, &api.Asset{
			ID:                row.ID,
			Type:              row.Type,
			CompanyID:         row.CompanyID,
			TaskIDs:           row.TaskIDs,
			Domain:            row.Domain,
			RootDomain:        row.RootDomain,
			IP:                row.IP,
			CSegment:          row.CSegment,
			Port:              row.Port,
			ICP:               row.ICP,
			BoundDomains:      row.BoundDomains,
			OpenPorts:         row.OpenPorts,
			RecordType:        row.RecordType,
			RecordValue:       row.RecordValue,
			BundleID:          row.BundleID,
			AppName:           row.AppName,
			Category:          row.Category,
			AppDescription:    row.AppDescription,
			AppICP:            row.AppICP,
			URL:               row.URL,
			ServiceType:       row.ServiceType,
			ServiceName:       row.ServiceName,
			FaviconMMH3:       row.FaviconMMH3,
			StatusCode:        row.StatusCode,
			ContentLength:     row.ContentLength,
			PageTitle:         row.PageTitle,
			Technologies:      row.Technologies,
			Auth:              row.Auth,
			Method:            row.Method,
			Params:            row.Params,
			Extra:             row.Extra,
			LastSeen:          row.LastSeen,
			TaskSource:        row.TaskSource,
			TaskSourceSummary: row.TaskSourceSummary,
			TaskSourceNodeID:  row.TaskSourceNodeID,
		})
	}
	return assets
}

func positiveOrDefault(value, fallback int) int {
	if value > 0 {
		return value
	}
	return fallback
}
