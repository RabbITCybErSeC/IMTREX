package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/evidence"
	"github.com/RabbITCybErSeC/IMTREX/report"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

var _ api.FindingService = (*findingService)(nil)

type findingService struct {
	server *Server
}

func newFindingService(server *Server) *findingService {
	return &findingService{server: server}
}

// resolveFindingCompanyFilter validates the requested company and returns the
// asset IDs attributed to it. empty=true means the filter is invalid or unknown
// and callers must return an empty result set.
func (service *findingService) resolveFindingCompanyFilter(pg *db.DB, filter api.FindingFilter) (map[int64]bool, bool, error) {
	if filter.CompanyInvalid || filter.CompanyID < 0 {
		return nil, true, nil
	}
	if filter.CompanyID == 0 {
		return nil, false, nil
	}
	company, err := pg.Companies().GetCompany(filter.CompanyID)
	if err != nil {
		return nil, false, &api.ServiceError{Cause: err}
	}
	if company == nil {
		return nil, true, nil
	}
	assets, err := pg.Assets().QueryByCompany(filter.CompanyID, "", 0, 0)
	if err != nil {
		return nil, false, &api.ServiceError{Cause: err}
	}
	companyAssets := make(map[int64]bool, len(assets))
	for _, asset := range assets {
		if asset != nil {
			companyAssets[asset.ID] = true
		}
	}
	return companyAssets, false, nil
}

func findingMatchesCompanyAssets(finding *db.DBFinding, companyAssets map[int64]bool) bool {
	if finding == nil {
		return false
	}
	for _, assetID := range finding.AssetIDs {
		if companyAssets[assetID] {
			return true
		}
	}
	return false
}

func filterFindingsByCompany(findings []*db.DBFinding, companyAssets map[int64]bool) []*db.DBFinding {
	filtered := make([]*db.DBFinding, 0, len(findings))
	for _, finding := range findings {
		if findingMatchesCompanyAssets(finding, companyAssets) {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}

func findingDTOMatchesCompany(finding api.FindingDTO, companyAssets map[int64]bool) bool {
	for _, asset := range finding.Assets {
		assetID, err := strconv.ParseInt(asset.ID, 10, 64)
		if err == nil && companyAssets[assetID] {
			return true
		}
	}
	return false
}

func emptyServerFindingStats() *api.FindingStats {
	return &api.FindingStats{
		VulnClasses: []string{},
		Tasks:       []api.FindingTaskOption{},
	}
}

func emptyFindingAssetTree() *api.FindingAssetTree {
	return &api.FindingAssetTree{Nodes: []api.FindingAssetNode{}, FindingTotal: 0}
}

func emptyFindingGroupsPage(page, limit int) api.FindingGroupsPage {
	return api.FindingGroupsPage{
		Items:        []api.FindingGroup{},
		Total:        0,
		FindingTotal: 0,
		Page:         page,
		PageSize:     limit,
	}
}

func (service *findingService) ListFindings(ctx context.Context, query api.FindingListQuery) (api.FindingListResult, error) {
	if query.Task != "" {
		task := service.server.m.ResolveTask(query.Task)
		if task == nil {
			return api.FindingListResult{Items: []api.FindingDTO{}}, nil
		}
		findingNodes, err := task.Store.ListByKind(db.KindFinding, 200)
		if err != nil {
			return api.FindingListResult{}, &api.ServiceError{Cause: err}
		}
		taskID, _ := strconv.ParseInt(task.ID, 10, 64)
		meta, err := service.server.m.pg.FindingMetaByNodeID(taskID)
		if err != nil {
			log.Printf("[findings] task=%s meta: %v", task.ID, err)
		}
		var assetIDs []int64
		for _, item := range meta {
			assetIDs = append(assetIDs, item.AssetIDs...)
		}
		items := mapServerFindingDTOs(findingDTOsForTask(task, findingNodes, meta, service.server.resolveAssetIDs(assetIDs)))
		applyFindingMetaToDTOs(items, findingNodes, meta)

		sources, err := task.Store.DirectSourceStores()
		if err != nil {
			return api.FindingListResult{}, &api.ServiceError{Cause: err}
		}
		for _, source := range sources {
			nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
			if listErr != nil {
				return api.FindingListResult{}, &api.ServiceError{Cause: listErr}
			}
			for _, node := range nodes {
				node.SourceTaskID = source.Task.TaskID
				node.Inherited = true
			}
			sourceMeta, metaErr := service.server.m.pg.FindingMetaByNodeID(source.Task.TaskID)
			if metaErr != nil {
				log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
			}
			var sourceAssetIDs []int64
			for _, item := range sourceMeta {
				sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
			}
			inherited := findingDTOsForOwner(
				i64s(source.Task.TaskID),
				source.Task.Description,
				nodes,
				sourceMeta,
				service.server.resolveAssetIDs(sourceAssetIDs),
			)
			mappedInherited := mapServerFindingDTOs(inherited)
			applyFindingMetaToDTOs(mappedInherited, nodes, sourceMeta)
			items = append(items, mappedInherited...)
		}
		if query.Filter.CompanyInvalid || query.Filter.CompanyID > 0 {
			pg, pgErr := service.server.requirePG()
			if pgErr != nil {
				return api.FindingListResult{}, pgErr
			}
			companyAssets, empty, resolveErr := service.resolveFindingCompanyFilter(pg, query.Filter)
			if resolveErr != nil {
				return api.FindingListResult{}, resolveErr
			}
			if empty {
				return api.FindingListResult{Items: []api.FindingDTO{}}, nil
			}
			filtered := make([]api.FindingDTO, 0, len(items))
			for _, item := range items {
				if findingDTOMatchesCompany(item, companyAssets) {
					filtered = append(filtered, item)
				}
			}
			items = filtered
		}
		return api.FindingListResult{Items: items}, nil
	}

	pg, err := service.server.requirePG()
	if err != nil {
		return api.FindingListResult{}, err
	}
	if query.Filter.CompanyInvalid {
		if query.Paginated {
			page := max(query.Page, 1)
			limit := query.Limit
			if limit <= 0 {
				limit = 20
			} else if limit > 200 {
				limit = 200
			}
			return api.FindingListResult{Paginated: true, Items: []api.FindingDTO{}, Total: 0, Page: page, PageSize: limit}, nil
		}
		return api.FindingListResult{Items: []api.FindingDTO{}}, nil
	}
	companyAssets, companyEmpty, err := service.resolveFindingCompanyFilter(pg, query.Filter)
	if err != nil {
		return api.FindingListResult{}, err
	}
	if !query.Paginated {
		if companyEmpty {
			return api.FindingListResult{Items: []api.FindingDTO{}}, nil
		}
		rows, _ := pg.ListFindings(500)
		if query.Filter.CompanyID > 0 {
			rows = filterFindingsByCompany(rows, companyAssets)
		}
		assets := service.server.resolveFindingAssets(rows)
		items := make([]api.FindingDTO, 0, len(rows))
		for _, row := range rows {
			items = append(items, apiFindingFromDB(service.maybeVerifyFinding(ctx, row), assets))
		}
		return api.FindingListResult{Items: items}, nil
	}

	page := max(query.Page, 1)
	limit := query.Limit
	if limit <= 0 {
		limit = 20
	} else if limit > 200 {
		limit = 200
	}
	if companyEmpty {
		return api.FindingListResult{Paginated: true, Items: []api.FindingDTO{}, Total: 0, Page: page, PageSize: limit}, nil
	}
	if query.Filter.CompanyID > 0 {
		rows, err := pg.ListFindingsForExport(mapDBFindingFilter(query.Filter), nil)
		if err != nil {
			return api.FindingListResult{}, &api.ServiceError{Cause: err}
		}
		rows = filterFindingsByCompany(rows, companyAssets)
		if query.Filter.Sort != "severity" {
			sort.SliceStable(rows, func(left, right int) bool {
				if rows[left].CreatedAt.Equal(rows[right].CreatedAt) {
					return rows[left].ID > rows[right].ID
				}
				return rows[left].CreatedAt.After(rows[right].CreatedAt)
			})
		}
		total := len(rows)
		start := (page - 1) * limit
		if start >= total {
			rows = []*db.DBFinding{}
		} else {
			end := min(start+limit, total)
			rows = rows[start:end]
		}
		assets := service.server.resolveFindingAssets(rows)
		items := make([]api.FindingDTO, 0, len(rows))
		for _, row := range rows {
			items = append(items, apiFindingFromDB(service.maybeVerifyFinding(ctx, row), assets))
		}
		return api.FindingListResult{
			Paginated: true,
			Items:     items,
			Total:     total,
			Page:      page,
			PageSize:  limit,
		}, nil
	}
	rows, total, err := pg.ListFindingsPage(mapDBFindingFilter(query.Filter), page, limit)
	if err != nil {
		return api.FindingListResult{}, &api.ServiceError{Cause: err}
	}
	assets := service.server.resolveFindingAssets(rows)
	items := make([]api.FindingDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, apiFindingFromDB(service.maybeVerifyFinding(ctx, row), assets))
	}
	return api.FindingListResult{
		Paginated: true,
		Items:     items,
		Total:     total,
		Page:      page,
		PageSize:  limit,
	}, nil
}

func (service *findingService) FindingStats(ctx context.Context) (*api.FindingStats, error) {
	return service.FindingStatsForFilter(ctx, api.FindingFilter{})
}

func (service *findingService) FindingStatsForFilter(_ context.Context, filter api.FindingFilter) (*api.FindingStats, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if filter.CompanyInvalid {
		return emptyServerFindingStats(), nil
	}
	if filter.CompanyID > 0 {
		companyAssets, empty, resolveErr := service.resolveFindingCompanyFilter(pg, filter)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if empty {
			return emptyServerFindingStats(), nil
		}
		rows, listErr := pg.ListFindingsForExport(db.FindingFilter{}, nil)
		if listErr != nil {
			return nil, &api.ServiceError{Cause: listErr}
		}
		rows = filterFindingsByCompany(rows, companyAssets)
		stats := emptyServerFindingStats()
		vulnClasses := map[string]bool{}
		taskCounts := map[int64]int{}
		taskLastFound := map[int64]time.Time{}
		for _, row := range rows {
			stats.Total++
			if row.Status == db.FindingPending {
				stats.Pending++
			}
			switch row.Severity {
			case db.SeverityCritical:
				stats.Critical++
			case db.SeverityHigh:
				stats.High++
			case db.SeverityMedium:
				stats.Medium++
			case db.SeverityLow:
				stats.Low++
			}
			if row.VulnClass != "" {
				vulnClasses[row.VulnClass] = true
			}
			if row.TaskID != nil {
				taskID := *row.TaskID
				taskCounts[taskID]++
				if row.CreatedAt.After(taskLastFound[taskID]) {
					taskLastFound[taskID] = row.CreatedAt
				}
			}
		}
		for vulnClass := range vulnClasses {
			stats.VulnClasses = append(stats.VulnClasses, vulnClass)
		}
		sort.Strings(stats.VulnClasses)
		taskIDs := make([]int64, 0, len(taskCounts))
		for taskID := range taskCounts {
			taskIDs = append(taskIDs, taskID)
		}
		sort.SliceStable(taskIDs, func(left, right int) bool {
			return taskLastFound[taskIDs[left]].After(taskLastFound[taskIDs[right]])
		})
		for _, taskID := range taskIDs {
			option := api.FindingTaskOption{ID: taskID, Count: taskCounts[taskID]}
			if task, ok := service.server.m.Task(i64s(taskID)); ok && task != nil {
				option.Name = task.Name
				option.Description = task.Description
			} else if persisted, getErr := pg.GetTask(taskID); getErr == nil && persisted != nil {
				option.Name = persisted.Name
				option.Description = persisted.Description
			}
			stats.Tasks = append(stats.Tasks, option)
		}
		return stats, nil
	}
	stats, err := pg.FindingStats()
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if stats == nil {
		return nil, nil
	}
	tasks := make([]api.FindingTaskOption, len(stats.Tasks))
	for index, taskOpt := range stats.Tasks {
		tasks[index] = api.FindingTaskOption{
			ID:          taskOpt.ID,
			Name:        taskOpt.Name,
			Description: taskOpt.Description,
			Count:       taskOpt.Count,
		}
	}
	return &api.FindingStats{
		Total:       stats.Total,
		Pending:     stats.Pending,
		Critical:    stats.Critical,
		High:        stats.High,
		Medium:      stats.Medium,
		Low:         stats.Low,
		VulnClasses: stats.VulnClasses,
		Tasks:       tasks,
	}, nil
}

func (service *findingService) ExportFindings(ctx context.Context, query api.FindingExportQuery) (api.FindingExportResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.FindingExportResult{}, err
	}

	var ids []int64
	var filter db.FindingFilter
	switch query.Scope {
	case "selected":
		for _, part := range strings.Split(query.IDs, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				return api.FindingExportResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad finding id: " + part}
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return api.FindingExportResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "no findings selected"}
		}
	case "all":
	case "filtered", "":
		filter = mapDBFindingFilter(query.Filter)
	default:
		return api.FindingExportResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad scope: " + query.Scope}
	}

	switch query.Format {
	case "md-single", "md-zip", "csv", "json":
	default:
		return api.FindingExportResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad format: " + query.Format}
	}

	findings, err := pg.ListFindingsForExport(filter, ids)
	if err != nil {
		return api.FindingExportResult{}, &api.ServiceError{Cause: err}
	}
	if query.Filter.CompanyInvalid || query.Filter.CompanyID > 0 {
		companyAssets, empty, resolveErr := service.resolveFindingCompanyFilter(pg, query.Filter)
		if resolveErr != nil {
			return api.FindingExportResult{}, resolveErr
		}
		if empty {
			findings = nil
		} else {
			findings = filterFindingsByCompany(findings, companyAssets)
		}
	}
	for _, finding := range findings {
		service.maybeVerifyFinding(ctx, finding)
	}

	stage, err := os.MkdirTemp("", "imtrex-finding-export-")
	if err != nil {
		return api.FindingExportResult{}, &api.ServiceError{Cause: err}
	}
	cleanupStage := func() { _ = os.RemoveAll(stage) }

	if err := service.server.evidenceStore().StageFindingsExport(ctx, findings, stage, query.Format == "md-zip"); err != nil {
		cleanupStage()
		return api.FindingExportResult{}, mapEvidenceError(err)
	}

	now := time.Now()
	stamp := now.Format("20060102-150405")

	switch query.Format {
	case "md-single":
		cleanupStage()
		return api.FindingExportResult{
			ContentType: "text/markdown; charset=utf-8",
			Filename:    "findings-" + stamp + ".md",
			Data:        []byte(report.FindingsMarkdown(findings, now)),
		}, nil
	case "md-zip":
		zipPath := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(zipPath, findings, stage, now); err != nil {
			cleanupStage()
			return api.FindingExportResult{}, &api.ServiceError{Cause: err}
		}
		file, err := os.Open(zipPath)
		if err != nil {
			cleanupStage()
			return api.FindingExportResult{}, &api.ServiceError{Cause: err}
		}
		return api.FindingExportResult{
			ContentType: "application/zip",
			Filename:    "findings-" + stamp + ".zip",
			ModTime:     now,
			Content:     file,
			Cleanup:     cleanupStage,
		}, nil
	case "csv":
		cleanupStage()
		return api.FindingExportResult{
			ContentType: "text/csv; charset=utf-8",
			Filename:    "findings-" + stamp + ".csv",
			Data:        report.FindingsCSV(findings),
		}, nil
	case "json":
		cleanupStage()
		assets := service.server.resolveFindingAssets(findings)
		out := make([]api.FindingDTO, 0, len(findings))
		for _, item := range findings {
			for index := range item.TrafficBindings {
				item.TrafficBindings[index].Snapshot.ReqHead = ""
				item.TrafficBindings[index].Snapshot.RespHead = ""
			}
			out = append(out, apiFindingFromDB(item, assets))
		}
		encoded, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return api.FindingExportResult{}, &api.ServiceError{Cause: err}
		}
		encoded = append(encoded, '\n')
		return api.FindingExportResult{
			ContentType: "application/json; charset=utf-8",
			Filename:    "findings-" + stamp + ".json",
			Data:        encoded,
		}, nil
	default:
		cleanupStage()
		return api.FindingExportResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad format: " + query.Format}
	}
}

func (service *findingService) GetFinding(ctx context.Context, findingID int64, contextTaskID string) (api.FindingDTO, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.FindingDTO{}, err
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.FindingDTO{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	finding = service.maybeVerifyFinding(ctx, finding)
	dto := findingFromDB(finding, service.server.resolveAssetIDs(finding.AssetIDs))
	if contextTaskID != "" {
		contextTask := service.server.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "context task not found"}
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, finding.TaskID)
		if !allowed {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not available in task context"}
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	mapped := mapServerFindingDTO(dto)
	mapped.POELevel = finding.POELevel
	mapped.VerificationStatus = finding.VerificationStatus
	mapped.VerificationNote = finding.VerificationNote
	mapped.Counterevidence = finding.Counterevidence
	mapped.ConfidenceRationale = finding.ConfidenceRationale
	mapped.ReportState = finding.ReportState
	return mapped, nil
}

func (service *findingService) FindingLineage(_ context.Context, findingID int64) (api.FindingLineageResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.FindingLineageResult{}, err
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.FindingLineageResult{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.FindingLineageResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	empty := api.FindingLineageResult{
		Nodes: []api.FindingLineageNode{},
		Edges: []api.FindingLineageEdge{},
	}
	if finding.NodeID == nil || finding.TaskID == nil {
		return empty, nil
	}
	task := service.server.m.ResolveTask(i64s(*finding.TaskID))
	if task == nil {
		return empty, nil
	}
	nodes, edges, err := task.Store.FindingLineage(*finding.NodeID)
	if err != nil {
		return api.FindingLineageResult{}, &api.ServiceError{Cause: err}
	}
	mappedNodes := make([]api.FindingLineageNode, 0, len(nodes))
	for _, node := range taskNodeDTOs(nodes) {
		mappedNodes = append(mappedNodes, api.FindingLineageNode{
			ID:           node.ID,
			Type:         node.Type,
			Payload:      node.Payload,
			Priority:     node.Priority,
			State:        node.State,
			Origin:       node.Origin,
			TS:           node.TS,
			SourceTaskID: node.SourceTaskID,
			Inherited:    node.Inherited,
			DeleteReason: node.DeleteReason,
		})
	}
	mappedEdges := make([]api.FindingLineageEdge, 0, len(edges))
	for _, edge := range edgeDTOs(edges) {
		mappedEdges = append(mappedEdges, api.FindingLineageEdge{
			Src: edge.Src,
			Dst: edge.Dst,
			Rel: edge.Rel,
		})
	}
	return api.FindingLineageResult{Nodes: mappedNodes, Edges: mappedEdges}, nil
}

func (service *findingService) PatchFinding(ctx context.Context, findingID int64, request api.PatchFindingRequest) (api.FindingDTO, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.FindingDTO{}, err
	}
	if request.Status == nil && request.Severity == nil && request.Name == nil && request.VulnClass == nil &&
		request.POELevel == nil && request.Counterevidence == nil && request.ConfidenceRationale == nil &&
		request.ReportState == nil && request.VerificationStatus == nil && request.VerificationNote == nil {
		return api.FindingDTO{}, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: "nothing to update: provide status/severity/name/vulnclass/poe_level/counterevidence/confidence_rationale/report_state",
		}
	}
	verificationUpdate := db.FindingVerificationUpdate{}
	hasVerificationUpdate := false
	if request.POELevel != nil {
		if !db.ValidPOELevel(*request.POELevel) {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("bad poe_level: %d (must be 0-4)", *request.POELevel)}
		}
		verificationUpdate.POELevel = request.POELevel
		hasVerificationUpdate = true
	}
	if request.Counterevidence != nil {
		value := strings.TrimSpace(*request.Counterevidence)
		verificationUpdate.Counterevidence = &value
		hasVerificationUpdate = true
	}
	if request.ConfidenceRationale != nil {
		value := strings.TrimSpace(*request.ConfidenceRationale)
		verificationUpdate.ConfidenceRationale = &value
		hasVerificationUpdate = true
	}
	if request.ReportState != nil {
		if !db.ValidReportState(*request.ReportState) {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad report_state: " + *request.ReportState}
		}
		verificationUpdate.ReportState = request.ReportState
		hasVerificationUpdate = true
	}
	if request.VerificationStatus != nil {
		if *request.VerificationStatus == db.VerificationVerified {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrValidation, Message: "verification_status=verified is only set by machine verification or a completed retest"}
		}
		if !db.ValidVerificationStatus(*request.VerificationStatus) {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad verification_status: " + *request.VerificationStatus}
		}
		verificationUpdate.VerificationStatus = request.VerificationStatus
		hasVerificationUpdate = true
	}
	if request.VerificationNote != nil {
		value := strings.TrimSpace(*request.VerificationNote)
		verificationUpdate.VerificationNote = &value
		hasVerificationUpdate = true
	}
	if hasVerificationUpdate {
		affected, err := pg.UpdateFindingVerification(ctx, findingID, verificationUpdate)
		if err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
		if affected == 0 {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
		}
	}
	if request.Status != nil {
		if !db.ValidFindingStatus(*request.Status) {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad status: " + *request.Status}
		}
		from, found, notified, err := pg.SetFindingStatusWithNotify(ctx, findingID, *request.Status)
		if err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
		if !found {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
		}
		if !notified && from != *request.Status {
			log.Printf("[notify] the status change event was not registered finding=%d %s->%s (the status was updated)", findingID, from, *request.Status)
		}
		if err := pg.SyncFindingNodeStatus(findingID, *request.Status); err != nil {
			log.Printf("[findings] failed to mirror status onto finding node %d: %v", findingID, err)
		}
	}
	if request.Severity != nil {
		if !db.ValidSeverity(*request.Severity) {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad severity: " + *request.Severity}
		}
		affected, err := pg.SetFindingSeverity(findingID, *request.Severity)
		if err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
		if affected == 0 {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
		}
	}
	if request.Name != nil {
		affected, err := pg.SetFindingName(findingID, strings.TrimSpace(*request.Name))
		if err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
		if affected == 0 {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
		}
	}
	if request.VulnClass != nil {
		affected, err := pg.SetFindingVulnClass(findingID, strings.TrimSpace(*request.VulnClass))
		if err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
		if affected == 0 {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
		}
	}
	shouldVerify := request.POELevel != nil || request.VulnClass != nil || request.Counterevidence != nil || request.ConfidenceRationale != nil
	if shouldVerify {
		finding, err := pg.GetFinding(findingID)
		if err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
		if finding == nil {
			return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
		}
		if _, err := service.server.verifyFindingRecord(ctx, finding); err != nil {
			return api.FindingDTO{}, &api.ServiceError{Cause: err}
		}
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.FindingDTO{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	return apiFindingFromDB(finding, service.server.resolveAssetIDs(finding.AssetIDs)), nil
}

func (service *findingService) BulkUpdateFindings(ctx context.Context, request api.BulkFindingUpdateRequest) (api.BulkFindingUpdateResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.BulkFindingUpdateResult{}, err
	}
	if len(request.IDs) == 0 {
		return api.BulkFindingUpdateResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "no findings selected"}
	}
	if len(request.IDs) > db.MaxBulkFindingIDs {
		return api.BulkFindingUpdateResult{}, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("at most %d findings may be updated at once", db.MaxBulkFindingIDs),
		}
	}
	if request.Status == nil && request.ReportState == nil {
		return api.BulkFindingUpdateResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "nothing to update: provide status and/or report_state"}
	}
	if request.Status != nil && !db.ValidFindingStatus(*request.Status) {
		return api.BulkFindingUpdateResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad status: " + *request.Status}
	}
	if request.ReportState != nil && !db.ValidReportState(*request.ReportState) {
		return api.BulkFindingUpdateResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "bad report_state: " + *request.ReportState}
	}
	updated, err := pg.BulkUpdateFindings(ctx, request.IDs, request.Status, request.ReportState)
	if err != nil {
		return api.BulkFindingUpdateResult{}, &api.ServiceError{Cause: err}
	}
	return api.BulkFindingUpdateResult{Updated: updated}, nil
}

func (service *findingService) DeleteFinding(_ context.Context, findingID int64) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	affected, err := pg.DeleteFinding(findingID)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if affected == 0 {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	return nil
}

type companyFindingGroupState struct {
	group        db.FindingGroup
	severityRank int
}

func findingSeverityRank(severity string) int {
	switch severity {
	case db.SeverityCritical:
		return 4
	case db.SeverityHigh:
		return 3
	case db.SeverityMedium:
		return 2
	case db.SeverityLow:
		return 1
	default:
		return 0
	}
}

func (service *findingService) fillCompanyFindingGroupTask(pg *db.DB, state *companyFindingGroupState) {
	if state == nil || state.group.TaskID == nil {
		return
	}
	taskID := *state.group.TaskID
	if task, ok := service.server.m.Task(i64s(taskID)); ok && task != nil {
		state.group.TaskName = task.Name
		state.group.TaskDescription = task.Description
		lifecycle := task.lifecycleSnapshot()
		switch {
		case isTerminalStatus(lifecycle.Status):
			state.group.TaskStatus = lifecycle.Status
		case lifecycle.Queued:
			state.group.TaskStatus = "queued"
		case lifecycle.Paused:
			state.group.TaskStatus = "paused"
		case service.server.engine != nil:
			state.group.TaskStatus = service.server.resolvedTaskStatus(task)
		default:
			state.group.TaskStatus = lifecycle.Status
		}
		return
	}
	persisted, err := pg.GetTask(taskID)
	if err != nil || persisted == nil {
		return
	}
	state.group.TaskName = persisted.Name
	state.group.TaskDescription = persisted.Description
	switch {
	case isTerminalStatus(persisted.Status):
		state.group.TaskStatus = persisted.Status
	case persisted.Queued:
		state.group.TaskStatus = "queued"
	case persisted.Paused:
		state.group.TaskStatus = "paused"
	default:
		state.group.TaskStatus = persisted.Status
	}
}

func (service *findingService) companyFindingGroups(
	pg *db.DB,
	filter api.FindingFilter,
	companyAssets map[int64]bool,
	page int,
	limit int,
) (api.FindingGroupsPage, error) {
	rows, err := pg.ListFindingsForExport(mapDBFindingFilter(filter), nil)
	if err != nil {
		return api.FindingGroupsPage{}, &api.ServiceError{Cause: err}
	}
	rows = filterFindingsByCompany(rows, companyAssets)
	states := map[int64]*companyFindingGroupState{}
	var unassigned *companyFindingGroupState
	for _, row := range rows {
		var state *companyFindingGroupState
		if row.TaskID == nil {
			if unassigned == nil {
				unassigned = &companyFindingGroupState{}
			}
			state = unassigned
		} else {
			taskID := *row.TaskID
			state = states[taskID]
			if state == nil {
				id := taskID
				state = &companyFindingGroupState{group: db.FindingGroup{TaskID: &id}}
				states[taskID] = state
			}
		}
		state.group.Count++
		switch row.Severity {
		case db.SeverityCritical:
			state.group.Critical++
		case db.SeverityHigh:
			state.group.High++
		case db.SeverityMedium:
			state.group.Medium++
		case db.SeverityLow:
			state.group.Low++
		}
		if rank := findingSeverityRank(row.Severity); rank > state.severityRank {
			state.severityRank = rank
		}
		if row.CreatedAt.After(state.group.LastFoundAt) {
			state.group.LastFoundAt = row.CreatedAt
		}
	}
	allStates := make([]*companyFindingGroupState, 0, len(states)+1)
	for _, state := range states {
		service.fillCompanyFindingGroupTask(pg, state)
		allStates = append(allStates, state)
	}
	if unassigned != nil {
		allStates = append(allStates, unassigned)
	}
	sort.SliceStable(allStates, func(left, right int) bool {
		leftState := allStates[left]
		rightState := allStates[right]
		if filter.Sort == "severity" && leftState.severityRank != rightState.severityRank {
			return leftState.severityRank > rightState.severityRank
		}
		if !leftState.group.LastFoundAt.Equal(rightState.group.LastFoundAt) {
			return leftState.group.LastFoundAt.After(rightState.group.LastFoundAt)
		}
		leftID := int64(-1)
		if leftState.group.TaskID != nil {
			leftID = *leftState.group.TaskID
		}
		rightID := int64(-1)
		if rightState.group.TaskID != nil {
			rightID = *rightState.group.TaskID
		}
		return leftID > rightID
	})
	total := len(allStates)
	findingTotal := len(rows)
	start := (page - 1) * limit
	if start >= total {
		allStates = nil
	} else {
		end := min(start+limit, total)
		allStates = allStates[start:end]
	}
	items := make([]api.FindingGroup, 0, len(allStates))
	for _, state := range allStates {
		group := state.group
		items = append(items, api.FindingGroup{
			TaskID:          group.TaskID,
			TaskName:        group.TaskName,
			TaskDescription: group.TaskDescription,
			TaskStatus:      group.TaskStatus,
			Count:           group.Count,
			Critical:        group.Critical,
			High:            group.High,
			Medium:          group.Medium,
			Low:             group.Low,
			LastFoundAt:     group.LastFoundAt,
		})
	}
	return api.FindingGroupsPage{
		Items:        items,
		Total:        total,
		FindingTotal: findingTotal,
		Page:         page,
		PageSize:     limit,
	}, nil
}

func mapFindingAssetTreeNodes(nodes []db.FindingAssetNode) []api.FindingAssetNode {
	mapped := make([]api.FindingAssetNode, 0, len(nodes))
	for _, node := range nodes {
		mapped = append(mapped, api.FindingAssetNode{
			Key:         node.Key,
			Parent:      node.Parent,
			Kind:        node.Kind,
			Label:       node.Label,
			AssetID:     node.AssetID,
			CompanyID:   node.CompanyID,
			Self:        node.Self,
			Total:       node.Total,
			Critical:    node.Critical,
			High:        node.High,
			Medium:      node.Medium,
			Low:         node.Low,
			LastFoundAt: node.LastFoundAt,
		})
	}
	return mapped
}

func (service *findingService) companyFindingAssetTree(pg *db.DB, filter api.FindingFilter) (*api.FindingAssetTree, error) {
	_, empty, err := service.resolveFindingCompanyFilter(pg, filter)
	if err != nil {
		return nil, err
	}
	if empty {
		return emptyFindingAssetTree(), nil
	}
	tree, err := pg.BuildFindingAssetTree(mapDBFindingFilter(filter))
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if tree == nil {
		return emptyFindingAssetTree(), nil
	}
	byKey := make(map[string]db.FindingAssetNode, len(tree.Nodes))
	children := make(map[string][]string, len(tree.Nodes))
	for _, node := range tree.Nodes {
		byKey[node.Key] = node
		if node.Parent != "" {
			children[node.Parent] = append(children[node.Parent], node.Key)
		}
	}
	companyKey := "c:" + strconv.FormatInt(filter.CompanyID, 10)
	included := map[string]bool{}
	if root, ok := byKey[companyKey]; ok {
		stack := []string{companyKey}
		for len(stack) > 0 {
			key := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if included[key] {
				continue
			}
			included[key] = true
			stack = append(stack, children[key]...)
		}
		nodes := make([]db.FindingAssetNode, 0, len(included))
		for _, node := range tree.Nodes {
			if included[node.Key] {
				nodes = append(nodes, node)
			}
		}
		return &api.FindingAssetTree{
			Nodes:        mapFindingAssetTreeNodes(nodes),
			FindingTotal: root.Total,
			Truncated:    tree.Truncated,
			DroppedKinds: tree.DroppedKinds,
		}, nil
	}
	for _, node := range tree.Nodes {
		if node.CompanyID != filter.CompanyID {
			continue
		}
		stack := []string{node.Key}
		for len(stack) > 0 {
			key := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if included[key] {
				continue
			}
			included[key] = true
			stack = append(stack, children[key]...)
		}
	}
	if len(included) == 0 {
		return emptyFindingAssetTree(), nil
	}
	nodes := make([]db.FindingAssetNode, 0, len(included))
	findingTotal := 0
	for _, node := range tree.Nodes {
		if !included[node.Key] {
			continue
		}
		if node.Parent != "" && !included[node.Parent] {
			node.Parent = ""
			if node.Total > findingTotal {
				findingTotal = node.Total
			}
		}
		nodes = append(nodes, node)
	}
	return &api.FindingAssetTree{
		Nodes:        mapFindingAssetTreeNodes(nodes),
		FindingTotal: findingTotal,
		Truncated:    tree.Truncated,
		DroppedKinds: tree.DroppedKinds,
	}, nil
}

func (service *findingService) FindingGroups(_ context.Context, filter api.FindingFilter, page, limit int) (api.FindingGroupsPage, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.FindingGroupsPage{}, err
	}
	page = max(page, 1)
	if limit <= 0 {
		limit = 10
	} else if limit > 100 {
		limit = 100
	}
	if filter.CompanyInvalid {
		return emptyFindingGroupsPage(page, limit), nil
	}
	if filter.CompanyID > 0 {
		companyAssets, empty, resolveErr := service.resolveFindingCompanyFilter(pg, filter)
		if resolveErr != nil {
			return api.FindingGroupsPage{}, resolveErr
		}
		if empty {
			return emptyFindingGroupsPage(page, limit), nil
		}
		return service.companyFindingGroups(pg, filter, companyAssets, page, limit)
	}
	groups, total, findingTotal, err := pg.ListFindingGroups(mapDBFindingFilter(filter), page, limit)
	if err != nil {
		return api.FindingGroupsPage{}, &api.ServiceError{Cause: err}
	}
	// Overlay live engine status so groups stay consistent with task DTOs while running.
	if service.server.engine != nil {
		for index := range groups {
			if groups[index].TaskID == nil {
				continue
			}
			if task, ok := service.server.m.Task(i64s(*groups[index].TaskID)); ok {
				groups[index].TaskStatus = service.server.resolvedTaskStatus(task)
			}
		}
	}
	items := make([]api.FindingGroup, len(groups))
	for index, group := range groups {
		items[index] = api.FindingGroup{
			TaskID:          group.TaskID,
			TaskName:        group.TaskName,
			TaskDescription: group.TaskDescription,
			TaskStatus:      group.TaskStatus,
			Count:           group.Count,
			Critical:        group.Critical,
			High:            group.High,
			Medium:          group.Medium,
			Low:             group.Low,
			LastFoundAt:     group.LastFoundAt,
		}
	}
	return api.FindingGroupsPage{
		Items:        items,
		Total:        total,
		FindingTotal: findingTotal,
		Page:         page,
		PageSize:     limit,
	}, nil
}

func (service *findingService) FindingAssetTree(_ context.Context, filter api.FindingFilter) (*api.FindingAssetTree, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if filter.CompanyInvalid {
		return emptyFindingAssetTree(), nil
	}
	if filter.CompanyID > 0 {
		return service.companyFindingAssetTree(pg, filter)
	}
	tree, err := pg.BuildFindingAssetTree(mapDBFindingFilter(filter))
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if tree == nil {
		return nil, nil
	}
	return &api.FindingAssetTree{
		Nodes:        mapFindingAssetTreeNodes(tree.Nodes),
		FindingTotal: tree.FindingTotal,
		Truncated:    tree.Truncated,
		DroppedKinds: tree.DroppedKinds,
	}, nil
}

func (service *findingService) DeepenFinding(_ context.Context, findingID int64, rawDescription string) (api.DeepenFindingResult, error) {
	description := strings.TrimSpace(rawDescription)
	switch {
	case description == "":
		return api.DeepenFindingResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "description is required"}
	case utf8.RuneCountInString(description) > maxFindingFollowUpRunes:
		return api.DeepenFindingResult{}, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("description must be at most %d characters", maxFindingFollowUpRunes),
		}
	}

	pg, err := service.server.requirePG()
	if err != nil {
		return api.DeepenFindingResult{}, err
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.DeepenFindingResult{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.DeepenFindingResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	if finding.TaskID == nil || finding.NodeID == nil {
		return api.DeepenFindingResult{}, &api.ServiceError{
			Kind:    api.ErrConflict,
			Message: "finding origin task or node is no longer available",
		}
	}
	task, ok := service.server.m.Task(i64s(*finding.TaskID))
	if !ok || task == nil {
		return api.DeepenFindingResult{}, &api.ServiceError{
			Kind:    api.ErrConflict,
			Message: "finding origin task is no longer available",
		}
	}
	if !service.server.engine.beginTaskOperation(task.ID) {
		return api.DeepenFindingResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: "task is being deleted"}
	}
	defer service.server.engine.decInflight(task.ID)

	audit := db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: "manually submitted a deeper exploitation intent for the finding",
		Detail:  description,
	}
	intentID, audit, err := task.Store.AddFindingFollowUpIntent(findingID, *finding.NodeID, description, audit)
	if errors.Is(err, db.ErrFindingOriginUnavailable) {
		return api.DeepenFindingResult{}, &api.ServiceError{
			Kind:    api.ErrConflict,
			Message: "finding origin task or node is no longer available",
		}
	}
	if err != nil {
		return api.DeepenFindingResult{}, &api.ServiceError{Cause: err}
	}
	queued, err := service.server.admitTask(task, "resume")
	if err != nil {
		if rollbackErr := task.Store.DiscardOpenIntent(intentID); rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("discard follow-up intent %d: %w", intentID, rollbackErr))
		}
		return api.DeepenFindingResult{}, &api.ServiceError{Cause: err}
	}

	service.server.engine.Broadcaster().Publish(task.ID, audit)
	service.server.engine.touch(task.ID)

	state := "open"
	if current, stateErr := task.Store.GetNode(intentID); stateErr == nil && current != nil {
		state = current.State
	}
	return api.DeepenFindingResult{
		TaskID:   task.ID,
		IntentID: i64s(intentID),
		State:    state,
		Queued:   queued,
	}, nil
}

func (service *findingService) ListActiveRetests(ctx context.Context) ([]api.ActiveFindingRetest, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	rows, err := pg.ListActiveFindingRetests(ctx)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	items := make([]api.ActiveFindingRetest, len(rows))
	for index, row := range rows {
		items[index] = api.ActiveFindingRetest{
			ID:             row.ID,
			FindingID:      row.FindingID,
			ConversationID: row.ConversationID,
			Status:         row.Status,
		}
	}
	return items, nil
}

func (service *findingService) ListFindingRetests(_ context.Context, findingID int64) ([]api.FindingRetest, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	rows, err := pg.ListFindingRetests(findingID)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	items := make([]api.FindingRetest, len(rows))
	for index, row := range rows {
		items[index] = mapDBFindingRetest(*row)
	}
	return items, nil
}

func (service *findingService) StartFindingRetest(ctx context.Context, findingID int64, rawNotes string) (api.StartFindingRetestResult, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return api.StartFindingRetestResult{}, err
	}
	notes := strings.TrimSpace(rawNotes)
	if utf8.RuneCountInString(notes) > 4000 {
		return api.StartFindingRetestResult{}, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: "the retest notes may be at most 4000 characters",
		}
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	retestAgent, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{Cause: err}
	}
	if retestAgent == nil || !retestAgent.Enabled {
		return api.StartFindingRetestResult{}, &api.ServiceError{
			Kind:    api.ErrConflict,
			Message: "the finding retest agent does not exist or is not enabled; configure retester under agent management",
		}
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		tool, toolErr := pg.GetTool(key)
		if toolErr != nil {
			return api.StartFindingRetestResult{}, &api.ServiceError{Cause: toolErr}
		}
		if tool == nil || !tool.Enabled || !slices.Contains(tool.Agents, retestAgent.Key) {
			return api.StartFindingRetestResult{}, &api.ServiceError{
				Kind:    api.ErrConflict,
				Message: "enable and bind this tool for the retest agent: " + key,
			}
		}
	}
	if service.server.resolveChatAgent(&db.Conversation{AgentKey: retestAgent.Key}) == nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{
			Kind:    api.ErrUnavailable,
			Message: service.server.chatUnavailableReason(),
		}
	}
	if service.server.ctx != nil && service.server.ctx.Err() != nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{
			Kind:    api.ErrUnavailable,
			Message: "the service is shutting down",
		}
	}

	retest, conv, created, err := pg.CreateFindingRetest(ctx, findingID, notes)
	if errors.Is(err, sql.ErrNoRows) {
		return api.StartFindingRetestResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	if err != nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{Cause: err}
	}
	if created {
		busyKey := service.server.convBusyKey(conv.ID)
		service.server.chatMu.Lock()
		service.server.chatBusy[busyKey] = true
		service.server.chatMu.Unlock()
		service.server.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	mapped := mapDBFindingRetest(*retest)
	return api.StartFindingRetestResult{
		Retest:  &mapped,
		Created: created,
	}, nil
}

func (service *findingService) GetFindingTraffic(ctx context.Context, findingID int64, contextTaskID string) (*api.FindingTraffic, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, false); err != nil {
		return nil, err
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	traffic, err := pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, mapEvidenceError(err)
	}
	return mapDBFindingTraffic(trafficSummary(traffic)), nil
}

func (service *findingService) BindFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, refs []api.TrafficRef) (*api.FindingTraffic, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, true); err != nil {
		return nil, err
	}
	dbRefs := make([]db.TrafficRef, len(refs))
	for index, ref := range refs {
		dbRefs[index] = db.TrafficRef{TrafficID: ref.TrafficID, Role: ref.Role, Note: ref.Note}
	}
	traffic, err := service.server.evidenceStore().Bind(ctx, findingID, dbRefs)
	if err != nil {
		return nil, mapEvidenceError(err)
	}
	service.server.refreshFindingVerification(ctx, findingID)
	return mapDBFindingTraffic(trafficSummary(traffic)), nil
}

func (service *findingService) UpdateFindingTrafficBinding(
	ctx context.Context,
	findingID, bindingID int64,
	contextTaskID string,
	version int64,
	role, note *string,
	remove bool,
) (*api.FindingTraffic, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, true); err != nil {
		return nil, err
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if err := pg.EditFindingTraffic(ctx, findingID, bindingID, version, role, note, remove, nil); err != nil {
		return nil, mapEvidenceError(err)
	}
	traffic, err := pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, mapEvidenceError(err)
	}
	service.server.refreshFindingVerification(ctx, findingID)
	return mapDBFindingTraffic(trafficSummary(traffic)), nil
}

func (service *findingService) ReorderFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, version int64, order []int64) (*api.FindingTraffic, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, true); err != nil {
		return nil, err
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if err := pg.EditFindingTraffic(ctx, findingID, 0, version, nil, nil, false, order); err != nil {
		return nil, mapEvidenceError(err)
	}
	traffic, err := pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, mapEvidenceError(err)
	}
	return mapDBFindingTraffic(trafficSummary(traffic)), nil
}

func (service *findingService) GetFindingTrafficDetail(ctx context.Context, findingID, bindingID int64, contextTaskID string) (api.FindingTrafficDetail, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, false); err != nil {
		return api.FindingTrafficDetail{}, err
	}
	store := service.server.evidenceStore()
	var detail api.FindingTrafficDetail
	err := store.WithBinding(ctx, findingID, bindingID, func(binding db.FindingTrafficBinding) error {
		reqPreview, reqErr := readEvidencePreview(store, binding.Snapshot, "request", 0, 8192)
		if reqErr != nil {
			return reqErr
		}
		respPreview, respErr := readEvidencePreview(store, binding.Snapshot, "response", 0, 8192)
		if respErr != nil {
			return respErr
		}
		detail = api.FindingTrafficDetail{
			Binding:  mapDBFindingTrafficBinding(binding),
			Request:  mapServerEvidencePreview(reqPreview),
			Response: mapServerEvidencePreview(respPreview),
		}
		return nil
	})
	if err != nil {
		return api.FindingTrafficDetail{}, mapEvidenceError(err)
	}
	return detail, nil
}

func (service *findingService) GetFindingTrafficBodyPreview(
	ctx context.Context,
	findingID, bindingID int64,
	contextTaskID, side string,
	offset, length int64,
) (api.EvidencePreview, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, false); err != nil {
		return api.EvidencePreview{}, err
	}
	store := service.server.evidenceStore()
	binding, err := store.Binding(ctx, findingID, bindingID)
	if err != nil {
		return api.EvidencePreview{}, mapEvidenceError(err)
	}
	preview, err := readEvidencePreview(store, binding.Snapshot, side, offset, length)
	if err != nil {
		return api.EvidencePreview{}, mapEvidenceError(err)
	}
	return mapServerEvidencePreview(preview), nil
}

func (service *findingService) DownloadFindingTrafficBody(
	ctx context.Context,
	findingID, bindingID int64,
	contextTaskID, side string,
) (api.FindingTrafficBodyDownload, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, false); err != nil {
		return api.FindingTrafficBodyDownload{}, err
	}
	store := service.server.evidenceStore()
	binding, err := store.Binding(ctx, findingID, bindingID)
	if err != nil {
		return api.FindingTrafficBodyDownload{}, mapEvidenceError(err)
	}
	reader, length, err := store.OpenBody(binding.Snapshot, side)
	if err != nil {
		return api.FindingTrafficBodyDownload{}, mapEvidenceError(err)
	}
	return api.FindingTrafficBodyDownload{
		Reader:   reader,
		Length:   length,
		Filename: fmt.Sprintf("evidence-%d-%s.bin", bindingID, side),
	}, nil
}

func (service *findingService) authorizeFindingTrafficAccess(findingID int64, contextTaskID string, write bool) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if findingID <= 0 {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "invalid finding id"}
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	if contextTaskID != "" {
		task := service.server.m.ResolveTask(contextTaskID)
		if task == nil {
			return &api.ServiceError{Kind: api.ErrNotFound, Message: "context task not found"}
		}
		_, inherited, allowed := findingProvenanceInTask(task, finding.TaskID)
		if !allowed {
			return &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not available in task context"}
		}
		if write && inherited {
			return &api.ServiceError{
				Kind:    api.ErrForbidden,
				Message: "an inherited finding is read-only; change it in the source task",
			}
		}
	}
	return nil
}

func mapEvidenceError(err error) error {
	kind := api.ErrUnprocessable
	if errors.Is(err, db.ErrEvidenceConflict) || errors.Is(err, db.ErrTaskArchiveState) {
		kind = api.ErrConflict
	}
	if errors.Is(err, db.ErrFindingNotFound) || errors.Is(err, db.ErrEvidenceNotFound) {
		kind = api.ErrNotFound
	}
	return &api.ServiceError{Kind: kind, Message: err.Error(), Cause: err}
}

func mapDBFindingFilter(filter api.FindingFilter) db.FindingFilter {
	return db.FindingFilter{
		Severity:           normFilter(filter.Severity),
		Status:             normFilter(filter.Status),
		VulnClass:          normFilter(filter.VulnClass),
		TaskID:             normFilter(filter.TaskID),
		Query:              filter.Query,
		Sort:               filter.Sort,
		AssetScope:         strings.TrimSpace(filter.AssetScope),
		VerificationStatus: normFilter(filter.VerificationStatus),
		ReportState:        normFilter(filter.ReportState),
	}
}

func mapServerFindingDTOs(items []FindingDTO) []api.FindingDTO {
	out := make([]api.FindingDTO, len(items))
	for index, item := range items {
		out[index] = mapServerFindingDTO(item)
	}
	return out
}

func applyFindingMetaToDTOs(items []api.FindingDTO, nodes []*db.Node, meta map[int64]db.FindingMeta) {
	for index, node := range nodes {
		if index >= len(items) || node == nil {
			continue
		}
		m, ok := meta[node.ID]
		if !ok {
			continue
		}
		items[index].POELevel = m.POELevel
		items[index].VerificationStatus = m.VerificationStatus
		if items[index].VerificationStatus == "" {
			items[index].VerificationStatus = db.VerificationUnverified
		}
		items[index].VerificationNote = m.VerificationNote
		items[index].Counterevidence = m.Counterevidence
		items[index].ConfidenceRationale = m.ConfidenceRationale
		items[index].ReportState = m.ReportState
		if items[index].ReportState == "" {
			items[index].ReportState = db.ReportStateNone
		}
	}
}

func apiFindingFromDB(item *db.DBFinding, assets map[int64]*db.Asset) api.FindingDTO {
	dto := mapServerFindingDTO(findingFromDB(item, assets))
	dto.POELevel = item.POELevel
	dto.VerificationStatus = item.VerificationStatus
	if dto.VerificationStatus == "" {
		dto.VerificationStatus = db.VerificationUnverified
	}
	dto.VerificationNote = item.VerificationNote
	dto.Counterevidence = item.Counterevidence
	dto.ConfidenceRationale = item.ConfidenceRationale
	dto.ReportState = item.ReportState
	if dto.ReportState == "" {
		dto.ReportState = db.ReportStateNone
	}
	return dto
}

func mapServerFindingDTO(item FindingDTO) api.FindingDTO {
	var assets []api.FindingAssetDTO
	if item.Assets != nil {
		assets = make([]api.FindingAssetDTO, len(item.Assets))
		for index, asset := range item.Assets {
			assets[index] = api.FindingAssetDTO{
				ID:    asset.ID,
				Type:  asset.Type,
				Label: asset.Label,
			}
		}
	}
	var bindings []api.FindingTrafficBinding
	if item.TrafficBindings != nil {
		bindings = make([]api.FindingTrafficBinding, len(item.TrafficBindings))
		for index, binding := range item.TrafficBindings {
			bindings[index] = mapDBFindingTrafficBinding(binding)
		}
	}
	return api.FindingDTO{
		TrafficCount:          item.TrafficCount,
		EvidenceVersion:       item.EvidenceVersion,
		ReportEvidenceVersion: item.ReportEvidenceVersion,
		ReportStale:           item.ReportStale,
		TrafficBindings:       bindings,
		ID:                    item.ID,
		FindingID:             item.FindingID,
		VulnClass:             item.VulnClass,
		Name:                  item.Name,
		Severity:              item.Severity,
		Status:                item.Status,
		Summary:               item.Summary,
		POELevel:              0,
		VerificationStatus:    db.VerificationUnverified,
		ReportState:           db.ReportStateNone,
		Evidence:              item.Evidence,
		Report:                item.Report,
		IntentID:              item.IntentID,
		ParamID:               item.ParamID,
		TaskID:                item.TaskID,
		TaskDescription:       item.TaskDescription,
		SourceTaskID:          item.SourceTaskID,
		Inherited:             item.Inherited,
		Assets:                assets,
		TS:                    item.TS,
	}
}

func mapDBFindingTraffic(in *db.FindingTraffic) *api.FindingTraffic {
	if in == nil {
		return nil
	}
	bindings := make([]api.FindingTrafficBinding, len(in.Bindings))
	for index, binding := range in.Bindings {
		bindings[index] = mapDBFindingTrafficBinding(binding)
	}
	return &api.FindingTraffic{
		FindingID:     in.FindingID,
		Version:       in.Version,
		ReportVersion: in.ReportVersion,
		Bindings:      bindings,
	}
}

func mapDBFindingTrafficBinding(binding db.FindingTrafficBinding) api.FindingTrafficBinding {
	return api.FindingTrafficBinding{
		ID:         binding.ID,
		FindingID:  binding.FindingID,
		SnapshotID: binding.SnapshotID,
		Role:       binding.Role,
		Note:       binding.Note,
		Position:   binding.Position,
		CreatedAt:  binding.CreatedAt,
		Snapshot: api.TrafficEvidenceSnapshot{
			ID:              binding.Snapshot.ID,
			SourceTrafficID: binding.Snapshot.SourceTrafficID,
			CapturedAt:      binding.Snapshot.CapturedAt,
			URL:             binding.Snapshot.URL,
			Method:          binding.Snapshot.Method,
			Status:          binding.Snapshot.Status,
			ContentType:     binding.Snapshot.ContentType,
			ReqHead:         binding.Snapshot.ReqHead,
			RespHead:        binding.Snapshot.RespHead,
			ReqHash:         binding.Snapshot.ReqHash,
			RespHash:        binding.Snapshot.RespHash,
			ReqLen:          binding.Snapshot.ReqLen,
			RespLen:         binding.Snapshot.RespLen,
			CreatedAt:       binding.Snapshot.CreatedAt,
		},
	}
}

func mapDBFindingRetest(row db.FindingRetest) api.FindingRetest {
	return api.FindingRetest{
		ID:             row.ID,
		FindingID:      row.FindingID,
		ConversationID: row.ConversationID,
		Status:         row.Status,
		Verdict:        row.Verdict,
		Notes:          row.Notes,
		Summary:        row.Summary,
		Evidence:       row.Evidence,
		Error:          row.Error,
		CreatedAt:      row.CreatedAt,
		StartedAt:      row.StartedAt,
		FinishedAt:     row.FinishedAt,
	}
}

func mapServerEvidencePreview(preview evidencePreview) api.EvidencePreview {
	return api.EvidencePreview{
		Content:    preview.Content,
		Offset:     preview.Offset,
		Total:      preview.Total,
		NextOffset: preview.NextOffset,
		Truncated:  preview.Truncated,
		Binary:     preview.Binary,
	}
}

const maxVerificationEvidenceBytes = 8 << 20

func (service *findingService) maybeVerifyFinding(ctx context.Context, finding *db.DBFinding) *db.DBFinding {
	if finding == nil || finding.POELevel < 3 || finding.TrafficCount == 0 {
		return finding
	}
	switch finding.VerificationStatus {
	case db.VerificationFalsePositive, db.VerificationVerified, db.VerificationNotAssessed:
		return finding
	}
	updated, err := service.server.verifyFindingRecord(ctx, finding)
	if err != nil {
		log.Printf("[findings] machine verification #%d failed: %v", finding.ID, err)
		return finding
	}
	return updated
}

func (server *Server) refreshFindingVerification(ctx context.Context, findingID int64) {
	pg, err := server.requirePG()
	if err != nil {
		return
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil || finding == nil {
		return
	}
	if _, err := server.verifyFindingRecord(ctx, finding); err != nil {
		log.Printf("[findings] machine verification #%d failed: %v", findingID, err)
	}
}

func (server *Server) verifyFindingRecord(ctx context.Context, finding *db.DBFinding) (*db.DBFinding, error) {
	if finding == nil {
		return nil, nil
	}
	if finding.VerificationStatus == db.VerificationFalsePositive {
		return finding, nil
	}
	pg, err := server.requirePG()
	if err != nil {
		return finding, err
	}
	input, err := server.buildVerificationInput(ctx, finding)
	if err != nil {
		return finding, err
	}
	result := agent.VerifyFinding(input)
	if finding.POELevel < 3 && finding.VerificationStatus == db.VerificationUnverified &&
		finding.VerificationNote == "" && result.Status == db.VerificationUnverified {
		return finding, nil
	}
	if _, err := pg.UpdateFindingVerification(ctx, finding.ID, db.FindingVerificationUpdate{
		VerificationStatus: &result.Status,
		VerificationNote:   &result.Note,
	}); err != nil {
		return finding, err
	}
	finding.VerificationStatus = result.Status
	finding.VerificationNote = result.Note
	return finding, nil
}

func (server *Server) buildVerificationInput(ctx context.Context, finding *db.DBFinding) (agent.VerificationInput, error) {
	pg, err := server.requirePG()
	if err != nil {
		return agent.VerificationInput{}, err
	}
	var assetHosts []string
	if len(finding.AssetIDs) > 0 {
		assets, err := pg.Assets().GetByIDs(finding.AssetIDs)
		if err != nil {
			return agent.VerificationInput{}, err
		}
		for _, asset := range assets {
			if asset == nil {
				continue
			}
			if asset.URL != "" {
				if parsed, parseErr := url.Parse(asset.URL); parseErr == nil && parsed.Hostname() != "" {
					assetHosts = append(assetHosts, parsed.Hostname())
				}
			}
			if asset.Domain != "" {
				assetHosts = append(assetHosts, asset.Domain)
			}
			if asset.IP != "" {
				assetHosts = append(assetHosts, asset.IP)
			}
			assetHosts = append(assetHosts, asset.BoundDomains...)
		}
	}
	bindings, err := pg.GetFindingTraffic(ctx, finding.ID)
	if err != nil {
		return agent.VerificationInput{}, err
	}
	store := server.evidenceStore()
	traffic := make([]agent.VerificationTraffic, 0, len(bindings.Bindings))
	for _, binding := range bindings.Bindings {
		traffic = append(traffic, agent.VerificationTraffic{
			Live:            true,
			URL:             binding.Snapshot.URL,
			RequestHead:     binding.Snapshot.ReqHead,
			ResponseHead:    binding.Snapshot.RespHead,
			ContentType:     binding.Snapshot.ContentType,
			RequestBody:     readVerificationBody(store, binding.Snapshot, "request"),
			ResponseBody:    readVerificationBody(store, binding.Snapshot, "response"),
			SourceTrafficID: binding.Snapshot.SourceTrafficID,
		})
	}
	return agent.VerificationInput{
		POELevel:   finding.POELevel,
		VulnClass:  finding.VulnClass,
		Evidence:   finding.Evidence,
		AssetHosts: assetHosts,
		Traffic:    traffic,
	}, nil
}

func readVerificationBody(store *evidence.Store, snapshot db.TrafficEvidenceSnapshot, side string) []byte {
	reader, _, err := store.OpenBody(snapshot, side)
	if err != nil {
		return nil
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, maxVerificationEvidenceBytes+1))
	if err != nil || len(data) > maxVerificationEvidenceBytes {
		return nil
	}
	return data
}
