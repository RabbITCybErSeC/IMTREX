package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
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

func (service *findingService) ListFindings(_ context.Context, query api.FindingListQuery) (api.FindingListResult, error) {
	if query.Task != "" {
		if service.server == nil || service.server.m == nil {
			return api.FindingListResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "finding service unavailable"}
		}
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
			items = append(items, mapServerFindingDTOs(inherited)...)
		}
		return api.FindingListResult{Items: items}, nil
	}

	pg := service.requirePG()
	if pg == nil {
		return api.FindingListResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
	}
	if !query.Paginated {
		rows, _ := pg.ListFindings(500)
		assets := service.server.resolveFindingAssets(rows)
		items := make([]api.FindingDTO, 0, len(rows))
		for _, row := range rows {
			items = append(items, mapServerFindingDTO(findingFromDB(row, assets)))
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
	rows, total, err := pg.ListFindingsPage(mapDBFindingFilter(query.Filter), page, limit)
	if err != nil {
		return api.FindingListResult{}, &api.ServiceError{Cause: err}
	}
	assets := service.server.resolveFindingAssets(rows)
	items := make([]api.FindingDTO, 0, len(rows))
	for _, row := range rows {
		items = append(items, mapServerFindingDTO(findingFromDB(row, assets)))
	}
	return api.FindingListResult{
		Paginated: true,
		Items:     items,
		Total:     total,
		Page:      page,
		PageSize:  limit,
	}, nil
}

func (service *findingService) FindingStats(_ context.Context) (*api.FindingStats, error) {
	pg := service.requirePG()
	if pg == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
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
	pg := service.requirePG()
	if pg == nil {
		return api.FindingExportResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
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
		out := make([]FindingDTO, 0, len(findings))
		for _, item := range findings {
			for index := range item.TrafficBindings {
				item.TrafficBindings[index].Snapshot.ReqHead = ""
				item.TrafficBindings[index].Snapshot.RespHead = ""
			}
			out = append(out, findingFromDB(item, assets))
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

func (service *findingService) GetFinding(_ context.Context, findingID int64, contextTaskID string) (api.FindingDTO, error) {
	pg := service.requirePG()
	if pg == nil {
		return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
	}
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.FindingDTO{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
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
	return mapServerFindingDTO(dto), nil
}

func (service *findingService) FindingLineage(_ context.Context, findingID int64) (api.FindingLineageResult, error) {
	pg := service.requirePG()
	if pg == nil {
		return api.FindingLineageResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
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
	pg := service.requirePG()
	if pg == nil {
		return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
	}
	if request.Status == nil && request.Severity == nil && request.Name == nil && request.VulnClass == nil {
		return api.FindingDTO{}, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: "nothing to update: provide status/severity/name/vulnclass",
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
	finding, err := pg.GetFinding(findingID)
	if err != nil {
		return api.FindingDTO{}, &api.ServiceError{Cause: err}
	}
	if finding == nil {
		return api.FindingDTO{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "finding not found"}
	}
	return mapServerFindingDTO(findingFromDB(finding, service.server.resolveAssetIDs(finding.AssetIDs))), nil
}

func (service *findingService) DeleteFinding(_ context.Context, findingID int64) error {
	pg := service.requirePG()
	if pg == nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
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

func (service *findingService) FindingGroups(_ context.Context, filter api.FindingFilter, page, limit int) (api.FindingGroupsPage, error) {
	pg := service.requirePG()
	if pg == nil {
		return api.FindingGroupsPage{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
	}
	page = max(page, 1)
	if limit <= 0 {
		limit = 10
	} else if limit > 100 {
		limit = 100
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
	pg := service.requirePG()
	if pg == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
	}
	tree, err := pg.BuildFindingAssetTree(mapDBFindingFilter(filter))
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if tree == nil {
		return nil, nil
	}
	nodes := make([]api.FindingAssetNode, len(tree.Nodes))
	for index, node := range tree.Nodes {
		nodes[index] = api.FindingAssetNode{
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
		}
	}
	return &api.FindingAssetTree{
		Nodes:        nodes,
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

	pg := service.requirePG()
	if pg == nil {
		return api.DeepenFindingResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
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
	pg := service.requirePG()
	if pg == nil {
		return nil, &api.ServiceError{
			Kind:    api.ErrUnavailable,
			Message: "the admin data source (PostgreSQL) is not connected",
		}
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
	pg := service.requirePG()
	if pg == nil {
		return nil, &api.ServiceError{
			Kind:    api.ErrUnavailable,
			Message: "the admin data source (PostgreSQL) is not connected",
		}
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
	pg := service.requirePG()
	if pg == nil {
		return api.StartFindingRetestResult{}, &api.ServiceError{
			Kind:    api.ErrUnavailable,
			Message: "the admin data source (PostgreSQL) is not connected",
		}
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
	traffic, err := service.requirePG().GetFindingTraffic(ctx, findingID)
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
	pg := service.requirePG()
	if err := pg.EditFindingTraffic(ctx, findingID, bindingID, version, role, note, remove, nil); err != nil {
		return nil, mapEvidenceError(err)
	}
	traffic, err := pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, mapEvidenceError(err)
	}
	return mapDBFindingTraffic(trafficSummary(traffic)), nil
}

func (service *findingService) ReorderFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, version int64, order []int64) (*api.FindingTraffic, error) {
	if err := service.authorizeFindingTrafficAccess(findingID, contextTaskID, true); err != nil {
		return nil, err
	}
	pg := service.requirePG()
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
	pg := service.requirePG()
	if pg == nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: "database unavailable"}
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

func (service *findingService) requirePG() *db.DB {
	if service.server == nil || service.server.m == nil {
		return nil
	}
	return service.server.m.pg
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
		Severity:   normFilter(filter.Severity),
		Status:     normFilter(filter.Status),
		VulnClass:  normFilter(filter.VulnClass),
		TaskID:     normFilter(filter.TaskID),
		Query:      filter.Query,
		Sort:       filter.Sort,
		AssetScope: strings.TrimSpace(filter.AssetScope),
	}
}

func mapServerFindingDTOs(items []FindingDTO) []api.FindingDTO {
	out := make([]api.FindingDTO, len(items))
	for index, item := range items {
		out[index] = mapServerFindingDTO(item)
	}
	return out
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
