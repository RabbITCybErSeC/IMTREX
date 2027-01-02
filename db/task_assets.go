package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const directTaskContextCTE = `
context_tasks AS (
  SELECT task.id AS task_id, task.exploration_id
  FROM tasks task
  WHERE task.id = {:task} AND task.deleted_at = ''
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at = ''
  WHERE relation.task_id = {:task}
)`

var contextCoverageCTE = directTaskContextCTE + `,
target AS (
  SELECT DISTINCT asset.id, asset.type,
         COALESCE(NULLIF(asset.url, ''), NULLIF(asset.domain, ''), NULLIF(asset.ip, ''), NULLIF(asset.app_name, ''), NULLIF(asset.root_domain, ''), '') AS label
  FROM assets asset
  JOIN task_scope scope ON ` + taskScopeMatchSQL("asset", "scope") + `
  JOIN context_tasks context ON context.task_id = scope.task_id
  UNION
  SELECT asset.id, asset.type,
         COALESCE(NULLIF(asset.url, ''), NULLIF(asset.domain, ''), NULLIF(asset.ip, ''), NULLIF(asset.app_name, ''), NULLIF(asset.root_domain, ''), '') AS label
  FROM assets asset
  JOIN exploration_anchors anchor ON anchor.asset_id = asset.id
  JOIN exploration_nodes node ON node.id = anchor.node_id
  JOIN context_tasks context ON context.exploration_id = node.exploration_id
),
tested AS (
  SELECT DISTINCT anchor.asset_id
  FROM exploration_anchors anchor
  JOIN exploration_nodes node ON node.id = anchor.node_id AND node.kind = 'fact'
  JOIN context_tasks context ON context.exploration_id = node.exploration_id
)`

var scopeTargetCTE = directTaskContextCTE + `,
target AS (
  SELECT DISTINCT asset.id
  FROM assets asset
  JOIN task_scope scope ON ` + taskScopeMatchSQL("asset", "scope") + `
  JOIN context_tasks context ON context.task_id = scope.task_id
)`

func taskScopeMatchSQL(assetAlias, scopeAlias string) string {
	return `((` + scopeAlias + `.kind = 'company' AND ` + scopeAlias + `.company_id != '' AND ` + assetAlias + `.company_id = ` + scopeAlias + `.company_id)
    OR (` + scopeAlias + `.kind = 'root_domain' AND ` + scopeAlias + `.domain != '' AND ` + assetAlias + `.root_domain = ` + scopeAlias + `.domain)
    OR (` + scopeAlias + `.kind = 'subdomain' AND ` + scopeAlias + `.domain != '' AND ` + assetAlias + `.domain = ` + scopeAlias + `.domain)
    OR (` + scopeAlias + `.kind IN ('ip', 'cidr') AND ` + assetAlias + `.ip_family IN (4, 6) AND ` + scopeAlias + `.ip_family = ` + assetAlias + `.ip_family AND ` + scopeAlias + `.net_start <= ` + assetAlias + `.net_start AND ` + scopeAlias + `.net_end >= ` + assetAlias + `.net_end)
    OR (` + scopeAlias + `.kind = 'icp' AND ` + scopeAlias + `.value != '' AND (` + normalizedICPSQL(assetAlias+".icp") + ` = ` + scopeAlias + `.value OR ` + normalizedICPSQL(assetAlias+".app_icp") + ` = ` + scopeAlias + `.value)))`
}

func normalizedICPSQL(column string) string {
	expression := "COALESCE(" + column + ", '')"
	for _, whitespace := range []string{"char(9)", "char(10)", "char(11)", "char(12)", "char(13)", "' '"} {
		expression = "REPLACE(" + expression + ", " + whitespace + ", '')"
	}
	return "LOWER(" + expression + ")"
}

func normalizeTaskAssetIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: asset_ids is required", ErrTaskAssetInvalid)
	}
	seen := make(map[string]struct{}, len(ids))
	normalized := make([]string, 0, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("%w: asset id must be non-empty", ErrTaskAssetInvalid)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskAssetMutationCount {
			return nil, fmt.Errorf("%w: at most %d assets per request", ErrTaskAssetInvalid, MaxTaskAssetMutationCount)
		}
	}
	return normalized, nil
}

func normalizeTaskAssetSource(source, summary string) (string, string, error) {
	source = strings.TrimSpace(strings.ToLower(source))
	if source == "" {
		source = defaultTaskAssetSource
	}
	summary = strings.TrimSpace(summary)
	if utf8.RuneCountInString(summary) > MaxTaskAssetSummaryRunes {
		return "", "", fmt.Errorf("%w: source summary exceeds %d characters", ErrTaskAssetInvalid, MaxTaskAssetSummaryRunes)
	}
	return source, summary, nil
}

func (assets *AssetStore) SetTaskAssetSource(taskID, assetID string, source, summary string, sourceNodeID *string) error {
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(assetID) == "" {
		return fmt.Errorf("%w: task and asset ids must be non-empty", ErrTaskAssetInvalid)
	}
	source, summary, err := normalizeTaskAssetSource(source, summary)
	if err != nil {
		return err
	}
	return assets.withScopeMutation(func(scoped *AssetStore) error {
		builder := scoped.builder()
		var linked int
		err := builder.NewQuery(`
SELECT 1
FROM tasks task
JOIN assets asset ON asset.id = {:asset}
 AND EXISTS (SELECT 1 FROM json_each(asset.task_ids) WHERE json_each.value = {:task})
WHERE task.id = {:task} AND task.deleted_at = ''`,
		).Bind(dbx.Params{"task": taskID, "asset": assetID}).Row(&linked)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: task or asset association does not exist", ErrTaskAssetInvalid)
		}
		if err != nil {
			return err
		}
		nodeID := ""
		if sourceNodeID != nil {
			nodeID = *sourceNodeID
		}
		now := pbNow()
		var existingID, existingNodeID string
		err = builder.NewQuery(`
SELECT id, COALESCE(source_node_id, '')
FROM task_asset_links
WHERE task_id = {:task} AND asset_id = {:asset}`).Bind(dbx.Params{
			"task": taskID, "asset": assetID,
		}).Row(&existingID, &existingNodeID)
		if errors.Is(err, sql.ErrNoRows) {
			_, insertErr := builder.Insert("task_asset_links", dbx.Params{
				"id":             core.GenerateDefaultRandomId(),
				"task_id":        taskID,
				"asset_id":       assetID,
				"source":         source,
				"source_summary": summary,
				"source_node_id": nodeID,
				"created":        now,
				"updated":        now,
			}).Execute()
			return insertErr
		}
		if err != nil {
			return err
		}
		if nodeID == "" {
			nodeID = existingNodeID
		}
		_, updateErr := builder.Update("task_asset_links", dbx.Params{
			"source":         source,
			"source_summary": summary,
			"source_node_id": nodeID,
			"updated":        now,
		}, dbx.HashExp{"id": existingID}).Execute()
		return updateErr
	})
}

func (assets *AssetStore) RegisterTaskAssetScopes(taskID string, inputs []ScopeInput) (TaskAssetScopeMutation, error) {
	mutation := TaskAssetScopeMutation{Requested: len(inputs)}
	if strings.TrimSpace(taskID) == "" {
		return mutation, fmt.Errorf("%w: task id must be non-empty", ErrTaskAssetInvalid)
	}
	if len(inputs) == 0 {
		return mutation, fmt.Errorf("%w: scope is required", ErrTaskAssetInvalid)
	}
	if err := ValidateCompanyScopeInputBounds(inputs); err != nil {
		return mutation, fmt.Errorf("%w: %v", ErrTaskAssetInvalid, err)
	}
	parsed := make([]ParsedScope, 0, len(inputs))
	for index, input := range inputs {
		rule, err := ParseScopeInput(input)
		if err != nil {
			return mutation, fmt.Errorf("%w: scope entry %d is invalid: %v", ErrTaskAssetInvalid, index+1, err)
		}
		parsed = append(parsed, rule)
	}
	if err := validateParsedScopeBounds(parsed); err != nil {
		return mutation, fmt.Errorf("%w: %v", ErrTaskAssetInvalid, err)
	}

	err := assets.withScopeMutation(func(scoped *AssetStore) error {
		builder := scoped.builder()
		var taskExists int
		if err := builder.NewQuery(
			`SELECT EXISTS(SELECT 1 FROM tasks WHERE id = {:task} AND deleted_at = '')`,
		).Bind(dbx.Params{"task": taskID}).Row(&taskExists); err != nil {
			return err
		}
		if taskExists == 0 {
			return ErrTaskAssetTaskNotFound
		}
		for _, rule := range parsed {
			taskScope := TaskScope{
				TaskID: taskID,
				Source: "manual",
				Reason: manualTaskScopeSummary,
			}
			assetID := ""
			switch rule.Kind {
			case "domain":
				taskScope.Kind = "root_domain"
				taskScope.Domain = rule.Domain
				alreadyLinked := false
				var existingID string
				var linked int
				lookupErr := builder.NewQuery(`
SELECT id, EXISTS(SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})
FROM assets WHERE type = 'root_domain' AND domain = {:domain}`).Bind(dbx.Params{
					"task": taskID, "domain": rule.Domain,
				}).Row(&existingID, &linked)
				if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
					return lookupErr
				}
				if lookupErr == nil {
					alreadyLinked = linked != 0
				}
				upsertedID, upsertErr := scoped.UpsertRootDomain(UpsertRootDomainReq{Domain: rule.Domain, TaskID: taskID})
				if upsertErr != nil {
					return upsertErr
				}
				assetID = upsertedID
				if alreadyLinked {
					mutation.AssetsExisting++
				} else {
					mutation.AssetsLinked++
				}
			case "ip":
				taskScope.Kind = "ip"
				taskScope.Net = rule.Net
				prefix, parseErr := netip.ParsePrefix(rule.Net)
				if parseErr != nil {
					return fmt.Errorf("%w: invalid IP: %s", ErrTaskAssetInvalid, rule.Raw)
				}
				ipValue := prefix.Addr().String()
				if prefix.Addr().Is4In6() {
					ipValue = prefix.Addr().Unmap().String()
				}
				alreadyLinked := false
				var existingID string
				var linked int
				lookupErr := builder.NewQuery(`
SELECT id, EXISTS(SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})
FROM assets WHERE type = 'ip' AND ip = {:ip}`).Bind(dbx.Params{
					"task": taskID, "ip": ipValue,
				}).Row(&existingID, &linked)
				if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
					return lookupErr
				}
				if lookupErr == nil {
					alreadyLinked = linked != 0
				}
				upsertedID, upsertErr := scoped.UpsertIP(UpsertIPReq{IP: ipValue, TaskID: taskID})
				if upsertErr != nil {
					return upsertErr
				}
				assetID = upsertedID
				if alreadyLinked {
					mutation.AssetsExisting++
				} else {
					mutation.AssetsLinked++
				}
			case "cidr":
				taskScope.Kind = "cidr"
				taskScope.Net = rule.Net
			case "icp", "keyword":
				taskScope.Kind = rule.Kind
				taskScope.Value = rule.Value
			default:
				return fmt.Errorf("%w: unsupported scope kind %q", ErrTaskAssetInvalid, rule.Kind)
			}
			if assetID != "" {
				if err := scoped.SetTaskAssetSource(taskID, assetID, "manual", manualTaskScopeSummary, nil); err != nil {
					return err
				}
			}
			inserted, err := scoped.upsertTaskScopeResult(taskScope)
			if err != nil {
				return err
			}
			if inserted {
				mutation.ScopesAdded++
			} else {
				mutation.ScopesExisting++
			}
		}
		return nil
	})
	return mutation, err
}

func (assets *AssetStore) AttachAssetsToTask(taskID string, assetIDs []string, sourceSummary string) (TaskAssetMutation, error) {
	var mutation TaskAssetMutation
	assetIDs, err := normalizeTaskAssetIDs(assetIDs)
	if err != nil {
		return mutation, err
	}
	_, sourceSummary, err = normalizeTaskAssetSource("manual", sourceSummary)
	if err != nil {
		return mutation, err
	}
	if sourceSummary == "" {
		return mutation, fmt.Errorf("%w: source_summary is required", ErrTaskAssetInvalid)
	}
	mutation.Requested = len(assetIDs)
	encodedIDs, err := encodeJSON(assetIDs)
	if err != nil {
		return mutation, err
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		builder := scoped.builder()
		var taskExists int
		if err := builder.NewQuery(
			`SELECT EXISTS(SELECT 1 FROM tasks WHERE id = {:task} AND deleted_at = '')`,
		).Bind(dbx.Params{"task": taskID}).Row(&taskExists); err != nil {
			return err
		}
		if taskExists == 0 {
			return ErrTaskAssetTaskNotFound
		}
		rows, err := builder.NewQuery(`
SELECT id, COALESCE(task_ids, '[]'),
       EXISTS(SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})
FROM assets
WHERE id IN (SELECT value FROM json_each({:ids}))
ORDER BY id`).Bind(dbx.Params{"task": taskID, "ids": encodedIDs}).Rows()
		if err != nil {
			return err
		}
		type attachedAsset struct {
			id       string
			taskIDs  []string
			existing bool
		}
		var assetsToUpdate []attachedAsset
		for rows.Next() {
			var id, encoded string
			var linked int
			if scanErr := rows.Scan(&id, &encoded, &linked); scanErr != nil {
				rows.Close()
				return scanErr
			}
			var taskIDs []string
			_ = json.Unmarshal([]byte(encoded), &taskIDs)
			assetsToUpdate = append(assetsToUpdate, attachedAsset{
				id:       id,
				taskIDs:  taskIDs,
				existing: linked != 0,
			})
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			return rowsErr
		}
		rows.Close()
		if len(assetsToUpdate) != len(assetIDs) {
			return ErrTaskAssetAssetNotFound
		}
		now := pbNow()
		for _, asset := range assetsToUpdate {
			if asset.existing {
				mutation.Existing++
			} else {
				mutation.Attached++
			}
			taskIDs := mergeTaskIDs(asset.taskIDs, taskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			if _, updateErr := builder.Update("assets", dbx.Params{
				"task_ids": encodedTasks,
				"updated":  now,
			}, dbx.HashExp{"id": asset.id}).Execute(); updateErr != nil {
				return updateErr
			}
			if syncErr := syncTaskAssetLinks(scoped.txApp, asset.id, taskIDs); syncErr != nil {
				return syncErr
			}
			if _, upsertErr := builder.NewQuery(`
INSERT INTO task_asset_links (id, task_id, asset_id, source, source_summary, source_node_id, created, updated)
VALUES ({:id}, {:task}, {:asset}, 'manual', {:summary}, '', {:now}, {:now})
ON CONFLICT (task_id, asset_id) DO UPDATE SET
    source = 'manual',
    source_summary = {:summary},
    source_node_id = '',
    updated = {:now}`).Bind(dbx.Params{
				"id":      core.GenerateDefaultRandomId(),
				"task":    taskID,
				"asset":   asset.id,
				"summary": sourceSummary,
				"now":     now,
			}).Execute(); upsertErr != nil {
				return upsertErr
			}
		}
		return nil
	})
	return mutation, err
}

func (assets *AssetStore) DetachAssetFromTask(taskID, assetID string) (bool, error) {
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(assetID) == "" {
		return false, fmt.Errorf("%w: task and asset ids must be non-empty", ErrTaskAssetInvalid)
	}
	detached := false
	err := assets.withScopeMutation(func(scoped *AssetStore) error {
		builder := scoped.builder()
		var encoded string
		err := builder.NewQuery(
			`SELECT COALESCE(task_ids, '[]') FROM assets WHERE id = {:asset}`,
		).Bind(dbx.Params{"asset": assetID}).Row(&encoded)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var taskIDs []string
		_ = json.Unmarshal([]byte(encoded), &taskIDs)
		found := false
		remaining := make([]string, 0, len(taskIDs))
		for _, candidate := range taskIDs {
			if candidate == taskID {
				found = true
				continue
			}
			remaining = append(remaining, candidate)
		}
		if !found {
			return nil
		}
		encodedTasks, encodeErr := encodeJSON(remaining)
		if encodeErr != nil {
			return encodeErr
		}
		now := pbNow()
		if _, updateErr := builder.Update("assets", dbx.Params{
			"task_ids": encodedTasks,
			"updated":  now,
		}, dbx.HashExp{"id": assetID}).Execute(); updateErr != nil {
			return updateErr
		}
		if syncErr := syncTaskAssetLinks(scoped.txApp, assetID, remaining); syncErr != nil {
			return syncErr
		}
		detached = true
		return nil
	})
	return detached, err
}

func syncTaskAssetLinks(txApp core.App, assetID string, taskIDs []string) error {
	if txApp == nil {
		return nil
	}
	builder := txApp.NonconcurrentDB()
	encodedIDs, err := encodeJSON(taskIDs)
	if err != nil {
		return err
	}
	if _, err := builder.NewQuery(`
DELETE FROM task_asset_links
WHERE asset_id = {:asset}
  AND task_id NOT IN (SELECT value FROM json_each({:ids}))`).Bind(dbx.Params{
		"asset": assetID,
		"ids":   encodedIDs,
	}).Execute(); err != nil {
		return err
	}
	for _, taskID := range taskIDs {
		if taskID == "" {
			continue
		}
		var exists int
		if err := builder.NewQuery(
			`SELECT EXISTS(SELECT 1 FROM tasks WHERE id = {:task} AND deleted_at = '')`,
		).Bind(dbx.Params{"task": taskID}).Row(&exists); err != nil {
			return err
		}
		if exists == 0 {
			continue
		}
		now := pbNow()
		if _, err := builder.NewQuery(`
INSERT INTO task_asset_links (id, task_id, asset_id, source, source_summary, source_node_id, created, updated)
VALUES ({:id}, {:task}, {:asset}, 'system', 'linked automatically while the task was running', '', {:now}, {:now})
ON CONFLICT (task_id, asset_id) DO NOTHING`).Bind(dbx.Params{
			"id":    core.GenerateDefaultRandomId(),
			"task":  taskID,
			"asset": assetID,
			"now":   now,
		}).Execute(); err != nil {
			return err
		}
	}
	return nil
}

func (assets *AssetStore) hydrateTaskAssetSources(taskID string, found []*Asset) error {
	if len(found) == 0 {
		return nil
	}
	byID := make(map[string]*Asset, len(found))
	for _, asset := range found {
		byID[asset.ID] = asset
	}
	rows, err := assets.builder().NewQuery(`
SELECT asset_id, COALESCE(source, ''), COALESCE(source_summary, ''), COALESCE(source_node_id, '')
FROM task_asset_links
WHERE task_id = {:task}`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var assetID, source, summary, sourceNodeID string
		if scanErr := rows.Scan(&assetID, &source, &summary, &sourceNodeID); scanErr != nil {
			return scanErr
		}
		asset := byID[assetID]
		if asset == nil {
			continue
		}
		asset.TaskSource = source
		asset.TaskSourceSummary = summary
		if sourceNodeID != "" {
			nodeID := sourceNodeID
			asset.TaskSourceNodeID = &nodeID
		}
	}
	return rows.Err()
}

func (assets *AssetStore) IntentAssets(taskID string) ([]IntentAsset, error) {
	rows, err := assets.builder().NewQuery(`
WITH context AS (
    SELECT task.id AS task_id, task.exploration_id, false AS inherited
    FROM tasks task
    WHERE task.id = {:task} AND task.deleted_at = ''
    UNION ALL
    SELECT source.id, source.exploration_id, true
    FROM task_relations relation
    JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at = ''
    WHERE relation.task_id = {:task}
)
SELECT intent.id, asset.id, asset.type,
       CASE asset.type
         WHEN 'root_domain' THEN COALESCE(asset.domain, '')
         WHEN 'subdomain' THEN COALESCE(asset.domain, '')
         WHEN 'ip' THEN COALESCE(asset.ip, '')
         WHEN 'app' THEN COALESCE(asset.app_name, '')
         WHEN 'service' THEN COALESCE(
             NULLIF(asset.url, ''),
             NULLIF(
                 CASE
                   WHEN COALESCE(NULLIF(asset.domain, ''), NULLIF(asset.ip, '')) != ''
                   THEN COALESCE(NULLIF(asset.domain, ''), NULLIF(asset.ip, '')) ||
                        CASE WHEN asset.port > 0 THEN ':' || CAST(asset.port AS TEXT) ELSE '' END
                   ELSE ''
                 END,
                 ''
             ),
             NULLIF(asset.service_name, ''),
             '#' || asset.id
         )
         WHEN 'endpoint' THEN COALESCE(NULLIF(asset.url, ''), '#' || asset.id)
         ELSE '#' || asset.id
       END,
       COALESCE(link.source, 'anchor'),
       COALESCE(NULLIF(link.source_summary, ''), 'an intent anchored this asset on the board'),
       COALESCE(link.source_node_id, ''), context.task_id, context.inherited
FROM context
JOIN exploration_nodes intent ON intent.exploration_id = context.exploration_id AND intent.kind = 'intent'
JOIN exploration_anchors anchor ON anchor.node_id = intent.id
JOIN assets asset ON asset.id = anchor.asset_id
LEFT JOIN task_asset_links link ON link.task_id = context.task_id AND link.asset_id = asset.id
WHERE NOT context.inherited OR intent.state IN ('done', 'blocked', 'exhausted', 'stopped')
ORDER BY context.inherited, intent.id DESC, asset.id`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntentAsset{}
	for rows.Next() {
		var asset IntentAsset
		var sourceNodeID string
		var inherited int
		if scanErr := rows.Scan(
			&asset.IntentID, &asset.AssetID, &asset.Type, &asset.Label,
			&asset.Source, &asset.SourceSummary, &sourceNodeID,
			&asset.SourceTaskID, &inherited,
		); scanErr != nil {
			return nil, scanErr
		}
		if sourceNodeID != "" {
			nodeID := sourceNodeID
			asset.SourceNodeID = &nodeID
		}
		asset.Inherited = inherited != 0
		out = append(out, asset)
	}
	return out, rows.Err()
}

func (assets *AssetStore) ListTaskScope(taskID string) ([]TaskScope, error) {
	rows, err := assets.builder().NewQuery(`
SELECT scope.id, scope.kind, COALESCE(scope.company_id, ''), COALESCE(company.name, ''),
       COALESCE(scope.domain, ''), COALESCE(scope.net, ''), COALESCE(scope.value, ''),
       scope.source, COALESCE(scope.reason, ''), scope.approved_by_operator, scope.expanded
FROM task_scope scope
LEFT JOIN companies company ON company.id = scope.company_id
WHERE scope.task_id = {:task}
ORDER BY scope.rowid`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID string
		var approved, expanded int
		if scanErr := rows.Scan(
			&scope.ID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain,
			&scope.Net, &scope.Value, &scope.Source, &scope.Reason, &approved, &expanded,
		); scanErr != nil {
			return nil, scanErr
		}
		scope.TaskID = taskID
		if companyID != "" {
			scope.CompanyID = &companyID
		}
		scope.ApprovedByOperator = approved != 0
		scope.Expanded = expanded != 0
		out = append(out, scope)
	}
	return out, rows.Err()
}

func (assets *AssetStore) upsertTaskScope(scope TaskScope) error {
	_, err := assets.upsertTaskScopeResult(scope)
	return err
}

func (assets *AssetStore) upsertTaskScopeResult(scope TaskScope) (bool, error) {
	if scope.TaskID == "" || scope.Kind == "" {
		return false, nil
	}
	source := scope.Source
	if source == "" {
		source = "auto"
	}
	approved := source == "manual"
	companyID := ""
	if scope.CompanyID != nil {
		companyID = *scope.CompanyID
	}
	family, start, end := ipFamilyNone, "", ""
	if scope.Kind == "ip" || scope.Kind == "cidr" {
		if scope.Net != "" {
			prefix, err := netip.ParsePrefix(scope.Net)
			if err != nil {
				return false, fmt.Errorf("invalid task scope network %q: %w", scope.Net, err)
			}
			var ok bool
			family, start, end, ok = prefixNetworkBounds(prefix)
			if !ok {
				return false, fmt.Errorf("invalid task scope network %q", scope.Net)
			}
		}
	}
	now := pbNow()
	result, err := assets.builder().NewQuery(`
INSERT INTO task_scope (id, task_id, kind, company_id, domain, net, value, source, reason,
                        approved_by_operator, expanded, ip_family, net_start, net_end, created)
VALUES ({:id}, {:task}, {:kind}, {:company}, {:domain}, {:net}, {:value}, {:source}, {:reason},
        {:approved}, {:expanded}, {:family}, {:start}, {:end}, {:created})
ON CONFLICT DO NOTHING`).Bind(dbx.Params{
		"id":       core.GenerateDefaultRandomId(),
		"task":     scope.TaskID,
		"kind":     scope.Kind,
		"company":  companyID,
		"domain":   scope.Domain,
		"net":      scope.Net,
		"value":    scope.Value,
		"source":   source,
		"reason":   scope.Reason,
		"approved": boolInt(approved || scope.ApprovedByOperator),
		"expanded": boolInt(scope.Expanded),
		"family":   family,
		"start":    start,
		"end":      end,
		"created":  now,
	}).Execute()
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil || affected > 0 {
		return affected > 0, err
	}
	if !approved {
		return false, nil
	}
	if _, err := assets.builder().NewQuery(`
UPDATE task_scope SET approved_by_operator = 1
WHERE task_id = {:task}
  AND kind = {:kind}
  AND domain = {:domain}
  AND net = {:net}
  AND company_id = {:company}
  AND value = {:value}`).Bind(dbx.Params{
		"task":    scope.TaskID,
		"kind":    scope.Kind,
		"domain":  scope.Domain,
		"net":     scope.Net,
		"company": companyID,
		"value":   scope.Value,
	}).Execute(); err != nil {
		return false, err
	}
	return false, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (assets *AssetStore) ListTaskScopeWithSources(taskID string) ([]TaskScope, error) {
	rows, err := assets.builder().NewQuery(`WITH ` + directTaskContextCTE + `
SELECT scope.id, scope.task_id, scope.kind, COALESCE(scope.company_id, ''), COALESCE(company.name, ''),
       COALESCE(scope.domain, ''), COALESCE(scope.net, ''), COALESCE(scope.value, ''),
       scope.source, COALESCE(scope.reason, '')
FROM task_scope scope
JOIN context_tasks context ON context.task_id = scope.task_id
LEFT JOIN companies company ON company.id = scope.company_id
ORDER BY CASE WHEN scope.task_id = {:task} THEN 0 ELSE 1 END, scope.rowid`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID string
		if scanErr := rows.Scan(
			&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName,
			&scope.Domain, &scope.Net, &scope.Value, &scope.Source, &scope.Reason,
		); scanErr != nil {
			return nil, scanErr
		}
		if companyID != "" {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

func (assets *AssetStore) TaskCoverageWithSources(taskID string) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = assets.builder().NewQuery(`WITH ` + directTaskContextCTE + `
SELECT COUNT(*) FROM task_scope scope JOIN context_tasks context ON context.task_id = scope.task_id`,
	).Bind(dbx.Params{"task": taskID}).Row(&cov.ScopeRows)
	rows, err := assets.builder().NewQuery(`WITH ` + contextCoverageCTE + `
SELECT target.type, COUNT(*),
       COALESCE(SUM(CASE WHEN target.id IN (SELECT asset_id FROM tested) THEN 1 ELSE 0 END), 0)
FROM target
GROUP BY target.type
ORDER BY target.type`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var byType CoverageByType
		if scanErr := rows.Scan(&byType.Type, &byType.Total, &byType.Tested); scanErr != nil {
			return nil, scanErr
		}
		cov.ByType = append(cov.ByType, byType)
		cov.Denominator += byType.Total
		cov.Tested += byType.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		pct := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &pct
	}
	return cov, nil
}

func (assets *AssetStore) ListUntestedAssetsWithSources(taskID, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	params := dbx.Params{"task": taskID}
	if typ != "" {
		typeFilter = ` AND target.type = {:type}`
		params["type"] = typ
	}
	var total int
	if err := assets.builder().NewQuery(`WITH ` + contextCoverageCTE + `
SELECT COUNT(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)` + typeFilter,
	).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	pageParams := dbx.Params{"task": taskID, "limit": limit, "offset": offset}
	if typ != "" {
		pageParams["type"] = typ
	}
	rows, err := assets.builder().NewQuery(`WITH ` + contextCoverageCTE + `
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)` + typeFilter + `
ORDER BY target.id LIMIT {:limit} OFFSET {:offset}`).Bind(pageParams).Rows()
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var asset CoverageAsset
		if scanErr := rows.Scan(&asset.ID, &asset.Type, &asset.Label); scanErr != nil {
			return nil, total, scanErr
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

func (assets *AssetStore) HostsByTaskWithSources(taskID string) ([]string, error) {
	rows, err := assets.builder().NewQuery(`WITH ` + directTaskContextCTE + `,
context_assets AS (
  SELECT DISTINCT asset.id
  FROM assets asset
  WHERE EXISTS (
    SELECT 1 FROM json_each(asset.task_ids)
    WHERE json_each.value IN (SELECT task_id FROM context_tasks)
  )
  UNION
  SELECT anchor.asset_id
  FROM exploration_anchors anchor
  JOIN exploration_nodes node ON node.id = anchor.node_id
  JOIN context_tasks context ON context.exploration_id = node.exploration_id
  UNION
  SELECT DISTINCT asset.id
  FROM assets asset
  JOIN task_scope scope ON ` + taskScopeMatchSQL("asset", "scope") + `
  JOIN context_tasks context ON context.task_id = scope.task_id
)
SELECT COALESCE(asset.domain, ''), COALESCE(asset.ip, ''), COALESCE(asset.url, '')
FROM assets asset JOIN context_assets current ON current.id = asset.id`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := map[string]struct{}{}
	for rows.Next() {
		var domain, ipValue, rawURL string
		if scanErr := rows.Scan(&domain, &ipValue, &rawURL); scanErr != nil {
			return nil, scanErr
		}
		addHostCandidate(hosts, domain)
		addHostCandidate(hosts, ipValue)
		if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
			addHostCandidate(hosts, parsed.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out, nil
}

func (assets *AssetStore) AddAgentScope(taskID, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	scope := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID == "" {
		return scope, fmt.Errorf("task_id is required")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return scope, fmt.Errorf("value must not be empty")
	}
	switch kind {
	case "company":
		if assets.company == nil {
			return scope, fmt.Errorf("the company store is not enabled")
		}
		company, err := assets.company.GetCompany(value)
		if err != nil {
			return scope, err
		}
		if company == nil {
			company, err = assets.company.GetCompanyByName(value)
			if err != nil {
				return scope, err
			}
		}
		if company == nil {
			return scope, fmt.Errorf("company not found: %s (confirm it with list_companies, or create the company first)", value)
		}
		scope.CompanyID = &company.ID
	case "root_domain":
		domain := DomainKey(stripHostPort(value))
		root, _ := RootDomain(domain)
		if root == "" {
			root = domain
		}
		if root == "" {
			return scope, fmt.Errorf("invalid root domain: %s", value)
		}
		scope.Domain = root
	case "subdomain":
		domain := DomainKey(stripHostPort(value))
		if domain == "" {
			return scope, fmt.Errorf("invalid subdomain: %s", value)
		}
		scope.Domain = domain
	case "ip", "cidr":
		parsedKind, parsedNet, parseErr := canonicalScopeNetwork(value)
		if parseErr != nil {
			return scope, parseErr
		}
		scope.Kind = parsedKind
		scope.Net = parsedNet
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return scope, err
		}
		scope.Value = parsed.Value
	default:
		return scope, fmt.Errorf("unsupported kind: %s (company/root_domain/subdomain/ip/cidr/icp/keyword)", kind)
	}
	if source == "manual" {
		scope.ApprovedByOperator = true
	} else {
		expanded, err := assets.scopeExpandedOutsideDeclaredScope(scope)
		if err != nil {
			return scope, err
		}
		scope.Expanded = expanded
	}
	if err := assets.upsertTaskScope(scope); err != nil {
		return scope, err
	}
	companyID := ""
	if scope.CompanyID != nil {
		companyID = *scope.CompanyID
	}
	var storedID string
	var approved, expanded int
	if err := assets.builder().NewQuery(`
SELECT id, approved_by_operator, expanded FROM task_scope
WHERE task_id = {:task} AND kind = {:kind}
  AND domain = {:domain} AND net = {:net}
  AND company_id = {:company} AND value = {:value}
ORDER BY rowid LIMIT 1`).Bind(dbx.Params{
		"task":    scope.TaskID,
		"kind":    scope.Kind,
		"domain":  scope.Domain,
		"net":     scope.Net,
		"company": companyID,
		"value":   scope.Value,
	}).Row(&storedID, &approved, &expanded); err == nil {
		scope.ID = storedID
		scope.ApprovedByOperator = approved != 0
		scope.Expanded = expanded != 0
	}
	return scope, nil
}

func scopeRowCovers(candidate, existing TaskScope) bool {
	switch candidate.Kind {
	case "company":
		return existing.Kind == "company" && candidate.CompanyID != nil && existing.CompanyID != nil &&
			*candidate.CompanyID == *existing.CompanyID
	case "root_domain":
		return existing.Kind == "root_domain" && strings.EqualFold(strings.TrimSpace(existing.Domain), strings.TrimSpace(candidate.Domain))
	case "subdomain":
		domain := DomainKey(candidate.Domain)
		if existing.Kind == "subdomain" {
			return strings.EqualFold(DomainKey(existing.Domain), domain)
		}
		if existing.Kind == "root_domain" {
			root, _ := RootDomain(domain)
			if root == "" {
				root = domain
			}
			return strings.EqualFold(DomainKey(existing.Domain), root)
		}
		return false
	case "ip", "cidr":
		return scopeNetworkCovers(existing, candidate.Net)
	case "icp", "keyword":
		return existing.Kind == candidate.Kind && strings.EqualFold(strings.TrimSpace(existing.Value), strings.TrimSpace(candidate.Value))
	}
	return false
}

func scopeNetworkCovers(existing TaskScope, candidateNetwork string) bool {
	if existing.Kind != "ip" && existing.Kind != "cidr" {
		return false
	}
	existingPrefix, err := netip.ParsePrefix(existing.Net)
	if err != nil {
		return false
	}
	candidatePrefix, err := netip.ParsePrefix(candidateNetwork)
	if err != nil {
		return false
	}
	if existingPrefix.Addr().Is4() != candidatePrefix.Addr().Is4() {
		return false
	}
	if existingPrefix.Bits() > candidatePrefix.Bits() {
		return false
	}
	return existingPrefix.Contains(candidatePrefix.Masked().Addr())
}

func (assets *AssetStore) scopeExpandedOutsideDeclaredScope(candidate TaskScope) (bool, error) {
	rows, err := assets.ListTaskScope(candidate.TaskID)
	if err != nil {
		return false, err
	}
	for _, existing := range rows {
		if scopeRowCovers(candidate, existing) {
			return false, nil
		}
	}
	return true, nil
}
