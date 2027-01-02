package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	if parsed.To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

func (assets *AssetStore) CoverageEnabled(taskID string) bool {
	if taskID == "" {
		return true
	}
	var enabled int
	if err := assets.builder().NewQuery(
		`SELECT coverage_enabled FROM tasks WHERE id = {:id}`,
	).Bind(dbx.Params{"id": taskID}).Row(&enabled); err != nil {
		return true
	}
	return enabled != 0
}

func (assets *AssetStore) AddAutoScope(taskID, assetType, domain, rawURL, ip string) error {
	if taskID == "" {
		return nil
	}
	scope := TaskScope{TaskID: taskID, Source: "auto"}
	switch assetType {
	case "root_domain":
		scope.Kind = "root_domain"
		scope.Domain = DomainKey(domain)
		if scope.Domain == "" {
			return nil
		}
	case "subdomain":
		scope.Kind = "subdomain"
		scope.Domain = DomainKey(domain)
		if scope.Domain == "" {
			return nil
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			scope.Kind = "subdomain"
			scope.Domain = host
			break
		}
		if hostCIDR := ipToHostCIDR(ip); hostCIDR != "" {
			scope.Kind = "ip"
			scope.Net = hostCIDR
			break
		}
		return nil
	case "ip":
		hostCIDR := ipToHostCIDR(ip)
		if hostCIDR == "" {
			return nil
		}
		scope.Kind = "ip"
		scope.Net = hostCIDR
	default:
		return nil
	}
	expanded, err := assets.scopeExpandedOutsideDeclaredScope(scope)
	if err != nil {
		return err
	}
	scope.Expanded = expanded
	return assets.upsertTaskScope(scope)
}

func (assets *AssetStore) DeleteTaskScope(taskID, scopeID string) (bool, error) {
	deleted := false
	err := assets.store.withTransaction("delete task scope", func(txApp core.App) error {
		record, err := txApp.FindRecordById("task_scope", scopeID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if record.GetString("task_id") != taskID {
			return nil
		}
		companyID := record.GetString("company_id")
		isCompany := record.GetString("kind") == "company" && companyID != ""
		if err := txApp.Delete(record); err != nil {
			return err
		}
		deleted = true
		if isCompany {
			return deleteCompanyEgressSnapshotInTx(txApp, taskID, companyID)
		}
		return nil
	})
	return deleted, err
}

func (assets *AssetStore) ListTaskScopeWithSourcesDetailed(taskID string) ([]TaskScope, error) {
	rows, err := assets.builder().NewQuery(`WITH ` + directTaskContextCTE + `
SELECT scope.id, scope.task_id, scope.kind, COALESCE(scope.company_id, ''), COALESCE(company.name, ''),
       COALESCE(scope.domain, ''), COALESCE(scope.net, ''), COALESCE(scope.value, ''),
       scope.source, COALESCE(scope.reason, ''), scope.approved_by_operator, scope.expanded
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
		scope := TaskScope{}
		var companyID string
		var approved, expanded int
		if err := rows.Scan(&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName,
			&scope.Domain, &scope.Net, &scope.Value, &scope.Source, &scope.Reason, &approved, &expanded); err != nil {
			return nil, err
		}
		if companyID != "" {
			scope.CompanyID = &companyID
		}
		scope.ApprovedByOperator = approved != 0
		scope.Expanded = expanded != 0
		out = append(out, scope)
	}
	return out, rows.Err()
}

func (assets *AssetStore) TaskScopeApprovalSummary(taskID string) (ScopeApprovalSummary, error) {
	rows, err := assets.ListTaskScope(taskID)
	if err != nil {
		return ScopeApprovalSummary{}, err
	}
	approvedNetworks := make([]netip.Prefix, 0, len(rows))
	for _, row := range rows {
		if !row.ApprovedByOperator || row.Expanded || (row.Kind != "ip" && row.Kind != "cidr") {
			continue
		}
		if prefix, parseErr := netip.ParsePrefix(row.Net); parseErr == nil {
			approvedNetworks = append(approvedNetworks, prefix.Masked())
		}
	}
	summary := ScopeApprovalSummary{Pending: []TaskScope{}}
	for _, row := range rows {
		if row.ApprovedByOperator {
			continue
		}
		if row.Kind == "ip" || row.Kind == "cidr" {
			if prefix, parseErr := netip.ParsePrefix(row.Net); parseErr == nil &&
				scopePrefixContainedByApproved(prefix.Masked(), approvedNetworks) {
				continue
			}
		}
		summary.Pending = append(summary.Pending, row)
		summary.PendingCount++
	}
	return summary, nil
}

func scopePrefixContainedByApproved(pending netip.Prefix, approved []netip.Prefix) bool {
	for _, network := range approved {
		if pending.Addr().Is4() != network.Addr().Is4() {
			continue
		}
		if pending.Bits() < network.Bits() {
			continue
		}
		if network.Contains(pending.Addr()) {
			return true
		}
	}
	return false
}

func (assets *AssetStore) ApproveTaskScope(taskID string, selectedScopeIDs []string, approveAll bool) (int, error) {
	if taskID == "" {
		return 0, fmt.Errorf("invalid task id")
	}
	rows, err := assets.ListTaskScope(taskID)
	if err != nil {
		return 0, err
	}
	selected := make(map[string]bool, len(selectedScopeIDs))
	for _, id := range selectedScopeIDs {
		if strings.TrimSpace(id) != "" {
			selected[id] = true
		}
	}
	approvedCount := 0
	err = assets.store.withTransaction("approve task scope", func(txApp core.App) error {
		approvedCount = 0
		for _, row := range rows {
			if !approveAll && !selected[row.ID] {
				continue
			}
			if err := assets.approveTaskScopeRow(txApp, taskID, row); err != nil {
				return err
			}
			if !row.ApprovedByOperator {
				approvedCount++
			}
		}
		return nil
	})
	return approvedCount, err
}

func (assets *AssetStore) approveTaskScopeRow(txApp core.App, taskID string, row TaskScope) error {
	record, err := txApp.FindRecordById("task_scope", row.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.Kind == "ip" || row.Kind == "cidr" {
		canonicalKind, canonicalNet, parseErr := canonicalScopeNetwork(row.Net)
		if parseErr == nil {
			existing, err := findByFilter(txApp, "task_scope",
				"task_id = {:task} && kind = {:kind} && domain = '' && net = {:net} && company_id = '' && value = '' && id != {:id}",
				dbx.Params{"task": taskID, "kind": canonicalKind, "net": canonicalNet, "id": row.ID})
			if err != nil {
				return err
			}
			if existing != nil {
				existing.Set("approved_by_operator", true)
				if err := txApp.Save(existing); err != nil {
					return err
				}
				return txApp.Delete(record)
			}
			record.Set("kind", canonicalKind)
			record.Set("net", canonicalNet)
			record.Set("approved_by_operator", true)
			return txApp.Save(record)
		}
	}
	record.Set("approved_by_operator", true)
	if err := txApp.Save(record); err != nil {
		return err
	}
	if row.Kind == "company" && row.CompanyID != nil && *row.CompanyID != "" {
		return rebuildCompanyEgressSnapshotInTx(txApp, taskID, *row.CompanyID)
	}
	return nil
}

func (assets *AssetStore) RebuildCompanyEgressSnapshot(taskID, companyID string) error {
	if taskID == "" || companyID == "" {
		return nil
	}
	return assets.store.withTransaction("rebuild company egress snapshot", func(txApp core.App) error {
		return rebuildCompanyEgressSnapshotInTx(txApp, taskID, companyID)
	})
}

func rebuildCompanyEgressSnapshotInTx(txApp core.App, taskID, companyID string) error {
	if err := deleteCompanyEgressSnapshotInTx(txApp, taskID, companyID); err != nil {
		return err
	}
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT kind, COALESCE(domain, ''), COALESCE(net, '')
FROM company_scope
WHERE company_id = {:company} AND approved_by_operator = 1 AND kind IN ('domain', 'ip', 'cidr')
ORDER BY rowid`).Bind(dbx.Params{"company": companyID}).Rows()
	if err != nil {
		return err
	}
	type egressRule struct{ kind, value string }
	var rules []egressRule
	for rows.Next() {
		var kind, domain, network string
		if err := rows.Scan(&kind, &domain, &network); err != nil {
			rows.Close()
			return err
		}
		value := network
		if kind == "domain" {
			value = domain
		}
		if value != "" {
			rules = append(rules, egressRule{kind: kind, value: value})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, rule := range rules {
		if _, err := createRecord(txApp, "task_scope_egress", map[string]any{
			"task_id": taskID, "company_id": companyID, "kind": rule.kind, "value": rule.value,
			"ip_family": 0, "net_start": "", "net_end": "",
		}); err != nil {
			return err
		}
	}
	return nil
}

func (assets *AssetStore) DeleteCompanyEgressSnapshot(taskID, companyID string) error {
	if taskID == "" || companyID == "" {
		return nil
	}
	return assets.store.withTransaction("delete company egress snapshot", func(txApp core.App) error {
		return deleteCompanyEgressSnapshotInTx(txApp, taskID, companyID)
	})
}

func deleteCompanyEgressSnapshotInTx(txApp core.App, taskID, companyID string) error {
	return deleteRecordsWhere(txApp, "task_scope_egress",
		"task_id = {:task} && company_id = {:company}",
		dbx.Params{"task": taskID, "company": companyID})
}

func (assets *AssetStore) ListTaskEgressSnapshots(taskID string) ([]EgressSnapshot, error) {
	rows, err := assets.builder().NewQuery(`
SELECT id, COALESCE(task_id, ''), COALESCE(company_id, ''), COALESCE(kind, ''), COALESCE(value, ''),
       COALESCE(created, '')
FROM task_scope_egress WHERE task_id = {:task} ORDER BY rowid`).
		Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EgressSnapshot{}
	for rows.Next() {
		snapshot := EgressSnapshot{}
		var created string
		if err := rows.Scan(&snapshot.ID, &snapshot.TaskID, &snapshot.CompanyID, &snapshot.Kind, &snapshot.Value, &created); err != nil {
			return nil, err
		}
		snapshot.CreatedAt = parsePBTime(created)
		out = append(out, snapshot)
	}
	return out, rows.Err()
}

var directCoverageCTE = `
target AS (
  SELECT DISTINCT asset.id, asset.type,
         COALESCE(asset.url, asset.domain, asset.ip, asset.app_name, asset.root_domain, '') AS label
  FROM assets asset
  JOIN task_scope scope ON scope.task_id = {:task} AND ` + taskScopeMatchSQL("asset", "scope") + `
),
tested AS (
  SELECT DISTINCT anchor.asset_id
  FROM exploration_anchors anchor
  JOIN exploration_nodes node ON node.id = anchor.node_id
  WHERE node.exploration_id = {:exploration} AND node.kind = 'fact'
)`

func (assets *AssetStore) TaskCoverage(taskID, expID string) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = assets.builder().NewQuery(`SELECT COUNT(*) FROM task_scope WHERE task_id = {:task}`).
		Bind(dbx.Params{"task": taskID}).Row(&cov.ScopeRows)
	rows, err := assets.builder().NewQuery(`WITH ` + directCoverageCTE + `
SELECT target.type, COUNT(*),
       COALESCE(SUM(CASE WHEN target.id IN (SELECT asset_id FROM tested) THEN 1 ELSE 0 END), 0)
FROM target GROUP BY target.type ORDER BY target.type`).
		Bind(dbx.Params{"task": taskID, "exploration": expID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		byType := CoverageByType{}
		if err := rows.Scan(&byType.Type, &byType.Total, &byType.Tested); err != nil {
			return nil, err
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

func assetKey(id string) string   { return "a:" + id }
func companyKey(id string) string { return "c:" + id }

func hostPortOf(node *CoverageGraphNode) (string, int) {
	host, port := node.Domain, node.Port
	if host == "" && node.URL != "" {
		parsedHost, parsedPort, _ := parseURL(normalizeURL(node.URL))
		host = parsedHost
		if port == 0 {
			port = parsedPort
		}
	}
	if host == "" {
		host = node.IP
	}
	return host, port
}

func coverageNodeLabel(node *CoverageGraphNode) string {
	switch node.Kind {
	case "endpoint", "service":
		if node.URL != "" {
			return node.URL
		}
	case "app":
		if node.AppName != "" {
			return node.AppName
		}
	}
	for _, value := range []string{node.URL, node.Domain, node.IP, node.AppName, node.RootDomain} {
		if value != "" {
			return value
		}
	}
	return node.Key
}

func (assets *AssetStore) BuildCoverageGraph(taskID, _ string) (*CoverageGraphData, error) {
	graph := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID == "" {
		return graph, nil
	}
	rows, err := assets.builder().NewQuery(`WITH ` + contextCoverageCTE + `
SELECT asset.id, asset.type, COALESCE(asset.company_id, ''),
       COALESCE(asset.domain, ''), COALESCE(asset.root_domain, ''), COALESCE(asset.ip, ''),
       COALESCE(asset.url, ''), COALESCE(asset.port, 0), COALESCE(asset.service_type, ''),
       COALESCE(asset.app_name, ''), COALESCE(asset.page_title, ''), COALESCE(asset.status_code, 0),
       CASE WHEN asset.id IN (SELECT asset_id FROM tested) THEN 1 ELSE 0 END
FROM assets asset JOIN target ON target.id = asset.id
ORDER BY asset.id`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{}
	subByDomain := map[string]string{}
	ipByAddr := map[string]string{}
	serviceByHostPort := map[string]string{}
	serviceByHost := map[string]string{}
	companyIDs := map[string]bool{}
	addNode := func(node CoverageGraphNode) *CoverageGraphNode {
		if existing, ok := byKey[node.Key]; ok {
			return existing
		}
		graph.Nodes = append(graph.Nodes, node)
		added := &graph.Nodes[len(graph.Nodes)-1]
		byKey[node.Key] = added
		return added
	}
	for rows.Next() {
		node := CoverageGraphNode{}
		var tested int
		if err := rows.Scan(&node.AssetID, &node.Kind, &node.CompanyID, &node.Domain, &node.RootDomain,
			&node.IP, &node.URL, &node.Port, &node.ServiceType, &node.AppName, &node.PageTitle,
			&node.StatusCode, &tested); err != nil {
			rows.Close()
			return nil, err
		}
		node.Key = assetKey(node.AssetID)
		node.InScope = true
		node.Tested = tested != 0
		node.Label = coverageNodeLabel(&node)
		added := addNode(node)
		switch node.Kind {
		case "root_domain":
			if node.Domain != "" {
				rootByDomain[node.Domain] = added.Key
			}
		case "subdomain":
			if node.Domain != "" {
				subByDomain[node.Domain] = added.Key
			}
		case "ip":
			if node.IP != "" {
				ipByAddr[node.IP] = added.Key
			}
		case "service":
			host, port := hostPortOf(added)
			if host != "" {
				serviceByHost[host] = added.Key
				serviceByHostPort[host+"|"+fmt.Sprint(port)] = added.Key
			}
		}
		if node.CompanyID != "" {
			companyIDs[node.CompanyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	missingRoots := map[string]bool{}
	for _, node := range graph.Nodes {
		if node.Kind == "subdomain" && node.RootDomain != "" {
			if _, ok := rootByDomain[node.RootDomain]; !ok {
				missingRoots[node.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var assetID, companyID string
		err := assets.builder().NewQuery(
			`SELECT id, COALESCE(company_id, '') FROM assets WHERE type = 'root_domain' AND domain = {:domain} LIMIT 1`,
		).Bind(dbx.Params{"domain": root}).Row(&assetID, &companyID)
		var node CoverageGraphNode
		if err == nil && assetID != "" {
			node = CoverageGraphNode{Key: assetKey(assetID), Kind: "root_domain", AssetID: assetID,
				CompanyID: companyID, Domain: root, Label: root}
			if companyID != "" {
				companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		added := addNode(node)
		rootByDomain[root] = added.Key
	}
	for companyID := range companyIDs {
		key := companyKey(companyID)
		if _, ok := byKey[key]; ok {
			continue
		}
		var name string
		if err := assets.builder().NewQuery(`SELECT name FROM companies WHERE id = {:id}`).
			Bind(dbx.Params{"id": companyID}).Row(&name); err != nil {
			continue
		}
		addNode(CoverageGraphNode{Key: key, Kind: "company", CompanyID: companyID, Label: name})
	}
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		graph.Edges = append(graph.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, key := range keys {
			if key != "" {
				if _, ok := byKey[key]; ok {
					return key
				}
			}
		}
		return ""
	}
	for index := range graph.Nodes {
		node := &graph.Nodes[index]
		switch node.Kind {
		case "subdomain":
			link(node.Key, rootByDomain[node.RootDomain])
		case "root_domain", "app", "ip":
			if node.CompanyID != "" {
				link(node.Key, companyKey(node.CompanyID))
			}
		case "service":
			link(node.Key, firstOf(subByDomain[node.Domain], ipByAddr[node.IP], rootByDomain[node.RootDomain]))
		case "endpoint":
			host, port := hostPortOf(node)
			parent := firstOf(
				serviceByHostPort[host+"|"+fmt.Sprint(port)], serviceByHost[host],
				subByDomain[host], subByDomain[node.Domain], ipByAddr[host], ipByAddr[node.IP],
				rootByDomain[node.RootDomain])
			link(node.Key, parent)
		}
	}
	return graph, nil
}

func (assets *AssetStore) ListUntestedAssets(taskID, expID, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	params := dbx.Params{"task": taskID, "exploration": expID}
	if typ != "" {
		typeFilter = ` AND target.type = {:type}`
		params["type"] = typ
	}
	var total int
	_ = assets.builder().NewQuery(`WITH ` + directCoverageCTE + `
SELECT COUNT(*) FROM target WHERE target.id NOT IN (SELECT asset_id FROM tested)` + typeFilter).
		Bind(params).Row(&total)
	params["limit"] = limit
	params["offset"] = offset
	rows, err := assets.builder().NewQuery(`WITH ` + directCoverageCTE + `
SELECT target.id, target.type, target.label FROM target
WHERE target.id NOT IN (SELECT asset_id FROM tested)` + typeFilter + `
ORDER BY target.id LIMIT {:limit} OFFSET {:offset}`).Bind(params).Rows()
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		asset := CoverageAsset{}
		if err := rows.Scan(&asset.ID, &asset.Type, &asset.Label); err != nil {
			return nil, total, err
		}
		out = append(out, asset)
	}
	return out, total, rows.Err()
}

var _ = json.Marshal
var _ = time.Now
