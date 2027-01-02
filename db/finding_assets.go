package db

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

const findingAssetTreeMaxNodes = 3000

type assetRow struct {
	id          string
	kind        string
	companyID   string
	domain      string
	rootDomain  string
	ip          string
	url         string
	port        int
	serviceType string
	appName     string
}

func (row *assetRow) coverageNode() CoverageGraphNode {
	return CoverageGraphNode{
		Kind: row.kind, Domain: row.domain, RootDomain: row.rootDomain, IP: row.ip,
		URL: row.url, Port: row.port, ServiceType: row.serviceType, AppName: row.appName,
	}
}

func (row *assetRow) label() string {
	if row.kind == "service" && row.url == "" {
		if host, port := row.hostPort(); host != "" && port > 0 {
			return host + ":" + strconv.Itoa(port)
		}
	}
	node := row.coverageNode()
	node.Key = assetKey(row.id)
	return coverageNodeLabel(&node)
}

func (row *assetRow) hostPort() (string, int) {
	node := row.coverageNode()
	return hostPortOf(&node)
}

const findingAssetSelectColumns = `a.id, COALESCE(a.type, ''), COALESCE(a.company_id, ''),
	COALESCE(a.domain, ''), COALESCE(a.root_domain, ''), COALESCE(a.ip, ''),
	COALESCE(a.url, ''), COALESCE(a.port, 0), COALESCE(a.service_type, ''),
	COALESCE(a.app_name, '')`

func scanAssetRows(rows *dbx.Rows) ([]*assetRow, error) {
	var out []*assetRow
	for rows.Next() {
		row := &assetRow{}
		if err := rows.Scan(&row.id, &row.kind, &row.companyID, &row.domain, &row.rootDomain,
			&row.ip, &row.url, &row.port, &row.serviceType, &row.appName); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

type findingAssetHit struct {
	severity string
	ts       time.Time
	assetIDs []string
}

func (store *Store) BuildFindingAssetTree(filter FindingFilter) (*FindingAssetTree, error) {
	return store.buildFindingAssetTree(filter, findingAssetTreeMaxNodes)
}

func (store *Store) buildFindingAssetTree(filter FindingFilter, maxNodes int) (*FindingAssetTree, error) {
	filter.AssetScope = ""
	filter.assetIDs, filter.assetNone, filter.assetMiss = nil, false, false
	where, params := filter.where()
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(f.severity, ''), COALESCE(f.created, ''), COALESCE(f.asset_ids, '[]')
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + where).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	hits := []findingAssetHit{}
	assetIDSet := map[string]bool{}
	for rows.Next() {
		hit := findingAssetHit{}
		var createdAt, assetIDsRaw string
		if err := rows.Scan(&hit.severity, &createdAt, &assetIDsRaw); err != nil {
			rows.Close()
			return nil, err
		}
		hit.ts = parsePBTime(createdAt)
		hit.assetIDs = decodeStringArray(assetIDsRaw)
		for _, id := range hit.assetIDs {
			if id != "" {
				assetIDSet[id] = true
			}
		}
		hits = append(hits, hit)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	tree := &FindingAssetTree{Nodes: []FindingAssetNode{}, FindingTotal: len(hits)}
	byID, err := store.loadFindingAssetRows(assetIDSet)
	if err != nil {
		return nil, err
	}
	nodes, parentOf := store.assembleFindingAssetNodes(byID)
	if err := store.attachCompanyNodes(nodes, parentOf); err != nil {
		return nil, err
	}
	unassigned := &FindingAssetNode{Key: FindingUnassignedAsset, Kind: "none", Label: "Unassigned assets"}
	touched := map[string]bool{}
	for _, hit := range hits {
		for key := range touched {
			delete(touched, key)
		}
		var direct []*FindingAssetNode
		for _, id := range hit.assetIDs {
			node := nodes[assetKey(id)]
			if node == nil {
				continue
			}
			direct = append(direct, node)
			for key := node.Key; key != ""; key = parentOf[key] {
				touched[key] = true
			}
		}
		if len(direct) == 0 {
			countFinding(unassigned, hit)
			unassigned.Self++
			continue
		}
		for _, node := range direct {
			node.Self++
		}
		for key := range touched {
			if node := nodes[key]; node != nil {
				countFinding(node, hit)
			}
		}
	}
	for _, node := range nodes {
		if node.Total > 0 {
			tree.Nodes = append(tree.Nodes, *node)
		}
	}
	if unassigned.Total > 0 {
		tree.Nodes = append(tree.Nodes, *unassigned)
	}
	sortFindingAssetNodes(tree.Nodes)
	truncateFindingAssetTree(tree, maxNodes)
	return tree, nil
}

func countFinding(node *FindingAssetNode, hit findingAssetHit) {
	if node == nil {
		return
	}
	node.Total++
	switch hit.severity {
	case "critical":
		node.Critical++
	case "high":
		node.High++
	case "medium":
		node.Medium++
	case "low":
		node.Low++
	}
	if hit.ts.After(node.LastFoundAt) {
		node.LastFoundAt = hit.ts
	}
}

func (store *Store) loadFindingAssetRows(ids map[string]bool) (map[string]*assetRow, error) {
	byID := map[string]*assetRow{}
	if len(ids) == 0 {
		return byID, nil
	}
	idList := make([]string, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	encoded, _ := json.Marshal(idList)
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + findingAssetSelectColumns + ` FROM assets a WHERE a.id IN (SELECT value FROM json_each({:ids}))`,
	).Bind(dbx.Params{"ids": string(encoded)}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found, err := scanAssetRows(rows)
	if err != nil {
		return nil, err
	}
	for _, row := range found {
		byID[row.id] = row
	}
	for range 4 {
		want := missingParents(byID)
		if want.empty() {
			break
		}
		added, err := store.loadAssetsByHost(want, byID)
		if err != nil {
			return nil, err
		}
		if added == 0 {
			break
		}
	}
	return byID, nil
}

type missingHosts struct {
	services []string
	domains  []string
	ips      []string
	roots    []string
}

func (missing missingHosts) empty() bool {
	return len(missing.services) == 0 && len(missing.domains) == 0 &&
		len(missing.ips) == 0 && len(missing.roots) == 0
}

func missingParents(byID map[string]*assetRow) missingHosts {
	haveService := map[string]bool{}
	haveDomain := map[string]bool{}
	haveIP := map[string]bool{}
	haveRoot := map[string]bool{}
	for _, row := range byID {
		switch row.kind {
		case "service":
			if host, _ := row.hostPort(); host != "" {
				haveService[host] = true
			}
		case "subdomain":
			haveDomain[row.domain] = true
		case "ip":
			haveIP[row.ip] = true
		case "root_domain":
			haveRoot[row.domain] = true
		}
	}
	wantService := map[string]bool{}
	wantDomain := map[string]bool{}
	wantIP := map[string]bool{}
	wantRoot := map[string]bool{}
	for _, row := range byID {
		switch row.kind {
		case "service", "endpoint":
			host, _ := row.hostPort()
			if row.kind == "endpoint" && host != "" && !haveService[host] {
				wantService[host] = true
			}
			if host != "" && !haveDomain[host] && !haveIP[host] && !haveRoot[host] {
				if isIPLiteral(host) {
					wantIP[host] = true
				} else {
					wantDomain[host] = true
				}
			}
			if row.ip != "" && !haveIP[row.ip] {
				wantIP[row.ip] = true
			}
		case "subdomain":
			if row.rootDomain != "" && !haveRoot[row.rootDomain] {
				wantRoot[row.rootDomain] = true
			}
		}
	}
	return missingHosts{
		services: keysOf(wantService),
		domains:  keysOf(wantDomain),
		ips:      keysOf(wantIP),
		roots:    keysOf(wantRoot),
	}
}

func keysOf(values map[string]bool) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	return out
}

func isIPLiteral(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	if host == "" {
		return false
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		if _, err := strconv.Atoi(part); err != nil {
			return false
		}
	}
	return true
}

func (store *Store) loadAssetsByHost(want missingHosts, byID map[string]*assetRow) (int, error) {
	added := 0
	load := func(query string, values []string) error {
		if len(values) == 0 {
			return nil
		}
		encoded, _ := json.Marshal(values)
		rows, err := store.NonconcurrentDB().NewQuery(query).Bind(dbx.Params{"values": string(encoded)}).Rows()
		if err != nil {
			return err
		}
		defer rows.Close()
		found, err := scanAssetRows(rows)
		if err != nil {
			return err
		}
		for _, row := range found {
			if _, ok := byID[row.id]; ok {
				continue
			}
			byID[row.id] = row
			added++
		}
		return nil
	}
	if err := load(`SELECT `+findingAssetSelectColumns+` FROM assets a
WHERE a.type = 'service' AND (a.domain IN (SELECT value FROM json_each({:values})) OR a.ip IN (SELECT value FROM json_each({:values})))`, want.services); err != nil {
		return 0, err
	}
	if err := load(`SELECT `+findingAssetSelectColumns+` FROM assets a
WHERE a.type = 'subdomain' AND a.domain IN (SELECT value FROM json_each({:values}))`, want.domains); err != nil {
		return 0, err
	}
	if err := load(`SELECT `+findingAssetSelectColumns+` FROM assets a
WHERE a.type = 'ip' AND a.ip IN (SELECT value FROM json_each({:values}))`, want.ips); err != nil {
		return 0, err
	}
	if err := load(`SELECT `+findingAssetSelectColumns+` FROM assets a
WHERE a.type = 'root_domain' AND a.domain IN (SELECT value FROM json_each({:values}))`, want.roots); err != nil {
		return 0, err
	}
	return added, nil
}

func (store *Store) assembleFindingAssetNodes(byID map[string]*assetRow) (map[string]*FindingAssetNode, map[string]string) {
	nodes := map[string]*FindingAssetNode{}
	parentOf := map[string]string{}
	rootByDomain := map[string]string{}
	subByDomain := map[string]string{}
	ipByAddr := map[string]string{}
	serviceByHost := map[string]string{}
	serviceByHostPort := map[string]string{}
	for _, row := range byID {
		key := assetKey(row.id)
		nodes[key] = &FindingAssetNode{
			Key: key, Kind: row.kind, Label: row.label(), AssetID: row.id, CompanyID: row.companyID,
		}
		switch row.kind {
		case "root_domain":
			if row.domain != "" {
				rootByDomain[row.domain] = key
			}
		case "subdomain":
			if row.domain != "" {
				subByDomain[row.domain] = key
			}
		case "ip":
			if row.ip != "" {
				ipByAddr[row.ip] = key
			}
		case "service":
			if host, port := row.hostPort(); host != "" {
				serviceByHost[host] = key
				serviceByHostPort[host+"|"+strconv.Itoa(port)] = key
			}
		}
	}
	for _, row := range byID {
		if row.kind != "subdomain" || row.rootDomain == "" {
			continue
		}
		if _, ok := rootByDomain[row.rootDomain]; ok {
			continue
		}
		key := "r:" + row.rootDomain
		nodes[key] = &FindingAssetNode{Key: key, Kind: "root_domain", Label: row.rootDomain}
		rootByDomain[row.rootDomain] = key
	}
	firstOf := func(keys ...string) string {
		for _, key := range keys {
			if key != "" {
				if _, ok := nodes[key]; ok {
					return key
				}
			}
		}
		return ""
	}
	for _, row := range byID {
		key := assetKey(row.id)
		var parent string
		switch row.kind {
		case "subdomain":
			parent = firstOf(rootByDomain[row.rootDomain])
		case "service":
			host, _ := row.hostPort()
			parent = firstOf(subByDomain[row.domain], subByDomain[host],
				ipByAddr[row.ip], ipByAddr[host], rootByDomain[row.rootDomain], rootByDomain[host])
		case "endpoint":
			host, port := row.hostPort()
			parent = firstOf(serviceByHostPort[host+"|"+strconv.Itoa(port)], serviceByHost[host],
				subByDomain[host], subByDomain[row.domain], ipByAddr[host], ipByAddr[row.ip],
				rootByDomain[row.rootDomain], rootByDomain[host])
		}
		if parent != "" && parent != key {
			parentOf[key] = parent
			nodes[key].Parent = parent
		}
	}
	return nodes, parentOf
}

func (store *Store) attachCompanyNodes(nodes map[string]*FindingAssetNode, parentOf map[string]string) error {
	want := map[string]bool{}
	for _, node := range nodes {
		if node.Parent != "" || node.CompanyID == "" {
			continue
		}
		switch node.Kind {
		case "root_domain", "ip", "app":
			want[node.CompanyID] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	encoded, _ := json.Marshal(keysOf(want))
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT id, COALESCE(name, '') FROM companies WHERE id IN (SELECT value FROM json_each({:ids}))`,
	).Bind(dbx.Params{"ids": string(encoded)}).Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		key := companyKey(id)
		if _, exists := nodes[key]; exists {
			continue
		}
		if name == "" {
			name = "Company #" + id
		}
		nodes[key] = &FindingAssetNode{Key: key, Kind: "company", Label: name, CompanyID: id}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, node := range nodes {
		if node.Parent != "" || node.CompanyID == "" || node.Kind == "company" {
			continue
		}
		switch node.Kind {
		case "root_domain", "ip", "app":
			key := companyKey(node.CompanyID)
			if _, ok := nodes[key]; !ok {
				continue
			}
			node.Parent = key
			parentOf[node.Key] = key
		}
	}
	return nil
}

func sortFindingAssetNodes(nodes []FindingAssetNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		left, right := nodes[i], nodes[j]
		if (left.Kind == "none") != (right.Kind == "none") {
			return right.Kind == "none"
		}
		if left.Total != right.Total {
			return left.Total > right.Total
		}
		return left.Label < right.Label
	})
}

func truncateFindingAssetTree(tree *FindingAssetTree, maxNodes int) {
	if maxNodes <= 0 || len(tree.Nodes) <= maxNodes {
		return
	}
	for _, kind := range []string{"endpoint", "service"} {
		kept := tree.Nodes[:0]
		for _, node := range tree.Nodes {
			if node.Kind == kind {
				continue
			}
			kept = append(kept, node)
		}
		tree.Nodes = kept
		tree.Truncated = true
		tree.DroppedKinds = append(tree.DroppedKinds, kind)
		if len(tree.Nodes) <= maxNodes {
			return
		}
	}
}

func (store *Store) applyAssetScope(filter FindingFilter) (FindingFilter, error) {
	scope := strings.TrimSpace(filter.AssetScope)
	filter.assetIDs, filter.assetNone, filter.assetMiss = nil, false, false
	if scope == "" {
		return filter, nil
	}
	if scope == FindingUnassignedAsset {
		filter.assetNone = true
		return filter, nil
	}
	tree, err := store.buildFindingAssetTree(filter, 0)
	if err != nil {
		return filter, err
	}
	children := map[string][]FindingAssetNode{}
	byKey := map[string]FindingAssetNode{}
	for _, node := range tree.Nodes {
		byKey[node.Key] = node
		children[node.Parent] = append(children[node.Parent], node)
	}
	if _, ok := byKey[scope]; !ok {
		filter.assetMiss = true
		return filter, nil
	}
	seen := map[string]bool{scope: true}
	queue := []string{scope}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		if id := byKey[key].AssetID; id != "" {
			filter.assetIDs = append(filter.assetIDs, id)
		}
		for _, child := range children[key] {
			if seen[child.Key] {
				continue
			}
			seen[child.Key] = true
			queue = append(queue, child.Key)
		}
	}
	if len(filter.assetIDs) == 0 {
		filter.assetMiss = true
	}
	return filter, nil
}

var _ = fmt.Sprint
