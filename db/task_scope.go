package db

import (
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ScopeApprovalSummary is the pending scope view rendered by the task approval banner.
type ScopeApprovalSummary struct {
	Pending      []TaskScope `json:"pending"`
	PendingCount int         `json:"pending_count"`
}

// EgressSnapshot is one frozen operator-approved company egress rule for a task.
type EgressSnapshot struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	CompanyID int64     `json:"company_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	CreatedAt time.Time `json:"created_at"`
}

// TaskScope is one row of a task's test scope — the coverage denominator and the
// per-task authorization edge. Rows come either from insertAssets (source='auto',
// conservative, one per explicitly-inserted asset) or from the add_task_scope tool
// (source='agent', for company / domain / network / ICP / keyword scope).
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName        string `json:"company_name,omitempty"`
	Domain             string `json:"domain,omitempty"`
	Net                string `json:"net,omitempty"`
	Value              string `json:"value,omitempty"`
	Source             string `json:"source"`
	Reason             string `json:"reason,omitempty"`
	ApprovedByOperator bool   `json:"approved_by_operator"`
	Expanded           bool   `json:"expanded"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.188.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

func (s *AssetStore) execTaskScope(query string, args ...any) (sql.Result, error) {
	if s.tx != nil {
		return s.tx.Exec(query, args...)
	}
	return s.db.Exec(query, args...)
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored; an operator write promotes an existing pending duplicate in place.
// taskID<=0 or empty kind -> no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	source := ts.Source
	if source == "" {
		source = "auto"
	}
	approved := source == "manual"
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason, approved_by_operator, expanded)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''),$9,$10)
ON CONFLICT DO NOTHING`
	result, err := s.execTaskScope(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, source, ts.Reason, approved, ts.Expanded)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil || rows > 0 {
		return rows > 0, err
	}
	if !approved {
		return false, nil
	}
	companyID := int64(0)
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyID = *ts.CompanyID
	}
	if _, err := s.execTaskScope(`
UPDATE task_scope SET approved_by_operator = true
WHERE task_id = $1 AND kind = $2
  AND COALESCE(domain, '') = $3
  AND COALESCE(net::text, '') = $4
  AND COALESCE(company_id, 0) = $5
  AND COALESCE(value, '') = $6`,
		ts.TaskID, ts.Kind, ts.Domain, ts.Net, companyID, ts.Value); err != nil {
		return false, err
	}
	return false, nil
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// scopeRowCovers reports whether an existing declared scope row already covers candidate.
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

// scopeExpandedOutsideDeclaredScope reports whether a new agent scope row widens the
// task's currently declared task_scope rows.
func (s *AssetStore) scopeExpandedOutsideDeclaredScope(candidate TaskScope) (bool, error) {
	rows, err := s.ListTaskScope(candidate.TaskID)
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

// AddAutoScope records the conservative task scope implied by ONE explicitly-inserted
// asset item (source='auto'). MUST be called only from insertAssets' top-level loop —
// never from a db-layer side effect (linkHostAssets), so derived assets cannot blindly widen the scope.
// Rule: scope granularity follows the asset's own type. taskID<=0 → no-op.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	ts := TaskScope{TaskID: taskID, Source: "auto"}
	switch assetType {
	case "root_domain":
		ts.Kind = "root_domain"
		ts.Domain = DomainKey(domain)
		if ts.Domain == "" {
			return nil
		}
	case "subdomain":
		ts.Kind = "subdomain"
		ts.Domain = DomainKey(domain)
		if ts.Domain == "" {
			return nil
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			ts.Kind = "subdomain"
			ts.Domain = host
			break
		}
		if hostCIDR := ipToHostCIDR(ip); hostCIDR != "" {
			ts.Kind = "ip"
			ts.Net = hostCIDR
			break
		}
		return nil
	case "ip":
		hostCIDR := ipToHostCIDR(ip)
		if hostCIDR == "" {
			return nil
		}
		ts.Kind = "ip"
		ts.Net = hostCIDR
	default:
		return nil
	}
	expanded, err := s.scopeExpandedOutsideDeclaredScope(ts)
	if err != nil {
		return err
	}
	ts.Expanded = expanded
	return s.upsertTaskScope(ts)
}

// AddAgentScope parses a (kind,value) pair and records it as task scope.
// source is "agent" when called from an LLM tool, "manual" from the UI.
// company: value = company name or id (must already exist). root_domain/subdomain:
// value = a domain. ip/cidr: value = an IP or CIDR (bare IP → /32,/128).
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id is required")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value must not be empty")
	}
	switch kind {
	case "company":
		if s.company == nil {
			return ts, fmt.Errorf("the company store is not enabled")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company not found: %s (confirm it with list_companies, or create the company first)", value)
		}
		ts.CompanyID = &comp.ID
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return ts, fmt.Errorf("invalid root domain: %s", value)
		}
		ts.Domain = root
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return ts, fmt.Errorf("invalid subdomain: %s", value)
		}
		ts.Domain = d
	case "ip", "cidr":
		parsedKind, parsedNet, parseErr := canonicalScopeNetwork(value)
		if parseErr != nil {
			return ts, parseErr
		}
		ts.Kind = parsedKind
		ts.Net = parsedNet
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	default:
		return ts, fmt.Errorf("unsupported kind: %s (company/root_domain/subdomain/ip/cidr/icp/keyword)", kind)
	}
	if source == "manual" {
		ts.ApprovedByOperator = true
	} else {
		expanded, err := s.scopeExpandedOutsideDeclaredScope(ts)
		if err != nil {
			return ts, err
		}
		ts.Expanded = expanded
	}
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	companyID := int64(0)
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyID = *ts.CompanyID
	}
	var storedID int64
	var storedApproved, storedExpanded bool
	if err := s.db.QueryRow(`
SELECT id, approved_by_operator, expanded FROM task_scope
WHERE task_id = $1 AND kind = $2
  AND COALESCE(domain, '') = $3
  AND COALESCE(net::text, '') = $4
  AND COALESCE(company_id, 0) = $5
  AND COALESCE(value, '') = $6
ORDER BY id LIMIT 1`,
		ts.TaskID, ts.Kind, ts.Domain, ts.Net, companyID, ts.Value).Scan(&storedID, &storedApproved, &storedExpanded); err == nil {
		ts.ID = storedID
		ts.ApprovedByOperator = storedApproved
		ts.Expanded = storedExpanded
	}
	if source == "manual" && ts.Kind == "company" && ts.ApprovedByOperator && ts.CompanyID != nil && *ts.CompanyID > 0 {
		if err := s.RebuildCompanyEgressSnapshot(taskID, *ts.CompanyID); err != nil {
			return ts, err
		}
	}
	return ts, nil
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Removing a company link also drops its frozen egress snapshot. Returns whether a
// row was actually deleted.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	var companyID sql.NullInt64
	_ = s.db.QueryRow(`SELECT company_id FROM task_scope WHERE id=$1 AND task_id=$2 AND kind='company'`, scopeID, taskID).Scan(&companyID)
	res, err := s.db.Exec(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 && companyID.Valid && companyID.Int64 > 0 {
		_ = s.DeleteCompanyEgressSnapshot(taskID, companyID.Int64)
	}
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,''),
       ts.approved_by_operator, ts.expanded
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.Reason,
			&t.ApprovedByOperator, &t.Expanded); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListTaskScopeWithSourcesDetailed returns the current task's scope followed by the
// scopes of its direct source tasks, with approval metadata preserved.
func (s *AssetStore) ListTaskScopeWithSourcesDetailed(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`WITH `+directTaskContextCTE+`
SELECT ts.id, ts.task_id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,''),
       ts.approved_by_operator, ts.expanded
FROM task_scope ts
JOIN context_tasks ctx ON ctx.task_id=ts.task_id
LEFT JOIN companies c ON c.id=ts.company_id
ORDER BY CASE WHEN ts.task_id=$1 THEN 0 ELSE 1 END, ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var scope TaskScope
		var companyID int64
		if err := rows.Scan(&scope.ID, &scope.TaskID, &scope.Kind, &companyID, &scope.CompanyName, &scope.Domain,
			&scope.Net, &scope.Value, &scope.Source, &scope.Reason, &scope.ApprovedByOperator, &scope.Expanded); err != nil {
			return nil, err
		}
		if companyID > 0 {
			scope.CompanyID = &companyID
		}
		out = append(out, scope)
	}
	return out, rows.Err()
}

// TaskScopeApprovalSummary returns the pending unapproved scope entries for a task,
// omitting pending IP/CIDR rows already wholesale contained by an approved,
// unexpanded IP/CIDR network.
func (s *AssetStore) TaskScopeApprovalSummary(taskID int64) (ScopeApprovalSummary, error) {
	rows, err := s.ListTaskScope(taskID)
	if err != nil {
		return ScopeApprovalSummary{}, err
	}
	approvedNetworks := make([]netip.Prefix, 0, len(rows))
	for _, row := range rows {
		if !row.ApprovedByOperator || row.Expanded || (row.Kind != "ip" && row.Kind != "cidr") {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(row.Net)
		if parseErr == nil {
			approvedNetworks = append(approvedNetworks, prefix.Masked())
		}
	}
	summary := ScopeApprovalSummary{Pending: []TaskScope{}}
	for _, row := range rows {
		if row.ApprovedByOperator {
			continue
		}
		if row.Kind == "ip" || row.Kind == "cidr" {
			prefix, parseErr := netip.ParsePrefix(row.Net)
			if parseErr == nil && scopePrefixContainedByApproved(prefix.Masked(), approvedNetworks) {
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

// ApproveTaskScope promotes selected rows (or every pending row when approveAll is
// true) to operator-approved, canonicalizing /32 and /128 host prefixes in place.
func (s *AssetStore) ApproveTaskScope(taskID int64, selectedScopeIDs []int64, approveAll bool) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("invalid task id")
	}
	rows, err := s.ListTaskScope(taskID)
	if err != nil {
		return 0, err
	}
	selected := make(map[int64]bool, len(selectedScopeIDs))
	for _, id := range selectedScopeIDs {
		if id > 0 {
			selected[id] = true
		}
	}
	approvedCount := 0
	for _, row := range rows {
		if !approveAll && !selected[row.ID] {
			continue
		}
		if err := s.approveTaskScopeRow(taskID, row); err != nil {
			return approvedCount, err
		}
		if !row.ApprovedByOperator {
			approvedCount++
		}
	}
	return approvedCount, nil
}

func (s *AssetStore) approveTaskScopeRow(taskID int64, row TaskScope) error {
	if row.Kind == "ip" || row.Kind == "cidr" {
		canonicalKind, canonicalNet, parseErr := canonicalScopeNetwork(row.Net)
		if parseErr == nil {
			var existingID int64
			scanErr := s.db.QueryRow(`
SELECT id FROM task_scope
WHERE task_id = $1 AND kind = $2 AND COALESCE(domain, '') = ''
  AND net = $3::cidr AND COALESCE(company_id, 0) = 0 AND COALESCE(value, '') = ''
  AND id <> $4
ORDER BY id LIMIT 1`, taskID, canonicalKind, canonicalNet, row.ID).Scan(&existingID)
			if scanErr != nil && scanErr != sql.ErrNoRows {
				return scanErr
			}
			if scanErr == nil {
				if _, err := s.db.Exec(`UPDATE task_scope SET approved_by_operator = true WHERE id = $1 AND task_id = $2`, existingID, taskID); err != nil {
					return err
				}
				_, err := s.db.Exec(`DELETE FROM task_scope WHERE id = $1 AND task_id = $2`, row.ID, taskID)
				return err
			}
			if _, err := s.db.Exec(`UPDATE task_scope
SET kind = $3, net = $4::cidr, approved_by_operator = true
WHERE id = $1 AND task_id = $2`, row.ID, taskID, canonicalKind, canonicalNet); err != nil {
				return err
			}
			return nil
		}
	}
	if _, err := s.db.Exec(`UPDATE task_scope SET approved_by_operator = true WHERE id = $1 AND task_id = $2`, row.ID, taskID); err != nil {
		return err
	}
	if row.Kind == "company" && row.CompanyID != nil && *row.CompanyID > 0 {
		return s.RebuildCompanyEgressSnapshot(taskID, *row.CompanyID)
	}
	return nil
}

// RebuildCompanyEgressSnapshot replaces one company's frozen egress rows for a task
// with only that company's operator-approved domain/IP/CIDR rules.
func (s *AssetStore) RebuildCompanyEgressSnapshot(taskID, companyID int64) error {
	if taskID <= 0 || companyID <= 0 {
		return nil
	}
	if _, err := s.execTaskScope(`DELETE FROM task_scope_egress WHERE task_id = $1 AND company_id = $2`, taskID, companyID); err != nil {
		return err
	}
	_, err := s.execTaskScope(`
INSERT INTO task_scope_egress(task_id, company_id, kind, value)
SELECT $1, $2, cs.kind,
       CASE WHEN cs.kind = 'domain' THEN cs.domain ELSE cs.net::text END
FROM company_scope cs
WHERE cs.company_id = $2
  AND cs.approved_by_operator = true
  AND cs.kind IN ('domain', 'ip', 'cidr')
  AND ((cs.kind = 'domain' AND cs.domain IS NOT NULL)
       OR (cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL))
ORDER BY cs.id`, taskID, companyID)
	return err
}

// DeleteCompanyEgressSnapshot drops the snapshot rows for one company link.
func (s *AssetStore) DeleteCompanyEgressSnapshot(taskID, companyID int64) error {
	if taskID <= 0 || companyID <= 0 {
		return nil
	}
	_, err := s.execTaskScope(`DELETE FROM task_scope_egress WHERE task_id = $1 AND company_id = $2`, taskID, companyID)
	return err
}

// ListTaskEgressSnapshots returns the frozen egress snapshot rows for a task.
func (s *AssetStore) ListTaskEgressSnapshots(taskID int64) ([]EgressSnapshot, error) {
	rows, err := s.db.Query(`
SELECT id, COALESCE(task_id, 0), COALESCE(company_id, 0), kind, value, created_at
FROM task_scope_egress
WHERE task_id = $1
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EgressSnapshot{}
	for rows.Next() {
		var snapshot EgressSnapshot
		if err := rows.Scan(&snapshot.ID, &snapshot.TaskID, &snapshot.CompanyID, &snapshot.Kind, &snapshot.Value, &snapshot.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, snapshot)
	}
	return out, rows.Err()
}

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's rough asset test coverage — a reference figure for the agent,
// NOT a precise metric. Denominator = assets matching any active task_scope row;
// Tested = those anchored to at least one fact node in the exploration.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // whether the asset coverage feature is on; the other fields are zero when false
	ScopeRows   int              `json:"scope_rows"`  // 0 -> the scope is not anchored
	Denominator int              `json:"denominator"` // the number of assets in scope
	Tested      int              `json:"tested"`      // tested (approximately)
	Pct         *float64         `json:"pct"`         // coverage; null when the denominator is 0
	ByType      []CoverageByType `json:"by_type"`     // total/tested per asset type
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). Missing row / error → true (fail open to the default),
// so unknown/legacy tasks keep the historical behavior. taskID<=0 → true.
func (s *AssetStore) CoverageEnabled(taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	var enabled bool
	if err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return true
	}
	return enabled
}

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID.
const covTargetCTE = `
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p, _ := parseURL(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{} // root domain → node key
	subByDomain := map[string]string{}  // subdomain    → node key
	ipByAddr := map[string]string{}     // ip literal   → node key
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}
	companyIDs := map[int64]bool{} // referenced company ids (need a node)

	add := func(n CoverageGraphNode) *CoverageGraphNode {
		if _, ok := byKey[n.Key]; ok {
			return byKey[n.Key]
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	for rows.Next() {
		var n CoverageGraphNode
		var companyID int64
		if err := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		p := add(n)
		switch n.Kind {
		case "root_domain":
			if n.Domain != "" {
				rootByDomain[n.Domain] = p.Key
			}
		case "subdomain":
			if n.Domain != "" {
				subByDomain[n.Domain] = p.Key
			}
		case "ip":
			if n.IP != "" {
				ipByAddr[n.IP] = p.Key
			}
		case "service":
			host, port := hostPortOf(p)
			if host != "" {
				svcByHost[host] = p.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
			}
		}
		if companyID > 0 {
			companyIDs[companyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Connector root domains: any subdomain whose root domain is not itself an
	// in-scope node. Pull the real asset row if one exists (so the drawer shows
	// real detail), else synthesize a bare "r:<domain>" placeholder. Both gray.
	missingRoots := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var id, companyID int64
		err := s.db.QueryRow(`SELECT id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=$1 LIMIT 1`, root).Scan(&id, &companyID)
		var node CoverageGraphNode
		if err == nil && id > 0 {
			node = CoverageGraphNode{Key: assetKey(id), Kind: "root_domain", AssetID: id,
				CompanyID: companyID, Domain: root, Label: root}
			if companyID > 0 {
				companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		add(node)
		rootByDomain[root] = node.Key
	}

	// Company nodes for every referenced company id — always gray context.
	for id := range companyIDs {
		key := companyKey(id)
		if _, ok := byKey[key]; ok {
			continue
		}
		var name string
		if err := s.db.QueryRow(`SELECT name FROM companies WHERE id=$1`, id).Scan(&name); err != nil {
			continue
		}
		add(CoverageGraphNode{Key: key, Kind: "company", CompanyID: id,
			Label: name, AssetID: 0})
	}

	// Derived containment edges (only when the parent node exists).
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := byKey[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			link(n.Key, firstOf(subByDomain[n.Domain], ipByAddr[n.IP], rootByDomain[n.RootDomain]))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := firstOf(
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], subByDomain[n.Domain], ipByAddr[host], ipByAddr[n.IP],
				rootByDomain[n.RootDomain])
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	_ = s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total)
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			return nil, total, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}
