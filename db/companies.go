package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"golang.org/x/net/publicsuffix"
)

const pbDateLayout = "2006-01-02 15:04:05.000Z"

type CompanyStore struct {
	store *Store
}

func pbNow() string {
	return time.Now().UTC().Format(pbDateLayout)
}

func DomainKey(fqdn string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
}

func RootDomain(host string) (root string, isApex bool) {
	normalized := DomainKey(host)
	if normalized == "" || net.ParseIP(normalized) != nil {
		return normalized, true
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(normalized)
	if err != nil || etld1 == "" {
		return normalized, true
	}
	return etld1, normalized == etld1
}

func stripHostPort(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return value
}

func (store *Store) Companies() *CompanyStore {
	return &CompanyStore{store: store}
}

func (companies *CompanyStore) withTransaction(action func(txApp core.App) error) error {
	companies.store.scopeMutationMutex.Lock()
	defer companies.store.scopeMutationMutex.Unlock()
	return companies.store.RunInTransaction(action)
}

func companyNKey(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(name)), " ")
}

func ValidateCompanyScopeInputBounds(inputs []ScopeInput) error {
	for index, input := range inputs {
		if utf8.RuneCountInString(input.Value) > MaxCompanyScopeRawRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope entry %d has an overlong raw value: at most %d characters", index+1, MaxCompanyScopeRawRunes,
			)}
		}
	}
	return nil
}

func parseScopeInputs(inputs []ScopeInput) (rules []ParsedScope, invalid int, validationErrors []string) {
	rules = make([]ParsedScope, 0, len(inputs))
	for _, input := range inputs {
		rule, err := ParseScopeInput(input)
		if err != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%s: %v", input.Value, err))
			continue
		}
		rules = append(rules, rule)
	}
	return rules, invalid, validationErrors
}

func validateParsedScopeBounds(rules []ParsedScope) error {
	for index, rule := range rules {
		if utf8.RuneCountInString(rule.Raw) > MaxCompanyScopeRawRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope entry %d has an overlong raw value: at most %d characters", index+1, MaxCompanyScopeRawRunes,
			)}
		}
		if utf8.RuneCountInString(rule.Value) > MaxCompanyScopeValueRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope entry %d has an overlong normalized value: at most %d characters", index+1, MaxCompanyScopeValueRunes,
			)}
		}
	}
	return nil
}

func (companies *CompanyStore) UpsertCompany(name, logo string) (id string, created bool, err error) {
	nkey := companyNKey(name)
	err = companies.withTransaction(func(txApp core.App) error {
		builder := txApp.NonconcurrentDB()
		existingID, found, lookupErr := findCompanyIDByNKey(builder, nkey)
		if lookupErr != nil {
			return lookupErr
		}
		now := pbNow()
		if found {
			id = existingID
			created = false
			values := dbx.Params{"name": name, "updated": now}
			if logo != "" {
				values["logo"] = logo
			}
			_, updateErr := builder.Update("companies", values, dbx.HashExp{"id": id}).Execute()
			return updateErr
		}
		id = core.GenerateDefaultRandomId()
		created = true
		_, insertErr := builder.Insert("companies", dbx.Params{
			"id":      id,
			"name":    name,
			"nkey":    nkey,
			"logo":    logo,
			"created": now,
			"updated": now,
		}).Execute()
		return insertErr
	})
	return id, created, err
}

func findCompanyIDByNKey(builder dbx.Builder, nkey string) (string, bool, error) {
	var id string
	err := builder.NewQuery(`SELECT id FROM companies WHERE nkey = {:nkey}`).
		Bind(dbx.Params{"nkey": nkey}).Row(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, true, nil
}

func (companies *CompanyStore) CreateCompanyWithScope(name, logo string, inputs []ScopeInput, reason string) (
	id string, added, skipped, invalid int, validationErrors []string, err error,
) {
	if err = ValidateCompanyScopeInputBounds(inputs); err != nil {
		return "", 0, 0, 0, nil, err
	}
	rules, invalid, validationErrors := parseScopeInputs(inputs)
	if err = validateParsedScopeBounds(rules); err != nil {
		return "", 0, 0, invalid, validationErrors, err
	}
	nkey := companyNKey(name)
	err = companies.withTransaction(func(txApp core.App) error {
		builder := txApp.NonconcurrentDB()
		if _, found, lookupErr := findCompanyIDByNKey(builder, nkey); lookupErr != nil {
			return lookupErr
		} else if found {
			return ErrCompanyNameConflict
		}
		id = core.GenerateDefaultRandomId()
		now := pbNow()
		if _, insertErr := builder.Insert("companies", dbx.Params{
			"id":      id,
			"name":    name,
			"nkey":    nkey,
			"logo":    logo,
			"created": now,
			"updated": now,
		}).Execute(); insertErr != nil {
			return insertErr
		}
		var needsAttribution bool
		added, skipped, needsAttribution, err = insertScopeRulesTx(builder, id, rules, reason)
		if err != nil {
			return err
		}
		if needsAttribution {
			warning, recomputeErr := recomputeAttributionTx(txApp)
			if recomputeErr != nil {
				return recomputeErr
			}
			logAttributionWarning(companies.store, warning)
		}
		return nil
	})
	return id, added, skipped, invalid, validationErrors, err
}

func (companies *CompanyStore) GetCompany(id string) (*Company, error) {
	return getCompanyByQuery(companies.store.NonconcurrentDB().NewQuery(`
SELECT id, name, nkey, COALESCE(logo, ''), created, updated
FROM companies WHERE id = {:id}`).Bind(dbx.Params{"id": id}))
}

func (companies *CompanyStore) GetCompanyByName(name string) (*Company, error) {
	nkey := companyNKey(name)
	return getCompanyByQuery(companies.store.NonconcurrentDB().NewQuery(`
SELECT id, name, nkey, COALESCE(logo, ''), created, updated
FROM companies WHERE nkey = {:nkey}`).Bind(dbx.Params{"nkey": nkey}))
}

func getCompanyByQuery(query *dbx.Query) (*Company, error) {
	company := &Company{}
	var logo string
	err := query.Row(&company.ID, &company.Name, &company.NKey, &logo, &company.CreatedAt, &company.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if logo != "" {
		company.Logo = &logo
	}
	return company, nil
}

func (companies *CompanyStore) UpsertByName(name string) (string, error) {
	id, _, err := companies.UpsertCompany(name, "")
	return id, err
}

func (companies *CompanyStore) DeleteCompany(id string) error {
	_, err := companies.DeleteCompanyWithAssets(id, false)
	return err
}

func (companies *CompanyStore) DeleteCompanyWithAssets(id string, deleteAssets bool) (assetsDeleted int64, err error) {
	err = companies.withTransaction(func(txApp core.App) error {
		if deleteAssets {
			rows, queryErr := txApp.NonconcurrentDB().NewQuery(
				`SELECT id FROM assets WHERE company_id = {:company}`,
			).Bind(dbx.Params{"company": id}).Rows()
			if queryErr != nil {
				return queryErr
			}
			var assetIDs []string
			for rows.Next() {
				var assetID string
				if scanErr := rows.Scan(&assetID); scanErr != nil {
					rows.Close()
					return scanErr
				}
				assetIDs = append(assetIDs, assetID)
			}
			if rowsErr := rows.Err(); rowsErr != nil {
				rows.Close()
				return rowsErr
			}
			rows.Close()
			for _, assetID := range assetIDs {
				deleted, deleteErr := deleteAssetByID(txApp, assetID)
				if deleteErr != nil {
					return deleteErr
				}
				if deleted {
					assetsDeleted++
				}
			}
		}
		record, findErr := txApp.FindRecordById("companies", id)
		if errors.Is(findErr, sql.ErrNoRows) {
			return ErrCompanyNotFound
		}
		if findErr != nil {
			return findErr
		}
		if deleteErr := txApp.Delete(record); deleteErr != nil {
			return deleteErr
		}
		warning, recomputeErr := recomputeAttributionTx(txApp)
		if recomputeErr != nil {
			return recomputeErr
		}
		logAttributionWarning(companies.store, warning)
		return nil
	})
	return assetsDeleted, err
}

func (companies *CompanyStore) ListCompanies() ([]*CompanyWithScope, error) {
	builder := companies.store.NonconcurrentDB()
	rows, err := builder.NewQuery(`
SELECT c.id, c.name, c.nkey, COALESCE(c.logo, ''), c.created, c.updated,
       (SELECT COUNT(*) FROM assets a WHERE a.company_id = c.id) AS asset_count
FROM companies c
ORDER BY c.name, c.id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var companiesList []*CompanyWithScope
	for rows.Next() {
		company := &CompanyWithScope{}
		var logo string
		if scanErr := rows.Scan(
			&company.ID, &company.Name, &company.NKey, &logo,
			&company.CreatedAt, &company.UpdatedAt, &company.AssetCount,
		); scanErr != nil {
			return nil, scanErr
		}
		if logo != "" {
			company.Logo = &logo
		}
		companiesList = append(companiesList, company)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, company := range companiesList {
		company.Scope, err = getScopeWithBuilder(builder, company.ID)
		if err != nil {
			return nil, err
		}
	}
	return companiesList, nil
}

func (companies *CompanyStore) GetScope(companyID string) ([]ScopeRule, error) {
	return getScopeWithBuilder(companies.store.NonconcurrentDB(), companyID)
}

func getScopeWithBuilder(builder dbx.Builder, companyID string) ([]ScopeRule, error) {
	rows, err := builder.NewQuery(`
SELECT id, company_id, kind, COALESCE(domain, ''), COALESCE(net, ''), COALESCE(value, ''),
       COALESCE(raw, ''), COALESCE(reason, '')
FROM company_scope
WHERE company_id = {:company}
ORDER BY rowid`).Bind(dbx.Params{"company": companyID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ScopeRule, 0)
	for rows.Next() {
		var rule ScopeRule
		if scanErr := rows.Scan(
			&rule.ID, &rule.CompanyID, &rule.Kind, &rule.Domain, &rule.Net,
			&rule.Value, &rule.Raw, &rule.Reason,
		); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (companies *CompanyStore) AddScope(companyID string, lines []string, reason string) (added, skipped, invalid int, errs []string) {
	inputs := make([]ScopeInput, 0, len(lines))
	for _, line := range lines {
		inputs = append(inputs, ScopeInput{Value: line})
	}
	return companies.AddScopeInputs(companyID, inputs, reason)
}

func (companies *CompanyStore) AddScopeInputs(companyID string, inputs []ScopeInput, reason string) (added, skipped, invalid int, errs []string) {
	added, skipped, invalid, validationErrors, err := companies.AddScopeInputsChecked(companyID, inputs, reason)
	if err != nil {
		validationErrors = append(validationErrors, err.Error())
	}
	return added, skipped, invalid, validationErrors
}

func (companies *CompanyStore) AddScopeInputsChecked(companyID string, inputs []ScopeInput, reason string) (
	added, skipped, invalid int, validationErrors []string, err error,
) {
	if err = ValidateCompanyScopeInputBounds(inputs); err != nil {
		return 0, 0, 0, nil, err
	}
	rules, invalid, validationErrors := parseScopeInputs(inputs)
	if err = validateParsedScopeBounds(rules); err != nil {
		return 0, 0, invalid, validationErrors, err
	}
	err = companies.withTransaction(func(txApp core.App) error {
		builder := txApp.NonconcurrentDB()
		if existsErr := ensureCompanyExists(builder, companyID); existsErr != nil {
			return existsErr
		}
		if len(rules) == 0 {
			return nil
		}
		var needsAttribution bool
		added, skipped, needsAttribution, err = insertScopeRulesTx(builder, companyID, rules, reason)
		if err != nil {
			return err
		}
		if needsAttribution {
			warning, recomputeErr := recomputeAttributionTx(txApp)
			if recomputeErr != nil {
				return fmt.Errorf("failed to recompute company attribution: %w", recomputeErr)
			}
			logAttributionWarning(companies.store, warning)
		}
		return nil
	})
	return added, skipped, invalid, validationErrors, err
}

func ensureCompanyExists(builder dbx.Builder, companyID string) error {
	var exists int
	if err := builder.NewQuery(`SELECT EXISTS(SELECT 1 FROM companies WHERE id = {:company})`).
		Bind(dbx.Params{"company": companyID}).Row(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return ErrCompanyNotFound
	}
	return nil
}

func insertScopeRulesTx(builder dbx.Builder, companyID string, rules []ParsedScope, reason string) (
	added, skipped int, needsAttribution bool, err error,
) {
	for _, rule := range rules {
		inserted, insertErr := insertScopeRuleTx(builder, companyID, rule, reason)
		if insertErr != nil {
			return 0, 0, false, insertErr
		}
		if !inserted {
			skipped++
			continue
		}
		added++
		needsAttribution = needsAttribution || rule.Kind != "keyword"
	}
	return added, skipped, needsAttribution, nil
}

func insertScopeRuleTx(builder dbx.Builder, companyID string, rule ParsedScope, reason string) (bool, error) {
	for _, value := range []string{rule.Domain, rule.Net, rule.Value, rule.Raw, reason} {
		if strings.ContainsRune(value, '\x00') {
			return false, errors.New("company scope value contains a NUL byte")
		}
	}
	id := core.GenerateDefaultRandomId()
	now := pbNow()
	params := dbx.Params{
		"id":      id,
		"company": companyID,
		"kind":    rule.Kind,
		"raw":     rule.Raw,
		"reason":  reason,
		"created": now,
	}
	var query string
	switch rule.Kind {
	case "domain":
		params["domain"] = rule.Domain
		query = `
INSERT INTO company_scope (id, company_id, kind, domain, net, value, raw, reason, approved_by_operator, ip_family, net_start, net_end, created)
VALUES ({:id}, {:company}, 'domain', {:domain}, '', '', {:raw}, {:reason}, 0, 0, '', '', {:created})
ON CONFLICT (company_id, domain) WHERE kind = 'domain' AND domain != '' DO NOTHING`
	case "ip", "cidr":
		prefix, err := netip.ParsePrefix(rule.Net)
		if err != nil {
			return false, fmt.Errorf("parse scope network %q: %w", rule.Net, err)
		}
		family, start, end, ok := prefixNetworkBounds(prefix)
		if !ok {
			return false, fmt.Errorf("invalid scope network %q", rule.Net)
		}
		params["net"] = rule.Net
		params["family"] = family
		params["start"] = start
		params["end"] = end
		query = `
INSERT INTO company_scope (id, company_id, kind, domain, net, value, raw, reason, approved_by_operator, ip_family, net_start, net_end, created)
VALUES ({:id}, {:company}, {:kind}, '', {:net}, '', {:raw}, {:reason}, 0, {:family}, {:start}, {:end}, {:created})
ON CONFLICT (company_id, net) WHERE kind IN ('ip', 'cidr') AND net != '' DO NOTHING`
	case "icp", "keyword":
		params["value"] = rule.Value
		query = `
INSERT INTO company_scope (id, company_id, kind, domain, net, value, raw, reason, approved_by_operator, ip_family, net_start, net_end, created)
VALUES ({:id}, {:company}, {:kind}, '', '', {:value}, {:raw}, {:reason}, 0, 0, '', '', {:created})
ON CONFLICT (company_id, kind, value) WHERE kind IN ('icp', 'keyword') AND value != '' DO NOTHING`
	default:
		return false, fmt.Errorf("unsupported company scope kind %q", rule.Kind)
	}
	result, err := builder.NewQuery(query).Bind(params).Execute()
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func (companies *CompanyStore) RecomputeAttribution() error {
	return companies.withTransaction(func(txApp core.App) error {
		warning, err := recomputeAttributionTx(txApp)
		if err != nil {
			return err
		}
		logAttributionWarning(companies.store, warning)
		return nil
	})
}

func recomputeAttributionTx(txApp core.App) (string, error) {
	builder := txApp.NonconcurrentDB()
	if _, err := builder.NewQuery(`
UPDATE assets
SET company_id = '', company_source = 'scope'
WHERE company_source = 'scope'`).Execute(); err != nil {
		return "", err
	}
	if _, err := builder.NewQuery(`
UPDATE assets
SET company_id = (
        SELECT cs.company_id
        FROM company_scope cs
        WHERE cs.kind = 'domain' AND cs.domain = assets.root_domain
        ORDER BY LENGTH(cs.domain) DESC, cs.company_id ASC
        LIMIT 1
    ),
    company_source = 'scope'
WHERE company_id = ''
  AND root_domain != ''
  AND type IN ('root_domain', 'subdomain', 'service', 'endpoint')
  AND EXISTS (
        SELECT 1 FROM company_scope cs
        WHERE cs.kind = 'domain' AND cs.domain = assets.root_domain
    )`).Execute(); err != nil {
		return "", err
	}
	if err := recomputeNetworkAttribution(builder); err != nil {
		return "", err
	}
	if err := recomputeICPAttribution(builder); err != nil {
		return "", err
	}
	return malformedIPAssetWarning(builder)
}

type networkAttributionMatch struct {
	companyID string
	bits      int
}

func recomputeNetworkAttribution(builder dbx.Builder) error {
	rows, err := builder.NewQuery(`
SELECT a.id, a.ip, cs.company_id, cs.net
FROM assets a
JOIN company_scope cs
  ON cs.kind IN ('ip', 'cidr')
 AND a.ip_family IN (4, 6)
 AND cs.ip_family = a.ip_family
 AND cs.net_start <= a.net_start
 AND cs.net_end >= a.net_end
WHERE a.company_id = ''
  AND a.type IN ('ip', 'subdomain', 'service', 'endpoint')
  AND a.ip != ''
ORDER BY a.id, cs.company_id`).Rows()
	if err != nil {
		return err
	}
	matches := map[string]networkAttributionMatch{}
	for rows.Next() {
		var assetID, ipValue, companyID, network string
		if scanErr := rows.Scan(&assetID, &ipValue, &companyID, &network); scanErr != nil {
			rows.Close()
			return scanErr
		}
		if companyID == "" {
			continue
		}
		address, parseErr := netip.ParseAddr(ipValue)
		if parseErr != nil {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(network)
		if parseErr != nil {
			continue
		}
		if !prefix.Contains(address) {
			continue
		}
		current, exists := matches[assetID]
		if !exists || prefix.Bits() > current.bits || (prefix.Bits() == current.bits && companyID < current.companyID) {
			matches[assetID] = networkAttributionMatch{companyID: companyID, bits: prefix.Bits()}
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		rows.Close()
		return rowsErr
	}
	rows.Close()
	for assetID, match := range matches {
		if _, err := builder.NewQuery(`
UPDATE assets SET company_id = {:company}, company_source = 'scope'
WHERE id = {:asset} AND company_id = ''`).Bind(dbx.Params{
			"company": match.companyID, "asset": assetID,
		}).Execute(); err != nil {
			return err
		}
	}
	return nil
}

func recomputeICPAttribution(builder dbx.Builder) error {
	scopeRows, err := builder.NewQuery(`
SELECT company_id, value FROM company_scope
WHERE kind = 'icp'
ORDER BY company_id ASC`).Rows()
	if err != nil {
		return err
	}
	companyByICP := map[string]string{}
	for scopeRows.Next() {
		var companyID, value string
		if scanErr := scopeRows.Scan(&companyID, &value); scanErr != nil {
			scopeRows.Close()
			return scanErr
		}
		normalized := NormalizeICP(value)
		if normalized == "" {
			continue
		}
		if _, exists := companyByICP[normalized]; !exists {
			companyByICP[normalized] = companyID
		}
	}
	if rowsErr := scopeRows.Err(); rowsErr != nil {
		scopeRows.Close()
		return rowsErr
	}
	scopeRows.Close()
	if len(companyByICP) == 0 {
		return nil
	}
	assetRows, err := builder.NewQuery(`
SELECT id, COALESCE(icp, ''), COALESCE(app_icp, '')
FROM assets
WHERE company_id = '' AND (icp != '' OR app_icp != '')
ORDER BY id`).Rows()
	if err != nil {
		return err
	}
	type icpMatch struct {
		assetID   string
		companyID string
	}
	var updates []icpMatch
	for assetRows.Next() {
		var assetID, icp, appICP string
		if scanErr := assetRows.Scan(&assetID, &icp, &appICP); scanErr != nil {
			assetRows.Close()
			return scanErr
		}
		companyID, matched := companyByICP[NormalizeICP(icp)]
		if !matched {
			companyID, matched = companyByICP[NormalizeICP(appICP)]
		}
		if matched {
			updates = append(updates, icpMatch{assetID: assetID, companyID: companyID})
		}
	}
	if rowsErr := assetRows.Err(); rowsErr != nil {
		assetRows.Close()
		return rowsErr
	}
	assetRows.Close()
	for _, update := range updates {
		if _, err := builder.NewQuery(`
UPDATE assets SET company_id = {:company}, company_source = 'scope'
WHERE id = {:asset} AND company_id = ''`).Bind(dbx.Params{
			"company": update.companyID, "asset": update.assetID,
		}).Execute(); err != nil {
			return err
		}
	}
	return nil
}

func logAttributionWarning(store *Store, warning string) {
	if warning != "" {
		store.logMessage("[assets] %s", warning)
	}
}

func (companies *CompanyStore) MalformedIPAssetWarning() (string, error) {
	return malformedIPAssetWarning(companies.store.NonconcurrentDB())
}

func malformedIPAssetWarning(builder dbx.Builder) (string, error) {
	rows, err := builder.NewQuery(`
SELECT id, COALESCE(ip, '')
FROM assets
WHERE ip != ''
  AND type IN ('ip', 'subdomain', 'service', 'endpoint')
ORDER BY id`).Rows()
	if err != nil {
		return "", err
	}
	defer rows.Close()
	total := 0
	samples := make([]string, 0, malformedIPAssetsSampled)
	for rows.Next() {
		var id, ipValue string
		if scanErr := rows.Scan(&id, &ipValue); scanErr != nil {
			return "", scanErr
		}
		if _, parseErr := netip.ParseAddr(ipValue); parseErr == nil {
			continue
		}
		total++
		if len(samples) < malformedIPAssetsSampled {
			samples = append(samples, fmt.Sprintf("#%s %s", id, ipValue))
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if total == 0 {
		return "", nil
	}
	warning := fmt.Sprintf(
		"%d assets have an ip field that is not a valid IP and were skipped for IP/CIDR scope matching (those assets will not be attributed to a company by a range rule): %s",
		total, strings.Join(samples, ", "),
	)
	if total > len(samples) {
		warning += fmt.Sprintf(" and %d in total", total)
	}
	return warning, nil
}

func (companies *CompanyStore) UpdateScope(companyID string, lines []string, reason string) (added, invalid int, errs []string) {
	inputs := make([]ScopeInput, 0, len(lines))
	for _, line := range lines {
		inputs = append(inputs, ScopeInput{Value: line})
	}
	return companies.UpdateScopeInputs(companyID, inputs, reason)
}

func (companies *CompanyStore) UpdateScopeInputs(companyID string, inputs []ScopeInput, reason string) (added, invalid int, errs []string) {
	added, invalid, validationErrors, err := companies.UpdateScopeInputsChecked(companyID, inputs, reason)
	if err != nil {
		validationErrors = append(validationErrors, err.Error())
	}
	return added, invalid, validationErrors
}

func (companies *CompanyStore) UpdateScopeInputsChecked(companyID string, inputs []ScopeInput, reason string) (
	added, invalid int, validationErrors []string, err error,
) {
	if err = ValidateCompanyScopeInputBounds(inputs); err != nil {
		return 0, 0, nil, err
	}
	rules, invalid, errs := parseScopeInputs(inputs)
	if invalid > 0 {
		return 0, invalid, errs, &CompanyScopeValidationError{Message: fmt.Sprintf(
			"the company scope contains %d invalid rules, so the existing scope was not overwritten", invalid,
		)}
	}
	if err = validateParsedScopeBounds(rules); err != nil {
		return 0, invalid, errs, err
	}
	err = companies.withTransaction(func(txApp core.App) error {
		builder := txApp.NonconcurrentDB()
		if existsErr := ensureCompanyExists(builder, companyID); existsErr != nil {
			return existsErr
		}
		if _, deleteErr := builder.NewQuery(
			`DELETE FROM company_scope WHERE company_id = {:company}`,
		).Bind(dbx.Params{"company": companyID}).Execute(); deleteErr != nil {
			return deleteErr
		}
		added, _, _, err = insertScopeRulesTx(builder, companyID, rules, reason)
		if err != nil {
			return err
		}
		warning, recomputeErr := recomputeAttributionTx(txApp)
		if recomputeErr != nil {
			return fmt.Errorf("failed to recompute company attribution: %w", recomputeErr)
		}
		logAttributionWarning(companies.store, warning)
		return nil
	})
	return added, invalid, errs, err
}

func (companies *CompanyStore) ResolveCompany(rootDomain, ipStr string) (*string, error) {
	return companies.ResolveCompanyWithICP(rootDomain, ipStr, "")
}

func (companies *CompanyStore) ResolveCompanyWithICP(rootDomain, ipStr, icp string) (*string, error) {
	return resolveCompanyWithICP(companies.store.NonconcurrentDB(), rootDomain, ipStr, icp)
}

func resolveCompanyWithICP(builder dbx.Builder, rootDomain, ipStr, icp string) (*string, error) {
	if rootDomain != "" {
		var companyID string
		err := builder.NewQuery(`
SELECT company_id FROM company_scope
WHERE kind = 'domain' AND domain = {:domain}
ORDER BY LENGTH(domain) DESC, company_id ASC
LIMIT 1`).Bind(dbx.Params{"domain": rootDomain}).Row(&companyID)
		if err == nil {
			return &companyID, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if ipStr != "" {
		address, parseErr := netip.ParseAddr(ipStr)
		if parseErr == nil {
			family, start, end, ok := addressNetworkBounds(address)
			if !ok {
				return nil, nil
			}
			rows, err := builder.NewQuery(`
SELECT company_id, net FROM company_scope
WHERE kind IN ('ip', 'cidr')
  AND ip_family = {:family}
  AND net_start <= {:start}
  AND net_end >= {:end}
ORDER BY company_id ASC`).Bind(dbx.Params{
				"family": family, "start": start, "end": end,
			}).Rows()
			if err != nil {
				return nil, err
			}
			bestCompanyID := ""
			bestBits := -1
			for rows.Next() {
				var companyID, network string
				if scanErr := rows.Scan(&companyID, &network); scanErr != nil {
					rows.Close()
					return nil, scanErr
				}
				prefix, parseErr := netip.ParsePrefix(network)
				if parseErr != nil || !prefix.Contains(address) {
					continue
				}
				if prefix.Bits() > bestBits || (prefix.Bits() == bestBits && (bestCompanyID == "" || companyID < bestCompanyID)) {
					bestBits = prefix.Bits()
					bestCompanyID = companyID
				}
			}
			if rowsErr := rows.Err(); rowsErr != nil {
				rows.Close()
				return nil, rowsErr
			}
			rows.Close()
			if bestCompanyID != "" {
				return &bestCompanyID, nil
			}
		}
	}
	if normalized := NormalizeICP(icp); normalized != "" {
		var companyID string
		err := builder.NewQuery(`
SELECT company_id FROM company_scope
WHERE kind = 'icp' AND value = {:value}
ORDER BY company_id ASC
LIMIT 1`).Bind(dbx.Params{"value": normalized}).Row(&companyID)
		if err == nil {
			return &companyID, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return nil, nil
}
