package db

import (
	"database/sql"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

var multiLabelPublicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"gov.cn": true, "com.cn": true, "net.cn": true, "org.cn": true, "edu.cn": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true,
	"com.br": true, "net.br": true, "org.br": true, "gov.br": true,
	"com.sg": true, "com.hk": true, "com.tw": true, "co.kr": true, "co.in": true,
	"com.mx": true, "co.nz": true, "co.za": true, "com.tr": true, "com.ar": true,
}

func parsePBTime(value string) time.Time {
	parsed, err := time.Parse(pbDateLayout, value)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

func CanonicalizeAssetPattern(kind, pattern string) (string, error) {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return "", fmt.Errorf("pattern must not be empty")
	}
	switch kind {
	case "exact_ip":
		return canonicalIPAddress(trimmed)
	case "fuzzy_ip":
		if canonical, err := canonicalIPAddress(trimmed); err == nil {
			return canonical, nil
		}
		return trimmed, nil
	case "exact_domain":
		return normalizeDomainPattern(trimmed, false)
	case "domain_suffix":
		return normalizeDomainPattern(trimmed, true)
	case "cidr":
		return canonicalCIDR(trimmed)
	case "exact_url", "fuzzy_domain", "fuzzy_url":
		return trimmed, nil
	default:
		return "", fmt.Errorf("kind is invalid: %s", kind)
	}
}

func canonicalIPAddress(value string) (string, error) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("not a valid IP address: %s", value)
	}
	return address.String(), nil
}

func canonicalCIDR(value string) (string, error) {
	cleaned := stripAddressZone(value)
	prefix, err := netip.ParsePrefix(cleaned)
	if err != nil {
		return "", fmt.Errorf("not a valid network range (such as 192.168.0.0/16): %s", value)
	}
	return prefix.Masked().String(), nil
}

func stripAddressZone(value string) string {
	percent := strings.IndexByte(value, '%')
	if percent < 0 {
		return value
	}
	slash := strings.IndexByte(value, '/')
	if slash > percent {
		return value[:percent] + value[slash:]
	}
	return value[:percent]
}

func normalizeDomainPattern(value string, allowSuffix bool) (string, error) {
	lowered := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	wildcard := false
	if strings.HasPrefix(lowered, "*.") {
		if !allowSuffix {
			return "", fmt.Errorf("wildcards are not allowed for exact_domain: %s", value)
		}
		wildcard = true
		lowered = strings.TrimPrefix(lowered, "*.")
	} else if allowSuffix && strings.HasPrefix(lowered, ".") {
		lowered = strings.TrimPrefix(lowered, ".")
	}
	if _, err := netip.ParseAddr(lowered); err == nil {
		return "", fmt.Errorf("domain patterns must not be IP literals: %s", value)
	}
	if err := validateDomainLabels(lowered); err != nil {
		return "", err
	}
	if wildcard && !isRegistrableDomain(lowered) {
		return "", fmt.Errorf("wildcard domain must be on a registrable domain, not a subdomain or public suffix: %s", value)
	}
	return lowered, nil
}

func validateDomainLabels(domain string) error {
	if domain == "" {
		return fmt.Errorf("domain pattern must not be empty")
	}
	if strings.ContainsAny(domain, "*?[]/: ") {
		return fmt.Errorf("domain pattern contains invalid characters: %s", domain)
	}
	if len(domain) > 253 {
		return fmt.Errorf("domain is too long: %s", domain)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain must have at least two labels: %s", domain)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("domain has an invalid label: %s", domain)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("domain labels must not start or end with a hyphen: %s", domain)
		}
		for index := 0; index < len(label); index++ {
			character := label[index]
			if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return fmt.Errorf("domain has an invalid character: %s", domain)
		}
	}
	return nil
}

func isRegistrableDomain(domain string) bool {
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	suffixLength := 1
	candidate := strings.Join(labels[len(labels)-2:], ".")
	if multiLabelPublicSuffixes[candidate] {
		suffixLength = 2
	}
	return len(labels) == suffixLength+1
}

func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "fuzzy_domain":
		return "domain (fuzzy)"
	case "domain_suffix":
		return "domain suffix"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	return kind
}

func (rule AssetInterceptRule) Reason() string {
	reason := fmt.Sprintf("matched asset interception rule [%s: %s]", AssetInterceptKindLabel(rule.Kind), rule.Pattern)
	if note := strings.TrimSpace(rule.Note); note != "" {
		reason += " (" + note + ")"
	}
	return reason
}

func matchOne(rule AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	pattern := strings.TrimSpace(rule.Pattern)
	if pattern == "" {
		return "", false
	}
	switch rule.Kind {
	case "exact_domain":
		normalized, err := CanonicalizeAssetPattern("exact_domain", pattern)
		if err != nil {
			normalized = strings.ToLower(pattern)
		}
		for _, domain := range domains {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(domain), "."), normalized) {
				return domain, true
			}
		}
	case "domain_suffix":
		suffix, err := CanonicalizeAssetPattern("domain_suffix", pattern)
		if err != nil {
			return "", false
		}
		for _, domain := range domains {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return domain, true
			}
		}
	case "exact_ip":
		canonical, err := CanonicalizeAssetPattern("exact_ip", pattern)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			if candidate, err := CanonicalizeAssetPattern("exact_ip", strings.TrimSpace(ip)); err == nil && candidate == canonical {
				return ip, true
			}
		}
	case "exact_url":
		for _, rawURL := range urls {
			if strings.TrimSpace(rawURL) == pattern {
				return rawURL, true
			}
		}
	case "fuzzy_domain":
		lowered := strings.ToLower(pattern)
		for _, domain := range domains {
			if domain != "" && strings.Contains(strings.ToLower(domain), lowered) {
				return domain, true
			}
		}
	case "fuzzy_ip":
		lowered := strings.ToLower(strings.TrimSpace(pattern))
		for _, ip := range ips {
			if ip != "" && strings.Contains(strings.ToLower(strings.TrimSpace(ip)), lowered) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lowered := strings.ToLower(pattern)
		for _, rawURL := range urls {
			if rawURL != "" && strings.Contains(strings.ToLower(rawURL), lowered) {
				return rawURL, true
			}
		}
	case "cidr":
		prefix, err := netip.ParsePrefix(stripAddressZone(pattern))
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			cleaned := stripAddressZone(strings.TrimSpace(ip))
			address, parseErr := netip.ParseAddr(cleaned)
			if parseErr == nil && prefix.Contains(address) {
				return ip, true
			}
		}
	}
	return "", false
}

func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if value, ok := matchOne(rule, domains, ips, urls); ok {
			return rule, value, true
		}
	}
	return AssetInterceptRule{}, "", false
}

func (asset *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(target *[]string, value string) {
		if value = strings.TrimSpace(value); value != "" {
			*target = append(*target, value)
		}
	}
	add(&domains, asset.Domain)
	add(&domains, asset.RootDomain)
	for _, domain := range asset.BoundDomains {
		add(&domains, domain)
	}
	add(&ips, asset.IP)
	add(&urls, asset.URL)
	if asset.URL != "" {
		if parsed, err := url.Parse(asset.URL); err == nil {
			if host := parsed.Hostname(); host != "" {
				if _, err := netip.ParseAddr(host); err == nil {
					add(&ips, host)
				} else {
					add(&domains, host)
				}
			}
		}
	}
	return domains, ips, urls
}

func (asset *Asset) InterceptLabel() string {
	var target string
	switch {
	case asset.Domain != "":
		target = asset.Domain
	case asset.URL != "":
		target = asset.URL
	case asset.IP != "":
		target = asset.IP
	default:
		target = fmt.Sprintf("#%s", asset.ID)
	}
	return fmt.Sprintf("asset#%s[%s] %s", asset.ID, asset.Type, target)
}

func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, rule := range rules {
		if rule.Enabled {
			return true
		}
	}
	return false
}

func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "outside the task's allowed (allowlist) scope, testing is not permitted"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

func (hit AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s -> %s", hit.Asset.InterceptLabel(), hit.Reason)
}

func (store *Store) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, enabled, kind, pattern, note, builtin, created, updated
FROM asset_intercept_rules
ORDER BY builtin DESC, created DESC, rowid DESC`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		rule, scanErr := scanAssetInterceptRule(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func scanAssetInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	rule := AssetInterceptRule{}
	var enabled, builtin int
	var created, updated string
	if err := row.Scan(
		&rule.ID, &enabled, &rule.Kind, &rule.Pattern, &rule.Note,
		&builtin, &created, &updated,
	); err != nil {
		return rule, err
	}
	rule.Enabled = enabled != 0
	rule.Builtin = builtin != 0
	rule.CreatedAt = parsePBTime(created)
	rule.UpdatedAt = parsePBTime(updated)
	return rule, nil
}

func (store *Store) CreateAssetInterceptRule(kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	canonical, err := CanonicalizeAssetPattern(kind, pattern)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	id := core.GenerateDefaultRandomId()
	now := pbNow()
	_, err = store.NonconcurrentDB().Insert("asset_intercept_rules", dbx.Params{
		"id":      id,
		"enabled": boolInt(enabled),
		"kind":    kind,
		"pattern": canonical,
		"note":    note,
		"builtin": 0,
		"created": now,
		"updated": now,
	}).Execute()
	if err != nil {
		return AssetInterceptRule{}, err
	}
	return store.getAssetInterceptRuleByID(id)
}

func (store *Store) UpdateAssetInterceptRule(id, kind, pattern, note string, enabled bool) (AssetInterceptRule, error) {
	canonical, err := CanonicalizeAssetPattern(kind, pattern)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	result, err := store.NonconcurrentDB().Update("asset_intercept_rules", dbx.Params{
		"enabled": boolInt(enabled),
		"kind":    kind,
		"pattern": canonical,
		"note":    note,
		"updated": pbNow(),
	}, dbx.HashExp{"id": id}).Execute()
	if err != nil {
		return AssetInterceptRule{}, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return AssetInterceptRule{}, err
	}
	if affected == 0 {
		return AssetInterceptRule{}, sql.ErrNoRows
	}
	return store.getAssetInterceptRuleByID(id)
}

func (store *Store) getAssetInterceptRuleByID(id string) (AssetInterceptRule, error) {
	row := store.NonconcurrentDB().NewQuery(`
SELECT id, enabled, kind, pattern, note, builtin, created, updated
FROM asset_intercept_rules WHERE id = {:id}`).Bind(dbx.Params{"id": id})
	rule := AssetInterceptRule{}
	var enabled, builtin int
	var created, updated string
	err := row.Row(&rule.ID, &enabled, &rule.Kind, &rule.Pattern, &rule.Note, &builtin, &created, &updated)
	if err != nil {
		return AssetInterceptRule{}, err
	}
	rule.Enabled = enabled != 0
	rule.Builtin = builtin != 0
	rule.CreatedAt = parsePBTime(created)
	rule.UpdatedAt = parsePBTime(updated)
	return rule, nil
}

func (store *Store) DeleteAssetInterceptRule(id string) error {
	_, err := store.NonconcurrentDB().NewQuery(
		`DELETE FROM asset_intercept_rules WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Execute()
	return err
}

func (store *Store) ToggleAssetInterceptRule(id string, enabled bool) error {
	_, err := store.NonconcurrentDB().NewQuery(
		`UPDATE asset_intercept_rules SET enabled = {:enabled}, updated = {:updated} WHERE id = {:id}`,
	).Bind(dbx.Params{
		"enabled": boolInt(enabled),
		"updated": pbNow(),
		"id":      id,
	}).Execute()
	return err
}

func (assets *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return assets.store.ListAssetInterceptRules()
}

func (assets *AssetStore) ListTaskInterceptRules(taskID string) ([]AssetInterceptRule, error) {
	if taskID == "" {
		return nil, nil
	}
	rows, err := assets.builder().NewQuery(`
SELECT id, enabled, action, kind, pattern, note, created, updated
FROM task_intercept_rules
WHERE task_id = {:task}
ORDER BY action, rowid`).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		rule := AssetInterceptRule{}
		var enabled int
		var created, updated string
		if scanErr := rows.Scan(
			&rule.ID, &enabled, &rule.Action, &rule.Kind, &rule.Pattern,
			&rule.Note, &created, &updated,
		); scanErr != nil {
			return nil, scanErr
		}
		rule.Enabled = enabled != 0
		rule.CreatedAt = parsePBTime(created)
		rule.UpdatedAt = parsePBTime(updated)
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (assets *AssetStore) TaskInterceptRulesSplit(taskID string) (block, allow []AssetInterceptRule, err error) {
	rules, err := assets.ListTaskInterceptRules(taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, rule := range rules {
		if rule.Action == "allow" {
			allow = append(allow, rule)
		} else {
			block = append(block, rule)
		}
	}
	return block, allow, nil
}

func (assets *AssetStore) CheckAssetsIntercept(taskID string, ids []string) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := assets.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID != "" {
		taskBlock, taskAllow, splitErr := assets.TaskInterceptRulesSplit(taskID)
		if splitErr != nil {
			return nil, splitErr
		}
		blockRules = append(blockRules, taskBlock...)
		allowRules = taskAllow
	}
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	found, err := assets.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, asset := range found {
		domains, ips, urls := asset.interceptCandidates()
		if decision := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !decision.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: asset, Reason: decision.Reason})
		}
	}
	return hits, nil
}
