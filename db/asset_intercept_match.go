package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// multiLabelPublicSuffixes is a compact built-in heuristic used only to check
// whether a wildcard domain pattern targets a registrable domain. It avoids an
// external public-suffix dependency while rejecting patterns such as *.co.uk.
var multiLabelPublicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"gov.cn": true, "com.cn": true, "net.cn": true, "org.cn": true, "edu.cn": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true,
	"com.br": true, "net.br": true, "org.br": true, "gov.br": true,
	"com.sg": true, "com.hk": true, "com.tw": true, "co.kr": true, "co.in": true,
	"com.mx": true, "co.nz": true, "co.za": true, "com.tr": true, "com.ar": true,
}

// CanonicalizeAssetPattern validates and normalizes an asset rule pattern for
// the kinds with a strict syntax. Domain patterns reject single labels,
// wildcards on exact_domain, IP literals, and malformed labels.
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
			c := label[index]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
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

// The matching/enforcement layer for asset interception rules. asset_intercept.go only stores the
// rules; this matches a **target asset's** domain/IP/URL against the enabled rules. The agent tools
// (add_intent, insert_assets) call it before dispatching an intent / inserting assets, and refuse on a hit.

// AssetInterceptKindLabel returns a readable label for a kind, for the explanation message given to the agent.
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

// Reason returns a readable hit reason, of the form: matched asset interception rule [domain (fuzzy): .gov.cn] (note).
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("matched asset interception rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

// matchOne decides whether one enabled rule matches the given domain/IP/URL candidate, returning the value that matched.
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		normalized, err := CanonicalizeAssetPattern("exact_domain", p)
		if err != nil {
			normalized = strings.ToLower(p)
		}
		for _, d := range domains {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(d), "."), normalized) {
				return d, true
			}
		}
	case "domain_suffix":
		suffix, err := CanonicalizeAssetPattern("domain_suffix", p)
		if err != nil {
			return "", false
		}
		for _, d := range domains {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return d, true
			}
		}
	case "exact_ip":
		canonical, err := CanonicalizeAssetPattern("exact_ip", p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			if candidate, err := CanonicalizeAssetPattern("exact_ip", strings.TrimSpace(ip)); err == nil && candidate == canonical {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := strings.ToLower(p)
		for _, d := range domains {
			if d != "" && strings.Contains(strings.ToLower(d), lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		lp := strings.ToLower(strings.TrimSpace(p))
		for _, ip := range ips {
			if ip != "" && strings.Contains(strings.ToLower(strings.TrimSpace(ip)), lp) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(stripAddressZone(p))
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			cleaned := stripAddressZone(strings.TrimSpace(ip))
			if pip := net.ParseIP(cleaned); pip != nil && ipnet.Contains(pip) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules returns the first enabled rule matching the given domain/IP/URL candidates, plus the value that matched.
// Used by insert_assets to match the raw input (an assetInputItem not yet stored).
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates extracts the domain/IP/URL candidates of a stored asset for interception matching.
// A URL's host is split out and classified, so a service asset carrying only a URL can still be matched by domain/IP rules.
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel returns a short identifier for an asset, for the explanation message given to the agent.
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("asset#%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule reports whether a rule set contains any enabled rule.
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision is the "block first, then allow" gate's verdict on a set of candidates.
type AssetGateDecision struct {
	Allowed bool
	Reason  string // why it was refused (without the asset identifier); empty when Allowed=true
}

// EvaluateAssetGate runs the task-level gate decision:
//  1. Matching any enabled blockRule -> refuse (the interception reason).
//  2. Otherwise, if allowRules has enabled entries and none of them match -> refuse (out of the allowed scope).
//  3. Otherwise allow.
//
// When allowRules is empty or has no enabled entry, the allow gate does not apply (i.e. no allowlist
// is in force and everything passes), so "no allow rule configured" cannot block every asset.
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

// AssetInterceptHit describes an asset the gate refused (either a blocking hit or out of the allowed scope).
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // the readable reason
}

// Describe returns a readable explanation: the asset information plus the reason.
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules is a pass-through to the *DB method of the same name, so callers holding
// only an AssetStore (such as the agent tools) can read the rules as well.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept loads assets by id, runs the "block first, then allow" gate on each, and returns
// every asset that was refused. Blocking rules = global union the task's block rules; allow rules = the task's allow rules (this task only).
// It returns immediately when there are no ids. The global GetByIDs is used (not filtered by task scope) so interception cannot be weakened by the scope.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	// Neither blocking rules nor enabled allow rules -> no decision needed, everything passes.
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
