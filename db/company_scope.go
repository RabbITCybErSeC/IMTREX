package db

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"ganigeorgiev.com/pocketbase/dbx"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	ipFamilyNone = 0
	ipFamily4    = 4
	ipFamily6    = 6

	icpFilingMarker = "\u5907\u6848"
	fullWidthDot    = "\uFF0E"
	ideographicDot  = "\u3002"
)

func NormalizeICP(value string) string {
	return strings.ToLower(strings.Map(func(character rune) rune {
		if unicode.IsSpace(character) {
			return -1
		}
		return character
	}, strings.TrimSpace(value)))
}

func normalizeKeyword(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(value), " "))
}

func looksLikeIPAddress(value string) bool {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "://") || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.Count(value, ":") >= 2 {
		parts := strings.Split(value, ":")
		validSegments := 0
		for _, part := range parts {
			if part == "" {
				if validSegments > 0 || strings.HasPrefix(value, "::") {
					return true
				}
				continue
			}
			if len(part) > 4 {
				return false
			}
			for _, character := range part {
				if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') || (character >= 'A' && character <= 'F')) {
					return false
				}
			}
			validSegments++
			if validSegments >= 2 {
				return true
			}
		}
		return false
	}
	if !strings.Contains(value, ".") {
		return false
	}
	for _, character := range value {
		if character != '.' && (character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func ParseScopeInput(input ScopeInput) (ParsedScope, error) {
	kind := strings.ToLower(strings.TrimSpace(input.Kind))
	raw := strings.TrimSpace(input.Value)
	if kind == "" {
		return ParseAutoScopeLine(raw)
	}
	switch kind {
	case "domain", "ip", "cidr":
		rule, err := ParseScopeLine(raw)
		if err != nil {
			return rule, err
		}
		if rule.Kind != kind {
			if kind == "cidr" && rule.Kind == "ip" && strings.Contains(raw, "/") {
				canonicalKind, _, canonicalErr := canonicalScopeNetwork(raw)
				if canonicalErr == nil && canonicalKind == "ip" {
					return rule, nil
				}
			}
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("%q is not a valid %s scope", raw, kind)
		}
		return rule, nil
	case "icp":
		value := NormalizeICP(raw)
		if value == "" {
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("the ICP number must not be empty")
		}
		return ParsedScope{Kind: kind, Value: value, Raw: raw}, nil
	case "keyword":
		value := normalizeKeyword(raw)
		if value == "" {
			return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("the company keyword must not be empty")
		}
		return ParsedScope{Kind: kind, Value: value, Raw: raw}, nil
	default:
		return ParsedScope{Kind: kind, Raw: raw}, fmt.Errorf("unsupported scope type: %s", kind)
	}
}

func ParseAutoScopeLine(line string) (ParsedScope, error) {
	raw := strings.TrimSpace(line)
	if raw == "" {
		return ParsedScope{}, fmt.Errorf("empty line")
	}

	if _, _, err := net.ParseCIDR(raw); err == nil {
		return ParseScopeLine(raw)
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ParseScopeLine(raw)
	}
	if slash := strings.LastIndexByte(raw, '/'); slash > 0 {
		address := strings.TrimSpace(raw[:slash])
		if net.ParseIP(address) != nil || looksLikeIPAddress(address) {
			return ParsedScope{Raw: raw}, fmt.Errorf("invalid CIDR: %s", raw)
		}
	}

	if looksLikeIPAddress(raw) {
		return ParsedScope{Raw: raw}, fmt.Errorf("invalid IP: %s", raw)
	}

	looksLikeDomain := strings.Contains(raw, "://") ||
		(strings.Contains(raw, ".") && strings.IndexFunc(raw, unicode.IsSpace) < 0)
	if looksLikeDomain {
		return ParseScopeLine(raw)
	}
	lower := strings.ToLower(raw)
	if !strings.ContainsAny(raw, "."+fullWidthDot+ideographicDot) &&
		(strings.Contains(lower, "icp") || strings.Contains(raw, icpFilingMarker)) {
		return ParseScopeInput(ScopeInput{Kind: "icp", Value: raw})
	}
	return ParseScopeInput(ScopeInput{Kind: "keyword", Value: raw})
}

func scopeHostname(raw string) (string, error) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		return "", fmt.Errorf("the host name is empty")
	}
	if strings.HasPrefix(candidate, "//") {
		candidate = "http:" + candidate
	} else if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Host == "" {
		if err == nil {
			err = fmt.Errorf("the host name is missing")
		}
		return "", err
	}
	host := strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("the host name is empty")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	host, err = idna.Lookup.ToASCII(host)
	if err != nil {
		return "", err
	}
	host = strings.ToLower(host)
	if len(host) > 253 {
		return "", fmt.Errorf("the domain exceeds 253 characters")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("a domain needs at least two labels")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label")
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-') {
				return "", fmt.Errorf("the domain contains invalid characters")
			}
		}
	}
	return host, nil
}

func canonicalScopeNetwork(value string) (kind string, network string, err error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", "", fmt.Errorf("invalid ip/cidr: %s", value)
	}
	if strings.Contains(trimmed, "/") {
		prefix, parseErr := netip.ParsePrefix(trimmed)
		if parseErr != nil {
			return "", "", fmt.Errorf("invalid ip/cidr: %s", value)
		}
		address := prefix.Addr()
		if prefix.Bits() == address.BitLen() {
			if address.Is4In6() {
				address = address.Unmap()
			}
			if address.Is4() {
				return "ip", address.String() + "/32", nil
			}
			return "ip", address.String() + "/128", nil
		}
		return "cidr", prefix.Masked().String(), nil
	}
	address, parseErr := netip.ParseAddr(stripHostPort(trimmed))
	if parseErr != nil {
		return "", "", fmt.Errorf("invalid ip/cidr: %s", value)
	}
	if address.Is4In6() {
		address = address.Unmap()
	}
	if address.Is4() {
		return "ip", address.String() + "/32", nil
	}
	return "ip", address.String() + "/128", nil
}

func ParseScopeLine(line string) (ParsedScope, error) {
	raw := strings.TrimSpace(line)
	result := ParsedScope{Raw: raw}
	if raw == "" {
		return result, fmt.Errorf("empty line")
	}
	if _, ipnet, err := net.ParseCIDR(raw); err == nil {
		ones, bits := ipnet.Mask.Size()
		if bits == 32 && ones < 16 {
			return result, fmt.Errorf("the range is too wide (IPv4 needs >= /16): %s", raw)
		}
		if bits == 128 && ones < 32 {
			return result, fmt.Errorf("the range is too wide (IPv6 needs >= /32): %s", raw)
		}
		kind, network, canonErr := canonicalScopeNetwork(raw)
		if canonErr != nil {
			return result, canonErr
		}
		result.Kind, result.Net = kind, network
		return result, nil
	}
	if slash := strings.LastIndexByte(raw, '/'); slash > 0 && !strings.Contains(raw, "://") {
		address := strings.TrimSpace(raw[:slash])
		if net.ParseIP(address) != nil {
			if _, _, canonicalErr := canonicalScopeNetwork(raw); canonicalErr != nil {
				return result, fmt.Errorf("invalid CIDR: %s", raw)
			}
		}
	}
	if ip := net.ParseIP(raw); ip != nil {
		result.Kind = "ip"
		if ip.To4() != nil {
			result.Net = ip.String() + "/32"
		} else {
			result.Net = ip.String() + "/128"
		}
		return result, nil
	}
	host, err := scopeHostname(raw)
	if err != nil {
		return result, fmt.Errorf("not recognizable as a valid domain/IP/CIDR: %s", raw)
	}
	if ip := net.ParseIP(host); ip != nil {
		result.Kind = "ip"
		if ip.To4() != nil {
			result.Net = ip.String() + "/32"
		} else {
			result.Net = ip.String() + "/128"
		}
		return result, nil
	}
	if looksLikeIPAddress(host) {
		return result, fmt.Errorf("invalid IP: %s", raw)
	}
	if strings.Contains(raw, "-") && strings.Count(raw, ".") >= 6 {
		return result, fmt.Errorf("express an IP range as a CIDR (e.g. 1.2.3.0/24): %s", raw)
	}
	domain := DomainKey(host)
	if suffix, icann := publicsuffix.PublicSuffix(domain); icann && suffix == domain {
		return result, fmt.Errorf("a bare TLD cannot be used as a scope: %s", raw)
	}
	result.Kind, result.Domain = "domain", domain
	return result, nil
}

func (companies *CompanyStore) ApproveCompanyScopeInputs(companyID string, inputs []ScopeInput) error {
	builder := companies.store.NonconcurrentDB()
	for _, input := range inputs {
		rule, err := ParseScopeInput(input)
		if err != nil {
			continue
		}
		var query *dbx.Query
		switch rule.Kind {
		case "domain":
			query = builder.NewQuery(`UPDATE company_scope SET approved_by_operator = 1
WHERE company_id = {:company} AND kind = 'domain' AND domain = {:domain}`).Bind(dbx.Params{
				"company": companyID, "domain": rule.Domain,
			})
		case "ip", "cidr":
			query = builder.NewQuery(`UPDATE company_scope SET approved_by_operator = 1
WHERE company_id = {:company} AND kind IN ('ip', 'cidr') AND net = {:net}`).Bind(dbx.Params{
				"company": companyID, "net": rule.Net,
			})
		case "icp", "keyword":
			query = builder.NewQuery(`UPDATE company_scope SET approved_by_operator = 1
WHERE company_id = {:company} AND kind = {:kind} AND value = {:value}`).Bind(dbx.Params{
				"company": companyID, "kind": rule.Kind, "value": rule.Value,
			})
		default:
			continue
		}
		if _, err := query.Execute(); err != nil {
			return err
		}
	}
	return nil
}

func (companies *CompanyStore) ApproveAllCompanyScope(companyID string) error {
	_, err := companies.store.NonconcurrentDB().NewQuery(
		`UPDATE company_scope SET approved_by_operator = 1 WHERE company_id = {:company}`,
	).Bind(dbx.Params{"company": companyID}).Execute()
	return err
}

func prefixNetworkBounds(prefix netip.Prefix) (family int, start string, end string, ok bool) {
	if !prefix.IsValid() {
		return ipFamilyNone, "", "", false
	}
	masked := prefix.Masked()
	address := masked.Addr()
	var startBytes [16]byte
	offset := 0
	totalBits := 128
	if address.Is4() {
		family = ipFamily4
		offset = 12
		totalBits = 32
		encoded := address.As4()
		copy(startBytes[offset:], encoded[:])
	} else {
		family = ipFamily6
		startBytes = address.As16()
	}
	endBytes := startBytes
	for bit := prefix.Bits(); bit < totalBits; bit++ {
		index := offset + bit/8
		endBytes[index] |= 1 << (7 - uint(bit%8))
	}
	return family, hex.EncodeToString(startBytes[:]), hex.EncodeToString(endBytes[:]), true
}

func addressNetworkBounds(address netip.Addr) (family int, start string, end string, ok bool) {
	if !address.IsValid() {
		return ipFamilyNone, "", "", false
	}
	if address.Is4In6() {
		address = address.Unmap()
	}
	bits := address.BitLen()
	prefix := netip.PrefixFrom(address, bits)
	return prefixNetworkBounds(prefix)
}

func assetNetworkBounds(ip, domain string) (family int, start string, end string) {
	if ip != "" {
		address, err := netip.ParseAddr(ip)
		if err != nil {
			return ipFamilyNone, "", ""
		}
		family, start, end, _ = addressNetworkBounds(address)
		return family, start, end
	}
	if domain != "" {
		if address, err := netip.ParseAddr(domain); err == nil {
			family, start, end, _ = addressNetworkBounds(address)
			return family, start, end
		}
	}
	return ipFamilyNone, "", ""
}
