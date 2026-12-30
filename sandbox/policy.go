package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	MaxScopeEntries   = 8192
	MaxScopeBytes     = 120 * 1024
	resolutionTimeout = 5 * time.Second
)

var defaultDialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}

// Compile validates every scope entry once and builds the matching rules.
func (policy *EgressPolicy) Compile() error {
	if policy == nil {
		return errors.New("egress policy is nil")
	}
	policy.mutex.Lock()
	defer policy.mutex.Unlock()
	if policy.compiled {
		return policy.compileError
	}
	policy.compileError = policy.compileLocked()
	policy.compiled = true
	return policy.compileError
}

func (policy *EgressPolicy) compileLocked() error {
	entryCount := len(policy.Domains) + len(policy.Networks) + len(policy.NeverCIDRs)
	if entryCount > MaxScopeEntries {
		return fmt.Errorf("scope has %d entries, limit is %d", entryCount, MaxScopeEntries)
	}
	totalBytes := 0
	for _, entry := range policy.Domains {
		totalBytes += len(entry)
	}
	for _, entry := range policy.Networks {
		totalBytes += len(entry)
	}
	for _, entry := range policy.NeverCIDRs {
		totalBytes += len(entry)
	}
	if totalBytes > MaxScopeBytes {
		return fmt.Errorf("scope is %d bytes, limit is %d", totalBytes, MaxScopeBytes)
	}
	domains := make([]string, 0, len(policy.Domains))
	for _, raw := range policy.Domains {
		domain, err := canonicalDomain(raw)
		if err != nil {
			return fmt.Errorf("invalid scope domain %q: %w", raw, err)
		}
		domains = append(domains, domain)
	}
	networks := make([]netip.Prefix, 0, len(policy.Networks))
	for _, raw := range policy.Networks {
		prefix, err := parseNetworkPrefix(raw)
		if err != nil {
			return fmt.Errorf("invalid scope network %q: %w", raw, err)
		}
		networks = append(networks, prefix)
	}
	neverRules, err := parseNeverPrefixes(policy.NeverCIDRs)
	if err != nil {
		return fmt.Errorf("invalid never CIDR: %w", err)
	}
	resolver := policy.Resolver
	if resolver == nil {
		resolver = buildResolver(policy.DNSResolver)
	}
	policy.domainSuffixes = domains
	policy.networkRules = networks
	policy.neverRules = neverRules
	policy.resolver = resolver
	return nil
}

func buildResolver(server string) IPResolver {
	server = strings.TrimSpace(server)
	if server == "" {
		return net.DefaultResolver
	}
	address := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		address = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
	}
}

// ParseScopeEntries validates newline-style scope entries one by one. Commas
// are never treated as separators; an entry containing one is malformed.
func ParseScopeEntries(entries []string) (domains []string, networks []string, err error) {
	if len(entries) > MaxScopeEntries {
		return nil, nil, fmt.Errorf("scope has %d entries, limit is %d", len(entries), MaxScopeEntries)
	}
	totalBytes := 0
	for _, entry := range entries {
		totalBytes += len(entry)
	}
	if totalBytes > MaxScopeBytes {
		return nil, nil, fmt.Errorf("scope is %d bytes, limit is %d", totalBytes, MaxScopeBytes)
	}
	domains = []string{}
	networks = []string{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return nil, nil, errors.New("empty scope entry")
		}
		if strings.ContainsAny(entry, ",\r\n\x00") {
			return nil, nil, fmt.Errorf("malformed scope entry %q", raw)
		}
		kind := ""
		value := entry
		if prefix, rest, found := strings.Cut(entry, ":"); found && isScopeKind(prefix) {
			kind = prefix
			value = strings.TrimSpace(rest)
			if value == "" {
				return nil, nil, fmt.Errorf("scope entry %q has no value", raw)
			}
		}
		switch kind {
		case "domain", "root_domain", "subdomain":
			domain, domainErr := canonicalDomain(value)
			if domainErr != nil {
				return nil, nil, fmt.Errorf("invalid scope entry %q: %w", raw, domainErr)
			}
			domains = append(domains, domain)
		case "ip", "cidr":
			prefix, prefixErr := parseNetworkPrefix(value)
			if prefixErr != nil {
				return nil, nil, fmt.Errorf("invalid scope entry %q: %w", raw, prefixErr)
			}
			networks = append(networks, prefix.String())
		default:
			if strings.Contains(value, "/") {
				prefix, prefixErr := parseNetworkPrefix(value)
				if prefixErr != nil {
					return nil, nil, fmt.Errorf("invalid scope entry %q: %w", raw, prefixErr)
				}
				networks = append(networks, prefix.String())
				continue
			}
			if _, addressErr := netip.ParseAddr(value); addressErr == nil {
				prefix, prefixErr := parseNetworkPrefix(value)
				if prefixErr != nil {
					return nil, nil, fmt.Errorf("invalid scope entry %q: %w", raw, prefixErr)
				}
				networks = append(networks, prefix.String())
				continue
			}
			domain, domainErr := canonicalDomain(value)
			if domainErr != nil {
				return nil, nil, fmt.Errorf("invalid scope entry %q: %w", raw, domainErr)
			}
			domains = append(domains, domain)
		}
	}
	return domains, networks, nil
}

func isScopeKind(kind string) bool {
	switch kind {
	case "domain", "root_domain", "subdomain", "ip", "cidr":
		return true
	default:
		return false
	}
}

// CheckTarget is the main policy entry point for one host/port destination.
func (policy *EgressPolicy) CheckTarget(ctx context.Context, host string, port int, protocol string) (EgressDecision, []netip.Addr) {
	decision := newDecision(host, port, protocol)
	if err := policy.Compile(); err != nil {
		decision.Reason = ReasonInvalidScope
		return decision, nil
	}
	if port < 1 || port > 65535 {
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	trimmedHost := strings.TrimSpace(host)
	if trimmedHost == "" {
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	if address, ok := parseLiteralAddress(trimmedHost); ok {
		decision.Host = trimmedHost
		return policy.checkLiteralAddress(decision, address)
	}
	normalizedHost, err := normalizeTargetHost(trimmedHost)
	if err != nil {
		decision.Host = trimmedHost
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	return policy.ResolveAndCheck(ctx, normalizedHost, port, protocol)
}

// ResolveAndCheck resolves an approved hostname and requires every A/AAAA
// answer to pass policy before any verified IP can be dialed.
func (policy *EgressPolicy) ResolveAndCheck(ctx context.Context, host string, port int, protocol string) (EgressDecision, []netip.Addr) {
	decision := newDecision(host, port, protocol)
	if err := policy.Compile(); err != nil {
		decision.Reason = ReasonInvalidScope
		return decision, nil
	}
	if port < 1 || port > 65535 {
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	trimmedHost := strings.TrimSpace(host)
	if trimmedHost == "" {
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	if address, ok := parseLiteralAddress(trimmedHost); ok {
		decision.Host = trimmedHost
		return policy.checkLiteralAddress(decision, address)
	}
	normalizedHost, err := normalizeTargetHost(trimmedHost)
	if err != nil {
		decision.Host = trimmedHost
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	decision.Host = normalizedHost
	if !matchesAllowedDomain(normalizedHost, policy.domainSuffixes) {
		decision.Reason = ReasonNotApproved
		return decision, nil
	}
	lookupContext, cancel := context.WithTimeout(ctx, resolutionTimeout)
	defer cancel()
	addresses, err := policy.resolver.LookupIPAddr(lookupContext, normalizedHost)
	if err != nil || len(addresses) == 0 {
		decision.Decision = DecisionResolveFailed
		decision.Reason = ReasonResolveFailed
		return decision, nil
	}
	resolved := make([]netip.Addr, 0, len(addresses))
	seen := make(map[netip.Addr]bool, len(addresses))
	for _, answer := range addresses {
		if answer.IP == nil {
			continue
		}
		address, ok := netip.AddrFromSlice(answer.IP)
		if !ok {
			continue
		}
		address = address.Unmap()
		if address.Zone() != "" || seen[address] {
			continue
		}
		seen[address] = true
		resolved = append(resolved, address)
	}
	if len(resolved) == 0 {
		decision.Decision = DecisionResolveFailed
		decision.Reason = ReasonResolveFailed
		return decision, nil
	}
	decision.ResolvedIP = joinAddresses(resolved)
	for _, address := range resolved {
		if IsNeverAddress(address, policy.neverRules) {
			decision.Decision = DecisionDeny
			decision.Reason = ReasonNeverListed
			return decision, nil
		}
		if isPrivateAddress(address) && !policy.networkCovers(address) {
			decision.Decision = DecisionDeny
			decision.Reason = ReasonPrivateNotApproved
			return decision, nil
		}
	}
	decision.Decision = DecisionAllow
	decision.Reason = ReasonAllowed
	return decision, resolved
}

func (policy *EgressPolicy) checkLiteralAddress(decision EgressDecision, address netip.Addr) (EgressDecision, []netip.Addr) {
	address = address.Unmap()
	decision.ResolvedIP = address.String()
	if IsNeverAddress(address, policy.neverRules) {
		decision.Reason = ReasonNeverListed
		return decision, nil
	}
	covered := policy.networkCovers(address)
	if isPrivateAddress(address) && !covered {
		decision.Reason = ReasonPrivateNotApproved
		return decision, nil
	}
	if !covered {
		decision.Reason = ReasonNotApproved
		return decision, nil
	}
	decision.Decision = DecisionAllow
	decision.Reason = ReasonAllowed
	return decision, []netip.Addr{address}
}

// CheckURL validates an http(s) URL and checks its host and port.
func (policy *EgressPolicy) CheckURL(ctx context.Context, rawURL, protocol string) (EgressDecision, []netip.Addr) {
	trimmed := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
		decision := newDecision(trimmed, 0, protocol)
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		decision := newDecision(parsed.Hostname(), 0, protocol)
		decision.Reason = ReasonInvalidTarget
		return decision, nil
	}
	port := 0
	if portText := parsed.Port(); portText != "" {
		value, convErr := strconv.Atoi(portText)
		if convErr != nil || value < 1 || value > 65535 {
			decision := newDecision(parsed.Hostname(), 0, protocol)
			decision.Reason = ReasonInvalidTarget
			return decision, nil
		}
		port = value
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	if protocol == "" {
		protocol = scheme
	}
	return policy.CheckTarget(ctx, parsed.Hostname(), port, protocol)
}

func (policy *EgressPolicy) networkCovers(address netip.Addr) bool {
	address = address.Unmap()
	for _, prefix := range policy.networkRules {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func newDecision(host string, port int, protocol string) EgressDecision {
	return EgressDecision{Timestamp: time.Now().UTC(), Host: host, Port: port, Protocol: protocol, Decision: DecisionDeny}
}

func parseLiteralAddress(host string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(host)
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if strings.Contains(trimmed, "%") {
		return netip.Addr{}, false
	}
	address, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return address.Unmap(), true
}

func normalizeTargetHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("empty host")
	}
	if strings.ContainsAny(host, "* ,\t\r\n%/@:\\") {
		return "", fmt.Errorf("invalid host %q", host)
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid host %q", host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errors.New("unexpected IP literal")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid host label in %q", host)
		}
		for _, character := range label {
			valid := (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' || character == '_'
			if !valid {
				return "", fmt.Errorf("invalid host character in %q", host)
			}
		}
	}
	return host, nil
}

func canonicalDomain(raw string) (string, error) {
	domain := strings.TrimSpace(raw)
	if domain == "" {
		return "", errors.New("empty domain")
	}
	if strings.ContainsAny(domain, " ,\t\r\n%/@:\\") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	domain = strings.ToLower(domain)
	if strings.HasPrefix(domain, "*.") {
		domain = domain[2:]
	}
	if strings.HasPrefix(domain, ".") {
		domain = domain[1:]
	}
	if domain == "" || strings.Contains(domain, "*") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", fmt.Errorf("domain entry %q is an IP address", raw)
	}
	return normalizeTargetHost(domain)
}

func matchesAllowedDomain(host string, suffixes []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suffix := range suffixes {
		if host == suffix {
			return true
		}
		if len(host) > len(suffix) && strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func joinAddresses(addresses []netip.Addr) string {
	parts := make([]string, 0, len(addresses))
	for _, address := range addresses {
		parts = append(parts, address.String())
	}
	return strings.Join(parts, ",")
}

// DialVerified dials only the verified IP addresses at the requested port and
// never resolves a hostname, so DNS rebinding cannot redirect the connection.
func DialVerified(ctx context.Context, verified []netip.Addr, port int) (net.Conn, error) {
	return dialVerifiedWith(ctx, verified, port, defaultDialer.DialContext)
}

func dialVerifiedWith(ctx context.Context, verified []netip.Addr, port int, dialContext func(ctx context.Context, network, address string) (net.Conn, error)) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	if len(verified) == 0 {
		return nil, errors.New("no verified IP address to dial")
	}
	var lastError error
	for _, address := range verified {
		if !address.IsValid() {
			continue
		}
		address = address.Unmap()
		connection, err := dialContext(ctx, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(port)))
		if err == nil {
			return connection, nil
		}
		lastError = err
	}
	if lastError == nil {
		lastError = errors.New("no valid verified IP address to dial")
	}
	return nil, lastError
}
