package intercept

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Target is one normalized outbound destination extracted from a command or URL.
// Multiple URLs that resolve to the same host/port key are merged so a tool call
// opens one approval per destination.
type Target struct {
	Key  TargetKey
	URL  string
	URLs []string
	Raw  string
}

func (t Target) String() string { return t.Key.String() }

var reExtractURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s'"\x60<>]+`)
var reBracketIPv6 = regexp.MustCompile(`\[([0-9A-Fa-f:.%]+)\](:([0-9]{1,5}))?`)

var nonDomainFileExtensions = map[string]bool{
	"py": true, "pyc": true, "go": true, "js": true, "mjs": true, "cjs": true,
	"ts": true, "tsx": true, "jsx": true, "json": true, "yaml": true, "yml": true,
	"toml": true, "ini": true, "cfg": true, "conf": true, "txt": true, "md": true,
	"markdown": true, "html": true, "htm": true, "css": true, "scss": true, "less": true,
	"sh": true, "bash": true, "zsh": true, "fish": true, "ps1": true, "bat": true,
	"xml": true, "csv": true, "tsv": true, "sql": true, "db": true, "sqlite": true,
	"log": true, "out": true, "tmp": true, "bak": true, "lock": true, "env": true,
	"pem": true, "crt": true, "cer": true, "key": true, "pub": true, "p12": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true,
	"ico": true, "pdf": true, "zip": true, "tar": true, "gz": true, "bz2": true,
	"xz": true, "7z": true, "rar": true, "exe": true, "dll": true, "so": true,
	"dylib": true, "bin": true, "wasm": true, "mp3": true, "mp4": true, "wav": true,
	"webm": true, "php": true, "rb": true, "java": true, "class": true, "jar": true,
	"c": true, "h": true, "cc": true, "cpp": true, "hpp": true, "rs": true,
	"vue": true, "svelte": true, "map": true, "plist": true,
}

// ExtractTargets finds every declared network destination in text: URLs, bare
// host:port pairs, dotted IPv4 addresses, non-standard IPv4 forms (short,
// octal, decimal, hex), and IPv6 literals. Bracketed language subscripts glued
// to an identifier/bracket/paren (d[::2], a[1::2]) are consumed as non-targets.
func ExtractTargets(text string) []Target {
	masked := []byte(text)
	targets := make([]Target, 0)
	seen := map[string]int{}
	add := func(target Target) {
		key := target.Key.String()
		if index, ok := seen[key]; ok {
			if target.URL != "" {
				targets[index].URLs = appendUniqueString(targets[index].URLs, target.URL)
				if targets[index].URL == "" {
					targets[index].URL = target.URL
				}
			}
			return
		}
		seen[key] = len(targets)
		targets = append(targets, target)
	}

	// URLs are extracted first so their host:port pieces are not re-scanned as
	// bare targets, then their spans are blanked from the masked buffer.
	for _, match := range reExtractURL.FindAllStringIndex(string(masked), -1) {
		raw := string(masked[match[0]:match[1]])
		trimmed := trimURLTail(raw)
		if target, err := ParseURLTarget(trimmed); err == nil {
			add(target)
		}
		blankRange(masked, match[0], match[1])
	}

	maskGluedSubscripts(masked)

	for _, match := range reBracketIPv6.FindAllStringSubmatchIndex(string(masked), -1) {
		inner := string(masked[match[2]:match[3]])
		port := 0
		if match[6] >= 0 {
			parsedPort, err := strconv.Atoi(string(masked[match[6]:match[7]]))
			if err != nil || parsedPort < 1 || parsedPort > 65535 {
				blankRange(masked, match[0], match[1])
				continue
			}
			port = parsedPort
		}
		host, ok := normalizeHostLiteral(inner)
		if !ok || !strings.Contains(host, ":") {
			blankRange(masked, match[0], match[1])
			continue
		}
		raw := string(masked[match[0]:match[1]])
		add(Target{Key: TargetKey{Host: host, Port: port}, Raw: raw})
		blankRange(masked, match[0], match[1])
	}

	for _, token := range strings.FieldsFunc(string(masked), isTargetTokenDelimiter) {
		if target, ok := parseTargetToken(token); ok {
			add(target)
		}
	}
	return targets
}

// ParseURLTarget parses and normalizes one absolute URL into a target key,
// including the legacy IPv4 forms browsers and curl accept.
func ParseURLTarget(rawURL string) (Target, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return Target{}, fmt.Errorf("empty URL")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Target{}, fmt.Errorf("malformed URL")
	}
	host, ok := normalizeHostLiteral(parsed.Hostname())
	if !ok {
		return Target{}, fmt.Errorf("invalid URL host")
	}
	port := defaultPortForScheme(parsed.Scheme)
	if portText := parsed.Port(); portText != "" {
		parsedPort, err := strconv.Atoi(portText)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return Target{}, fmt.Errorf("invalid URL port")
		}
		port = parsedPort
	}
	return Target{
		Key:  TargetKey{Host: host, Port: port},
		URL:  trimmed,
		URLs: []string{trimmed},
		Raw:  trimmed,
	}, nil
}

// NormalizeTargetKey canonicalizes a host (legacy IPv4, IPv6, trailing-dot
// hostname) and validates the port range.
func NormalizeTargetKey(host string, port int) (TargetKey, error) {
	normalized, ok := normalizeHostLiteral(host)
	if !ok {
		return TargetKey{}, fmt.Errorf("invalid target host")
	}
	if port < 0 || port > 65535 {
		return TargetKey{}, fmt.Errorf("invalid target port")
	}
	return TargetKey{Host: normalized, Port: port}, nil
}

func defaultPortForScheme(scheme string) int {
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	case "ftp":
		return 21
	default:
		return 0
	}
}

func trimURLTail(raw string) string {
	for len(raw) > 0 {
		last := raw[len(raw)-1]
		switch last {
		case '.', ',', ';', ':', '!', '?':
			raw = raw[:len(raw)-1]
		case ')':
			if strings.Count(raw, ")") > strings.Count(raw, "(") {
				raw = raw[:len(raw)-1]
				continue
			}
			return raw
		case ']':
			if strings.Count(raw, "]") > strings.Count(raw, "[") {
				raw = raw[:len(raw)-1]
				continue
			}
			return raw
		case '}':
			if strings.Count(raw, "}") > strings.Count(raw, "{") {
				raw = raw[:len(raw)-1]
				continue
			}
			return raw
		default:
			return raw
		}
	}
	return raw
}

func blankRange(buffer []byte, start, end int) {
	for index := start; index < end && index < len(buffer); index++ {
		buffer[index] = ' '
	}
}

func isTargetTokenDelimiter(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', '\'', '"', '`', ',', ';', '|', '&', '<', '>',
		'(', ')', '{', '}', '$', '=', '[', ']':
		return true
	}
	return false
}

// maskGluedSubscripts blanks bracketed expressions immediately attached to an
// identifier, closing bracket, or call paren so Python/Ruby slices like d[::2]
// and a[1::2] can never be parsed as IPv6 literals.
func maskGluedSubscripts(buffer []byte) {
	original := append([]byte(nil), buffer...)
	for index := 0; index < len(buffer); index++ {
		if buffer[index] != '[' || index == 0 {
			continue
		}
		previous := original[index-1]
		if !(previous == ']' || previous == ')' || isIdentifierByte(previous)) {
			continue
		}
		depth := 1
		end := index + 1
		for ; end < len(buffer); end++ {
			if buffer[end] == '[' {
				depth++
			} else if buffer[end] == ']' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if end >= len(buffer) {
			continue
		}
		blankRange(buffer, index, end+1)
		index = end
	}
}

func isIdentifierByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func parseTargetToken(rawToken string) (Target, bool) {
	token := strings.TrimSpace(rawToken)
	token = strings.Trim(token, ".,:;!?)")
	if token == "" {
		return Target{}, false
	}
	if at := strings.LastIndexByte(token, '@'); at >= 0 {
		token = token[at+1:]
	}
	if slash := strings.IndexByte(token, '/'); slash >= 0 {
		token = token[:slash]
	}
	if token == "" {
		return Target{}, false
	}

	hostPart := token
	port := 0
	explicitPort := false
	colons := strings.Count(hostPart, ":")
	if colons > 1 {
		ip := net.ParseIP(hostPart)
		if ip == nil || ip.IsUnspecified() {
			return Target{}, false
		}
		return Target{Key: TargetKey{Host: ip.String()}, Raw: token}, true
	}
	if colons == 1 {
		index := strings.LastIndexByte(hostPart, ':')
		left, right := hostPart[:index], hostPart[index+1:]
		if left == "" || right == "" || !allDigits(right) {
			return Target{}, false
		}
		parsedPort, err := strconv.Atoi(right)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return Target{}, false
		}
		hostPart = left
		port = parsedPort
		explicitPort = true
	}
	if hostPart == "" {
		return Target{}, false
	}

	if canonical, parts, ok := parseLegacyIPv4(hostPart); ok {
		if parts < 4 && !explicitPort {
			return Target{}, false
		}
		return Target{Key: TargetKey{Host: canonical, Port: port}, Raw: token}, true
	}
	if isNumericHostLiteral(hostPart) {
		return Target{}, false
	}
	if ip := net.ParseIP(strings.Trim(hostPart, "[]")); ip != nil {
		if ip.IsUnspecified() {
			return Target{}, false
		}
		return Target{Key: TargetKey{Host: ip.String(), Port: port}, Raw: token}, true
	}

	domain, ok := normalizeDomainHost(hostPart)
	if !ok {
		return Target{}, false
	}
	labels := strings.Split(domain, ".")
	if len(labels) == 1 {
		if labels[0] != "localhost" && !explicitPort {
			return Target{}, false
		}
	} else {
		lastLabel := labels[len(labels)-1]
		if !explicitPort && nonDomainFileExtensions[lastLabel] {
			return Target{}, false
		}
		if !containsLetter(lastLabel) {
			return Target{}, false
		}
	}
	return Target{Key: TargetKey{Host: domain, Port: port}, Raw: token}, true
}

func normalizeHostLiteral(value string) (string, bool) {
	host := strings.TrimSpace(value)
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	host = strings.TrimRight(host, ".")
	if host == "" {
		return "", false
	}
	if canonical, _, ok := parseLegacyIPv4(host); ok {
		return canonical, true
	}
	if isNumericHostLiteral(host) {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return "", false
		}
		return ip.String(), true
	}
	return normalizeDomainHost(host)
}

func parseLegacyIPv4(value string) (string, int, bool) {
	if value == "" || strings.ContainsAny(value, " \t\r\n/") {
		return "", 0, false
	}
	rawParts := strings.Split(value, ".")
	if len(rawParts) == 0 || len(rawParts) > 4 {
		return "", 0, false
	}
	parts := make([]uint64, len(rawParts))
	for index, part := range rawParts {
		parsed, ok := parseIPv4Part(part)
		if !ok {
			return "", 0, false
		}
		parts[index] = parsed
	}
	var address uint64
	switch len(parts) {
	case 1:
		if parts[0] > 0xffffffff {
			return "", 0, false
		}
		address = parts[0]
	case 2:
		if parts[0] > 0xff || parts[1] > 0xffffff {
			return "", 0, false
		}
		address = parts[0]<<24 | parts[1]
	case 3:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xffff {
			return "", 0, false
		}
		address = parts[0]<<24 | parts[1]<<16 | parts[2]
	case 4:
		for _, part := range parts {
			if part > 0xff {
				return "", 0, false
			}
		}
		address = parts[0]<<24 | parts[1]<<16 | parts[2]<<8 | parts[3]
	}
	if address>>24 == 0 {
		return "", 0, false
	}
	canonical := fmt.Sprintf("%d.%d.%d.%d",
		(address>>24)&0xff, (address>>16)&0xff, (address>>8)&0xff, address&0xff)
	return canonical, len(parts), true
}

func parseIPv4Part(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	lowered := strings.ToLower(part)
	base := 10
	if strings.HasPrefix(lowered, "0x") {
		lowered = lowered[2:]
		if lowered == "" {
			return 0, false
		}
		base = 16
	} else if len(lowered) > 1 && lowered[0] == '0' {
		lowered = lowered[1:]
		base = 8
	}
	for index := 0; index < len(lowered); index++ {
		c := lowered[index]
		if base == 8 && (c < '0' || c > '7') {
			return 0, false
		}
		if base == 10 && (c < '0' || c > '9') {
			return 0, false
		}
		if base == 16 && !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(lowered, base, 32)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func isNumericHostLiteral(value string) bool {
	if value == "" || !strings.ContainsAny(value, "0123456789") {
		return false
	}
	if strings.ContainsAny(value, "ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ_") {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if part == "" {
			return false
		}
		lowered := strings.ToLower(part)
		hexPart := false
		if strings.HasPrefix(lowered, "0x") {
			hexPart = true
			lowered = lowered[2:]
		}
		if lowered == "" {
			return false
		}
		for index := 0; index < len(lowered); index++ {
			c := lowered[index]
			if c >= '0' && c <= '9' {
				continue
			}
			if hexPart && c >= 'a' && c <= 'f' {
				continue
			}
			return false
		}
	}
	return true
}

func normalizeDomainHost(value string) (string, bool) {
	domain := strings.ToLower(strings.TrimSpace(value))
	domain = strings.TrimRight(domain, ".")
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "/:@[]% ") {
		return "", false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for index := 0; index < len(label); index++ {
			c := label[index]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return domain, true
}

func containsLetter(value string) bool {
	for index := 0; index < len(value); index++ {
		if (value[index] >= 'a' && value[index] <= 'z') || (value[index] >= 'A' && value[index] <= 'Z') {
			return true
		}
	}
	return false
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
