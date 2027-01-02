package urlguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

const (
	llmPrivateEndpointsEnv = "IMTREX_LLM_PRIVATE_ENDPOINTS"
	mcpAllowLocalEnv       = "IMTREX_MCP_ALLOW_LOCAL"
	redactedProxyPassword  = "***"
)

// MCPServerConfig carries the fields ValidatePanelMCPConfig inspects without
// coupling the leaf validator package to the database package.
type MCPServerConfig struct {
	Name      string
	Transport string
}

type egressPolicy struct {
	allowPrivate map[string]bool
	allowLocal   bool
	allowSocks   bool
}

func envEnabled(name string) bool {
	value := strings.TrimSpace(os.Getenv(name))
	return value == "1" || strings.EqualFold(value, "true")
}

func egressDefaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "https":
		return "443"
	case "socks5", "socks5h":
		return "1080"
	default:
		return "80"
	}
}

func effectivePort(parsed *url.URL) string {
	if port := parsed.Port(); port != "" {
		return port
	}
	return egressDefaultPort(parsed.Scheme)
}

func endpointKey(parsed *url.URL) string {
	return net.JoinHostPort(strings.ToLower(parsed.Hostname()), effectivePort(parsed))
}

func normalizeHostPort(hostPort string) string {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(hostPort))
	}
	return net.JoinHostPort(strings.ToLower(strings.Trim(host, "[]")), port)
}

func llmPrivateAllowlist() map[string]bool {
	allowed := map[string]bool{
		net.JoinHostPort("127.0.0.1", "11434"): true,
		net.JoinHostPort("localhost", "11434"): true,
		net.JoinHostPort("::1", "11434"):       true,
	}
	for _, entry := range strings.Split(os.Getenv(llmPrivateEndpointsEnv), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(entry); err != nil {
			continue
		}
		allowed[normalizeHostPort(entry)] = true
	}
	return allowed
}

func llmPrivateEndpointAllowed(rawURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return false
	}
	return llmPrivateAllowlist()[endpointKey(parsed)]
}

func blockedTargetError(ip net.IP) error {
	return fmt.Errorf("refusing to connect to loopback/link-local or private address %s", ip)
}

func validateEgressTarget(ctx context.Context, rawURL string, policy egressPolicy) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("malformed URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https":
	case "socks5", "socks5h":
		if !policy.allowSocks {
			return fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
		}
	default:
		return fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
	}
	if policy.allowLocal || policy.allowPrivate[endpointKey(parsed)] {
		return nil
	}
	host := parsed.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if notify.BlockedEgressIP(ip) {
			return blockedTargetError(ip)
		}
		return nil
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return blockedTargetError(net.ParseIP("127.0.0.1"))
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		// An unresolvable name cannot be judged here; the dial-time guard still applies.
		return nil
	}
	for _, addr := range addrs {
		if notify.BlockedEgressIP(addr.IP) {
			return blockedTargetError(addr.IP)
		}
	}
	return nil
}

func ValidateLLMEgressURL(ctx context.Context, rawURL string, allowSocks bool) error {
	return validateEgressTarget(ctx, rawURL, egressPolicy{
		allowPrivate: llmPrivateAllowlist(),
		allowSocks:   allowSocks,
	})
}

func ValidateMCPURL(ctx context.Context, rawURL string) error {
	return validateEgressTarget(ctx, rawURL, egressPolicy{allowLocal: envEnabled(mcpAllowLocalEnv)})
}

// LLMDialControl returns a dial Control enforcing the same policy at connection
// time. Private targets are allowed only on the exact allowlisted endpoint port
// (base URL or proxy), so a public endpoint cannot pivot to internal addresses.
func LLMDialControl(baseURL, proxy string) func(string, string, syscall.RawConn) error {
	allowedPorts := map[string]bool{}
	for _, endpoint := range []string{baseURL, proxy} {
		if !llmPrivateEndpointAllowed(endpoint) {
			continue
		}
		if parsed, err := url.Parse(strings.TrimSpace(endpoint)); err == nil {
			allowedPorts[effectivePort(parsed)] = true
		}
	}
	if len(allowedPorts) == 0 {
		return notify.BlockInternalDialWithPolicy(false)
	}
	return func(_, address string, _ syscall.RawConn) error {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return fmt.Errorf("cannot resolve the target address %q", host)
		}
		if !notify.BlockedEgressIP(ip) || allowedPorts[port] {
			return nil
		}
		return blockedTargetError(ip)
	}
}

// SameOrigin reports whether two URLs share scheme, hostname, and effective port.
func SameOrigin(left, right string) bool {
	parsedLeft, err := url.Parse(strings.TrimSpace(left))
	if err != nil || parsedLeft.Scheme == "" || parsedLeft.Hostname() == "" {
		return false
	}
	parsedRight, err := url.Parse(strings.TrimSpace(right))
	if err != nil || parsedRight.Scheme == "" || parsedRight.Hostname() == "" {
		return false
	}
	return strings.EqualFold(parsedLeft.Scheme, parsedRight.Scheme) &&
		strings.EqualFold(parsedLeft.Hostname(), parsedRight.Hostname()) &&
		effectivePort(parsedLeft) == effectivePort(parsedRight)
}

// SameLLMOrigin compares two optional base URLs; two empty values both mean
// the provider's built-in default origin.
func SameLLMOrigin(left, right string) bool {
	trimmedLeft, trimmedRight := strings.TrimSpace(left), strings.TrimSpace(right)
	if trimmedLeft == "" && trimmedRight == "" {
		return true
	}
	if trimmedLeft == "" || trimmedRight == "" {
		return false
	}
	return SameOrigin(trimmedLeft, trimmedRight)
}

// CheckSameOriginRedirect refuses cross-origin redirects so credentials attached
// to the original request are never forwarded to a different scheme/host/port.
func CheckSameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("too many redirects")
	}
	if len(via) > 0 && !SameOrigin(via[0].URL.String(), req.URL.String()) {
		return fmt.Errorf("refusing a cross-origin redirect (%s -> %s)", via[0].URL.Host, req.URL.Host)
	}
	return nil
}

// ValidateHTTPToolURL rejects unsupported schemes and, for secret-bearing tools,
// refuses to send stored headers to a different origin than the saved template.
func ValidateHTTPToolURL(rawTemplate, rendered string, secretBearing bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rendered))
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("invalid URL")
	}
	if scheme := strings.ToLower(parsed.Scheme); scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q", parsed.Scheme)
	}
	if !secretBearing {
		return nil
	}
	template, err := url.Parse(strings.TrimSpace(rawTemplate))
	if err != nil || template.Hostname() == "" || strings.Contains(template.Host, "{") {
		return fmt.Errorf("a secret-bearing HTTP tool must bind to a fixed origin")
	}
	if !SameOrigin(template.String(), parsed.String()) {
		return fmt.Errorf("refusing to send stored headers to a different origin")
	}
	return nil
}

func ValidateLLMCustomHeaders(headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	cleaned := make(map[string]string, len(headers))
	for rawName, rawValue := range headers {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, fmt.Errorf("custom header name must not be empty")
		}
		if !validHeaderName(name) {
			return nil, fmt.Errorf("invalid custom header name %q", name)
		}
		if !validHeaderValue(rawValue) {
			return nil, fmt.Errorf("custom header %q contains control characters", name)
		}
		cleaned[name] = strings.TrimSpace(rawValue)
	}
	return cleaned, nil
}

func validHeaderName(name string) bool {
	for index := 0; index < len(name); index++ {
		character := name[index]
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func validHeaderValue(value string) bool {
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func MergeLLMCustomHeaders(stored, incoming map[string]string) map[string]string {
	if len(incoming) == 0 {
		return nil
	}
	storedByLowerName := make(map[string]string, len(stored))
	for name, value := range stored {
		storedByLowerName[strings.ToLower(name)] = value
	}
	merged := make(map[string]string, len(incoming))
	for name, value := range incoming {
		if notify.IsMasked(value) {
			original, exists := stored[name]
			if !exists {
				original, exists = storedByLowerName[strings.ToLower(name)]
			}
			if exists {
				merged[name] = original
			}
			continue
		}
		merged[name] = value
	}
	if len(merged) == 0 {
		return nil
	}
	return merged
}

// ValidatePanelMCPConfig refuses panel-side stdio MCP servers in sandbox mode.
// HTTP and SSE MCP clients remain available behind the existing SSRF guard.
func ValidatePanelMCPConfig(serverConfig *MCPServerConfig) error {
	if serverConfig == nil {
		return fmt.Errorf("MCP server configuration is required")
	}
	if strings.EqualFold(strings.TrimSpace(serverConfig.Transport), "stdio") && sandbox.SandboxRequired() {
		name := strings.TrimSpace(serverConfig.Name)
		if name == "" {
			name = "unnamed"
		}
		return fmt.Errorf("panel-side stdio MCP server %q is disabled when IMTREX_SANDBOX=required; use an HTTP/SSE MCP server or an administrator-defined task-scoped container profile", name)
	}
	return nil
}

// ProxyMatchesRedacted reports whether an incoming proxy containing "***@" refers
// to the same scheme/host/path as the stored proxy so redacted UI echoes can be preserved.
func ProxyMatchesRedacted(incoming, stored string) bool {
	if !strings.Contains(incoming, "***@") || strings.TrimSpace(stored) == "" {
		return false
	}
	inURL, errIn := url.Parse(strings.TrimSpace(incoming))
	storedURL, errStored := url.Parse(strings.TrimSpace(stored))
	if errIn != nil || errStored != nil || inURL.Host == "" {
		return false
	}
	return strings.EqualFold(inURL.Scheme, storedURL.Scheme) &&
		strings.EqualFold(inURL.Host, storedURL.Host) &&
		inURL.Path == storedURL.Path
}

func MaskProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.User == nil {
		return trimmed
	}
	username := parsed.User.Username()
	_, hasPassword := parsed.User.Password()
	parsed.User = nil
	// Format userinfo directly so "***" is not percent-encoded as "%2A%2A%2A" by url.Userinfo.String.
	maskedUser := redactedProxyPassword
	if hasPassword {
		maskedUser = url.User(username).String() + ":" + redactedProxyPassword
	}
	prefix := parsed.Scheme + "://"
	return prefix + maskedUser + "@" + strings.TrimPrefix(parsed.String(), prefix)
}

func IsMaskedProxyURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.User == nil {
		return false
	}
	if password, hasPassword := parsed.User.Password(); hasPassword {
		return password == redactedProxyPassword
	}
	return parsed.User.Username() == redactedProxyPassword
}
