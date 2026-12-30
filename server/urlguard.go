package server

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

	"github.com/RabbITCybErSeC/IMTREX/notify"
)

const (
	llmPrivateEndpointsEnv = "IMTREX_LLM_PRIVATE_ENDPOINTS"
	mcpAllowLocalEnv       = "IMTREX_MCP_ALLOW_LOCAL"
)

// egressPolicy describes which destinations a URL validator accepts beyond the
// default public-only rule.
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

// llmPrivateAllowlist is the exact host:port set allowed to resolve to private
// addresses for LLM endpoints and proxies. The default local Ollama address is
// always included; IMTREX_LLM_PRIVATE_ENDPOINTS adds comma-separated host:port entries.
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

// validateEgressTarget rejects malformed URLs, unsupported schemes, and any
// destination resolving to a non-public range unless the policy explicitly
// allows that exact host:port (or local targets as a whole).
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

func validateLLMEgressURL(ctx context.Context, rawURL string, allowSocks bool) error {
	return validateEgressTarget(ctx, rawURL, egressPolicy{
		allowPrivate: llmPrivateAllowlist(),
		allowSocks:   allowSocks,
	})
}

func validateMCPURL(ctx context.Context, rawURL string) error {
	return validateEgressTarget(ctx, rawURL, egressPolicy{allowLocal: envEnabled(mcpAllowLocalEnv)})
}

// llmDialControl returns a dial Control enforcing the same policy at connection
// time. Private targets are allowed only on the exact allowlisted endpoint port
// (base URL or proxy), so a public endpoint cannot pivot to internal addresses.
func llmDialControl(baseURL, proxy string) func(string, string, syscall.RawConn) error {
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

// sameOrigin reports whether two URLs share scheme, hostname, and effective port.
func sameOrigin(a, b string) bool {
	parsedA, err := url.Parse(strings.TrimSpace(a))
	if err != nil || parsedA.Scheme == "" || parsedA.Hostname() == "" {
		return false
	}
	parsedB, err := url.Parse(strings.TrimSpace(b))
	if err != nil || parsedB.Scheme == "" || parsedB.Hostname() == "" {
		return false
	}
	return strings.EqualFold(parsedA.Scheme, parsedB.Scheme) &&
		strings.EqualFold(parsedA.Hostname(), parsedB.Hostname()) &&
		effectivePort(parsedA) == effectivePort(parsedB)
}

// sameLLMOrigin compares two optional base URLs; two empty values both mean
// the provider's built-in default origin.
func sameLLMOrigin(a, b string) bool {
	trimmedA, trimmedB := strings.TrimSpace(a), strings.TrimSpace(b)
	if trimmedA == "" && trimmedB == "" {
		return true
	}
	if trimmedA == "" || trimmedB == "" {
		return false
	}
	return sameOrigin(trimmedA, trimmedB)
}

// CheckSameOriginRedirect refuses cross-origin redirects so credentials attached
// to the original request are never forwarded to a different scheme/host/port.
func CheckSameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("too many redirects")
	}
	if len(via) > 0 && !sameOrigin(via[0].URL.String(), req.URL.String()) {
		return fmt.Errorf("refusing a cross-origin redirect (%s -> %s)", via[0].URL.Host, req.URL.Host)
	}
	return nil
}

// validateHTTPToolURL rejects unsupported schemes and, for secret-bearing tools,
// refuses to send stored headers to a different origin than the saved template.
func validateHTTPToolURL(rawTemplate, rendered string, secretBearing bool) error {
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
	if !sameOrigin(template.String(), parsed.String()) {
		return fmt.Errorf("refusing to send stored headers to a different origin")
	}
	return nil
}
