package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeResolver struct {
	mutex     sync.Mutex
	addresses map[string][]string
	errors    map[string]error
	calls     []string
}

func newFakeResolver(addresses map[string][]string, failures map[string]error) *fakeResolver {
	return &fakeResolver{addresses: addresses, errors: failures}
}

func (resolver *fakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	resolver.mutex.Lock()
	resolver.calls = append(resolver.calls, host)
	resolver.mutex.Unlock()
	if err := resolver.errors[host]; err != nil {
		return nil, err
	}
	rawAddresses, found := resolver.addresses[host]
	if !found {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	addresses := make([]net.IPAddr, 0, len(rawAddresses))
	for _, raw := range rawAddresses {
		if address := net.ParseIP(raw); address != nil {
			addresses = append(addresses, net.IPAddr{IP: address})
		}
	}
	return addresses, nil
}

func (resolver *fakeResolver) wasCalled(host string) bool {
	resolver.mutex.Lock()
	defer resolver.mutex.Unlock()
	for _, call := range resolver.calls {
		if call == host {
			return true
		}
	}
	return false
}

type dialRecorder struct {
	mutex     sync.Mutex
	addresses []string
	target    string
}

func (recorder *dialRecorder) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	recorder.mutex.Lock()
	recorder.addresses = append(recorder.addresses, address)
	target := recorder.target
	recorder.mutex.Unlock()
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, target)
}

func (recorder *dialRecorder) lastAddress() string {
	recorder.mutex.Lock()
	defer recorder.mutex.Unlock()
	if len(recorder.addresses) == 0 {
		return ""
	}
	return recorder.addresses[len(recorder.addresses)-1]
}

func startTestProxy(t *testing.T, policy *EgressPolicy, configure func(*ProxyConfig), dialContext func(context.Context, string, string) (net.Conn, error)) *Proxy {
	t.Helper()
	config := ProxyConfig{
		HTTPAddr: "127.0.0.1:0", SOCKS5Addr: "127.0.0.1:0", BackLegAddr: "127.0.0.1:0",
		AuditPath: filepath.Join(t.TempDir(), "egress.jsonl"), Policy: policy,
	}
	if configure != nil {
		configure(&config)
	}
	proxy, err := NewProxy(config)
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	proxy.dialContext = dialContext
	if err := proxy.Start(); err != nil {
		_ = proxy.Close()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(connection)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String()
}

func portOf(t *testing.T, address string) int {
	t.Helper()
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatalf("split %q: %v", address, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port %q: %v", portText, err)
	}
	return port
}

func readAuditDecisions(t *testing.T, path string) []EgressDecision {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read audit log: %v", err)
	}
	var decisions []EgressDecision
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var decision EgressDecision
		if err := json.Unmarshal([]byte(line), &decision); err != nil {
			t.Fatalf("decode audit line %q: %v", line, err)
		}
		decisions = append(decisions, decision)
	}
	return decisions
}

func dialHTTPProxyConnect(t *testing.T, proxyAddress, target string, headers map[string]string) (net.Conn, int, string) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", proxyAddress, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", proxyAddress, err)
	}
	var request strings.Builder
	request.WriteString("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n")
	for key, value := range headers {
		request.WriteString(key + ": " + value + "\r\n")
	}
	request.WriteString("\r\n")
	if _, err := io.WriteString(connection, request.String()); err != nil {
		connection.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: http.MethodConnect})
	if err != nil {
		connection.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	if response.StatusCode == http.StatusOK {
		return connection, response.StatusCode, ""
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
	return connection, response.StatusCode, string(body)
}

func dialSOCKS5(t *testing.T, proxyAddress, host string, port int) (net.Conn, byte) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", proxyAddress, 3*time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5 %s: %v", proxyAddress, err)
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		connection.Close()
		t.Fatalf("write SOCKS5 greeting: %v", err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(connection, greeting); err != nil || greeting[0] != 5 || greeting[1] != 0 {
		connection.Close()
		t.Fatalf("SOCKS5 greeting = %v err=%v", greeting, err)
	}
	request := []byte{5, 1, 0}
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		if address.Is4() {
			raw := address.As4()
			request = append(append(request, 1), raw[:]...)
		} else {
			raw := address.As16()
			request = append(append(request, 4), raw[:]...)
		}
	} else {
		request = append(request, 3, byte(len(host)))
		request = append(request, []byte(host)...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err := connection.Write(request); err != nil {
		connection.Close()
		t.Fatalf("write SOCKS5 request: %v", err)
	}
	replyHeader := make([]byte, 4)
	if _, err := io.ReadFull(connection, replyHeader); err != nil || replyHeader[0] != 5 {
		connection.Close()
		t.Fatalf("SOCKS5 reply header = %v err=%v", replyHeader, err)
	}
	addressLength := map[byte]int{1: 4, 4: 16}[replyHeader[3]]
	if replyHeader[3] == 3 {
		length := make([]byte, 1)
		if _, err := io.ReadFull(connection, length); err != nil {
			connection.Close()
			t.Fatalf("read SOCKS5 length: %v", err)
		}
		addressLength = int(length[0])
	}
	if addressLength > 0 {
		discard := make([]byte, addressLength)
		if _, err := io.ReadFull(connection, discard); err != nil {
			connection.Close()
			t.Fatalf("read SOCKS5 address: %v", err)
		}
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(connection, portBytes); err != nil {
		connection.Close()
		t.Fatalf("read SOCKS5 port: %v", err)
	}
	_ = connection.SetDeadline(time.Time{})
	if replyHeader[1] != 0 {
		connection.Close()
		return nil, replyHeader[1]
	}
	return connection, replyHeader[1]
}

func assertEcho(t *testing.T, connection net.Conn, message string) {
	t.Helper()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	defer connection.SetDeadline(time.Time{})
	if _, err := io.WriteString(connection, message); err != nil {
		t.Fatalf("write tunnel: %v", err)
	}
	buffer := make([]byte, len(message))
	if _, err := io.ReadFull(connection, buffer); err != nil || string(buffer) != message {
		t.Fatalf("tunnel echo = %q err=%v, want %q", string(buffer), err, message)
	}
}

func TestNeverListBlocksDangerousTargetsUnderWildcardScope(t *testing.T) {
	policy := &EgressPolicy{
		Domains: []string{"allowed.test"}, Networks: []string{"0.0.0.0/0", "::/0"},
		NeverCIDRs: []string{"172.31.0.0/16", "fd00:1234::/48"},
	}
	if err := policy.Compile(); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	cases := []struct{ host, decision, reason string }{
		{"169.254.169.254", DecisionDeny, ReasonNeverListed},
		{"127.0.0.1", DecisionDeny, ReasonNeverListed},
		{"168.63.129.16", DecisionDeny, ReasonNeverListed},
		{"100.100.100.200", DecisionDeny, ReasonNeverListed},
		{"0.1.2.3", DecisionDeny, ReasonNeverListed},
		{"224.0.0.1", DecisionDeny, ReasonNeverListed},
		{"240.0.0.1", DecisionDeny, ReasonNeverListed},
		{"192.0.2.1", DecisionDeny, ReasonNeverListed},
		{"172.31.5.5", DecisionDeny, ReasonNeverListed},
		{"fd00:1234::1", DecisionDeny, ReasonNeverListed},
		{"64:ff9b::a9fe:a9fe", DecisionDeny, ReasonNeverListed},
		{"64:ff9b::7f00:1", DecisionDeny, ReasonNeverListed},
		{"64:ff9b::a00:1", DecisionDeny, ReasonNeverListed},
		{"93.184.216.34", DecisionAllow, ReasonAllowed},
		{"2606:4700:4700::1111", DecisionAllow, ReasonAllowed},
		{"64:ff9b::5db8:d822", DecisionAllow, ReasonAllowed},
	}
	for _, testCase := range cases {
		decision, verified := policy.CheckTarget(context.Background(), testCase.host, 443, ProtocolHTTP)
		if decision.Decision != testCase.decision || decision.Reason != testCase.reason {
			t.Errorf("CheckTarget(%s) = %s/%s, want %s/%s", testCase.host, decision.Decision, decision.Reason, testCase.decision, testCase.reason)
		}
		if testCase.decision == DecisionAllow && len(verified) == 0 {
			t.Errorf("CheckTarget(%s) allowed without verified addresses", testCase.host)
		}
	}
	neverList, err := BuildNeverList([]string{"172.31.0.0/16"})
	if err != nil || len(neverList) <= len(builtinNeverPrefixes) {
		t.Errorf("BuildNeverList extra prefix missing: err=%v len=%d", err, len(neverList))
	}
	if !IsNeverAddress(netip.MustParseAddr("172.31.9.9"), []netip.Prefix{netip.MustParsePrefix("172.31.0.0/16")}) {
		t.Errorf("IsNeverAddress missed configured extra prefix")
	}
	if IsNeverAddress(netip.MustParseAddr("93.184.216.34"), nil) {
		t.Errorf("IsNeverAddress blocked a public address")
	}
	if _, err := BuildNeverList([]string{"not-a-cidr"}); err == nil {
		t.Errorf("BuildNeverList accepted malformed entry")
	}
	if _, err := BuildNeverList([]string{"fe80::1%eth0/64"}); err == nil {
		t.Errorf("BuildNeverList accepted IPv6 zone")
	}
}

func TestPrivateRangesRequireApprovalAndNeverWins(t *testing.T) {
	denyPolicy := &EgressPolicy{}
	checks := []struct{ host, reason string }{{"10.1.2.3", ReasonPrivateNotApproved}, {"fc00::1", ReasonPrivateNotApproved}, {"93.184.216.34", ReasonNotApproved}}
	for _, check := range checks {
		if decision, _ := denyPolicy.CheckTarget(context.Background(), check.host, 80, ProtocolHTTP); decision.Decision != DecisionDeny || decision.Reason != check.reason {
			t.Errorf("default %s = %s/%s, want deny/%s", check.host, decision.Decision, decision.Reason, check.reason)
		}
	}
	allowPolicy := &EgressPolicy{Networks: []string{"10.0.0.0/8", "fc00::/7"}}
	for _, host := range []string{"10.1.2.3", "fc00::1"} {
		if decision, _ := allowPolicy.CheckTarget(context.Background(), host, 80, ProtocolHTTP); decision.Decision != DecisionAllow {
			t.Errorf("explicit %s = %s/%s, want allow", host, decision.Decision, decision.Reason)
		}
	}
	neverWins := &EgressPolicy{Networks: []string{"10.0.0.0/8"}, NeverCIDRs: []string{"10.1.0.0/16"}}
	if decision, _ := neverWins.CheckTarget(context.Background(), "10.1.2.3", 80, ProtocolHTTP); decision.Decision != DecisionDeny || decision.Reason != ReasonNeverListed {
		t.Errorf("never overlap = %s/%s, want deny/never_listed", decision.Decision, decision.Reason)
	}
}

func TestPolicyDomainLabelBoundaryAndFailClosedDNS(t *testing.T) {
	resolver := newFakeResolver(map[string][]string{
		"example.com": {"93.184.216.34"}, "api.example.com": {"93.184.216.34"},
		"mixed.example.com": {"93.184.216.34", "10.0.0.5"}, "private.example.com": {"10.0.0.5"},
		"metadata.example.com": {"169.254.169.254"}, "empty.example.com": {},
	}, map[string]error{"error.example.com": errors.New("resolver unavailable")})
	policy := &EgressPolicy{Domains: []string{"example.com"}, Resolver: resolver}
	if err := policy.Compile(); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for _, host := range []string{"example.com", "api.example.com"} {
		decision, verified := policy.CheckTarget(context.Background(), host, 443, ProtocolHTTP)
		if decision.Decision != DecisionAllow || len(verified) != 1 || verified[0].String() != "93.184.216.34" {
			t.Errorf("CheckTarget(%s) = %+v verified=%v", host, decision, verified)
		}
	}
	for _, host := range []string{"badexample.com", "example.com.evil.com", "unlisted.test"} {
		decision, _ := policy.CheckTarget(context.Background(), host, 443, ProtocolHTTP)
		if decision.Decision != DecisionDeny || decision.Reason != ReasonNotApproved {
			t.Errorf("CheckTarget(%s) = %s/%s, want deny/not_approved", host, decision.Decision, decision.Reason)
		}
		if resolver.wasCalled(host) {
			t.Errorf("unapproved host %s was resolved", host)
		}
	}
	mixedDecision, mixedAddresses := policy.CheckTarget(context.Background(), "mixed.example.com", 443, ProtocolHTTP)
	if mixedDecision.Decision != DecisionDeny || mixedDecision.Reason != ReasonPrivateNotApproved || len(mixedAddresses) != 0 {
		t.Errorf("mixed = %+v verified=%v", mixedDecision, mixedAddresses)
	}
	if !strings.Contains(mixedDecision.ResolvedIP, "93.184.216.34") || !strings.Contains(mixedDecision.ResolvedIP, "10.0.0.5") {
		t.Errorf("mixed resolved_ip = %q, want both answers", mixedDecision.ResolvedIP)
	}
	if decision, _ := policy.CheckTarget(context.Background(), "private.example.com", 443, ProtocolHTTP); decision.Reason != ReasonPrivateNotApproved {
		t.Errorf("private.example.com = %s/%s", decision.Decision, decision.Reason)
	}
	if decision, _ := policy.CheckTarget(context.Background(), "metadata.example.com", 443, ProtocolHTTP); decision.Reason != ReasonNeverListed {
		t.Errorf("metadata.example.com = %s/%s", decision.Decision, decision.Reason)
	}
	for _, host := range []string{"empty.example.com", "error.example.com"} {
		if decision, _ := policy.CheckTarget(context.Background(), host, 443, ProtocolHTTP); decision.Decision != DecisionResolveFailed || decision.Reason != ReasonResolveFailed {
			t.Errorf("CheckTarget(%s) = %s/%s, want resolve_failed", host, decision.Decision, decision.Reason)
		}
	}
	allowPrivate := &EgressPolicy{Domains: []string{"example.com"}, Networks: []string{"10.0.0.0/8"}, Resolver: resolver}
	if decision, verified := allowPrivate.CheckTarget(context.Background(), "private.example.com", 443, ProtocolHTTP); decision.Decision != DecisionAllow || len(verified) != 1 {
		t.Errorf("explicit private CIDR = %+v verified=%v", decision, verified)
	}
	if decision, verified := allowPrivate.CheckTarget(context.Background(), "mixed.example.com", 443, ProtocolHTTP); decision.Decision != DecisionAllow || len(verified) != 2 {
		t.Errorf("mixed explicit private CIDR = %+v verified=%v", decision, verified)
	}
	neverPrivate := &EgressPolicy{Domains: []string{"example.com"}, Networks: []string{"10.0.0.0/8"}, NeverCIDRs: []string{"10.0.0.0/8"}, Resolver: resolver}
	if decision, _ := neverPrivate.CheckTarget(context.Background(), "private.example.com", 443, ProtocolHTTP); decision.Decision != DecisionDeny || decision.Reason != ReasonNeverListed {
		t.Errorf("never over private = %s/%s", decision.Decision, decision.Reason)
	}
	urlDecision, verified := policy.CheckURL(context.Background(), "https://api.example.com/path?x=1", "")
	if urlDecision.Decision != DecisionAllow || urlDecision.Port != 443 || urlDecision.Protocol != "https" || len(verified) != 1 {
		t.Errorf("CheckURL allowed = %+v verified=%v", urlDecision, verified)
	}
	if decision, _ := policy.CheckURL(context.Background(), "http://badexample.com/", ProtocolHTTP); decision.Decision != DecisionDeny || decision.Reason != ReasonNotApproved {
		t.Errorf("CheckURL unlisted = %s/%s", decision.Decision, decision.Reason)
	}
	if decision, _ := policy.CheckURL(context.Background(), "ftp://example.com/file", ProtocolHTTP); decision.Decision != DecisionDeny || decision.Reason != ReasonInvalidTarget {
		t.Errorf("CheckURL ftp = %s/%s", decision.Decision, decision.Reason)
	}
}

func TestCompileAndScopeValidation(t *testing.T) {
	invalidPolicies := []EgressPolicy{
		{Domains: []string{"example.com,evil.com"}}, {Domains: []string{"http://example.com"}},
		{Domains: []string{"example.com:443"}}, {Networks: []string{"10.0.0.0/33"}},
		{Networks: []string{"fe80::1%eth0/64"}}, {NeverCIDRs: []string{"bad"}},
	}
	for index := range invalidPolicies {
		if err := invalidPolicies[index].Compile(); err == nil {
			t.Errorf("Compile accepted invalid policy %d", index)
		}
	}
	tooMany := make([]string, MaxScopeEntries+1)
	for index := range tooMany {
		tooMany[index] = "example.com"
	}
	if err := (&EgressPolicy{Domains: tooMany}).Compile(); err == nil {
		t.Errorf("Compile accepted too many entries")
	}
	tooLarge := []string{strings.Repeat("a", MaxScopeBytes/2+1), strings.Repeat("a", MaxScopeBytes/2+1)}
	if err := (&EgressPolicy{Domains: tooLarge}).Compile(); err == nil {
		t.Errorf("Compile accepted oversized scope")
	}
	domains, networks, err := ParseScopeEntries([]string{"example.com", "root_domain:api.example.com", "cidr:10.0.0.0/8", "ip:93.184.216.34", "2001:4860::/32"})
	if err != nil || strings.Join(domains, ",") != "example.com,api.example.com" || strings.Join(networks, ",") != "10.0.0.0/8,93.184.216.34/32,2001:4860::/32" {
		t.Errorf("ParseScopeEntries valid = %v %v err=%v", domains, networks, err)
	}
	for _, entries := range [][]string{{"example.com,evil.com"}, {"cidr:fe80::1%eth0/64"}, {""}, {"example.com evil.com"}, {"company:acme"}, {"cidr:"}, {"example.com/24"}} {
		if _, _, err := ParseScopeEntries(entries); err == nil {
			t.Errorf("ParseScopeEntries(%q) accepted invalid entry", entries)
		}
	}
	if _, _, err := ParseScopeEntries(tooMany); err == nil {
		t.Errorf("ParseScopeEntries accepted too many entries")
	}
	if _, _, err := ParseScopeEntries(tooLarge); err == nil {
		t.Errorf("ParseScopeEntries accepted oversized entries")
	}
}

func TestDialVerifiedDialsOnlyVerifiedAddresses(t *testing.T) {
	echoAddress := startEchoServer(t)
	echoPort := portOf(t, echoAddress)
	connection, err := DialVerified(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, echoPort)
	if err != nil {
		t.Fatalf("DialVerified: %v", err)
	}
	defer connection.Close()
	assertEcho(t, connection, "verified")
	if _, err := DialVerified(context.Background(), nil, echoPort); err == nil {
		t.Errorf("DialVerified accepted empty verified list")
	}
	var dialedAddress string
	_, err = dialVerifiedWith(context.Background(), []netip.Addr{netip.MustParseAddr("93.184.216.34")}, 8443, func(ctx context.Context, network, address string) (net.Conn, error) {
		dialedAddress = address
		return nil, errors.New("stop")
	})
	if err == nil || dialedAddress != "93.184.216.34:8443" {
		t.Errorf("dialVerifiedWith err=%v address=%q", err, dialedAddress)
	}
}

func TestProxyHTTPConnectDeniesAndLogs(t *testing.T) {
	policy := &EgressPolicy{Domains: []string{"allowed.test"}, Networks: []string{"0.0.0.0/0", "::/0"}}
	proxy := startTestProxy(t, policy, nil, nil)
	for _, target := range []string{"evil.test:443", "127.0.0.1:80", "169.254.169.254:80", "[64:ff9b::a9fe:a9fe]:443"} {
		connection, status, body := dialHTTPProxyConnect(t, proxy.HTTPAddress().String(), target, nil)
		connection.Close()
		if status != http.StatusForbidden {
			t.Errorf("CONNECT %s = %d %q, want 403", target, status, body)
		}
	}
	decisions := readAuditDecisions(t, proxy.config.AuditPath)
	if len(decisions) != 4 {
		t.Fatalf("decisions = %d, want 4", len(decisions))
	}
	wantReasons := []string{ReasonNotApproved, ReasonNeverListed, ReasonNeverListed, ReasonNeverListed}
	for index, decision := range decisions {
		if decision.Decision != DecisionDeny || decision.Reason != wantReasons[index] || decision.Protocol != ProtocolHTTP || decision.Timestamp.IsZero() {
			t.Errorf("decision %d = %+v", index, decision)
		}
	}
	if last := decisions[3]; last.Host != "64:ff9b::a9fe:a9fe" || last.Port != 443 {
		t.Errorf("last target = %s:%d", last.Host, last.Port)
	}
	data, err := os.ReadFile(proxy.config.AuditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var rawLine map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.Split(strings.TrimSpace(string(data)), "\n")[0]), &rawLine); err != nil {
		t.Fatalf("decode audit JSON: %v", err)
	}
	for _, key := range []string{"ts", "host", "port", "proto", "decision", "resolved_ip", "reason"} {
		if _, exists := rawLine[key]; !exists {
			t.Errorf("audit line missing %q", key)
		}
	}
}

func TestProxyDNSFailureReturns502AndLogsResolveFailed(t *testing.T) {
	resolver := newFakeResolver(map[string][]string{"empty.test": {}}, map[string]error{"error.test": errors.New("dns down")})
	proxy := startTestProxy(t, &EgressPolicy{Domains: []string{"empty.test", "error.test"}, Resolver: resolver}, nil, nil)
	for _, host := range []string{"empty.test", "error.test"} {
		connection, status, body := dialHTTPProxyConnect(t, proxy.HTTPAddress().String(), host+":443", nil)
		connection.Close()
		if status != http.StatusBadGateway || !strings.Contains(body, ResolveFailedCode) {
			t.Errorf("CONNECT %s = %d %q, want 502 %s", host, status, body, ResolveFailedCode)
		}
	}
	decisions := readAuditDecisions(t, proxy.config.AuditPath)
	if len(decisions) != 2 {
		t.Fatalf("decisions = %d, want 2", len(decisions))
	}
	for index, decision := range decisions {
		if decision.Decision != DecisionResolveFailed || decision.Reason != ReasonResolveFailed || decision.Protocol != ProtocolHTTP {
			t.Errorf("decision %d = %+v, want resolve_failed", index, decision)
		}
	}
}

func TestProxyHTTPConnectPinsDialToVerifiedIP(t *testing.T) {
	resolver := newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}}, nil)
	echoAddress := startEchoServer(t)
	echoPort := portOf(t, echoAddress)
	recorder := &dialRecorder{target: echoAddress}
	proxy := startTestProxy(t, &EgressPolicy{Domains: []string{"allowed.test"}, Resolver: resolver}, nil, recorder.dialContext)
	connection, status, body := dialHTTPProxyConnect(t, proxy.HTTPAddress().String(), fmt.Sprintf("allowed.test:%d", echoPort), nil)
	if status != http.StatusOK {
		connection.Close()
		t.Fatalf("CONNECT = %d %q", status, body)
	}
	defer connection.Close()
	assertEcho(t, connection, "http-connect")
	wantAddress := fmt.Sprintf("93.184.216.34:%d", echoPort)
	if recorder.lastAddress() != wantAddress {
		t.Errorf("dialed %q, want %q", recorder.lastAddress(), wantAddress)
	}
	decisions := readAuditDecisions(t, proxy.config.AuditPath)
	if len(decisions) != 1 || decisions[0].Decision != DecisionAllow || decisions[0].Host != "allowed.test" || decisions[0].Port != echoPort || decisions[0].Protocol != ProtocolHTTP || decisions[0].ResolvedIP != "93.184.216.34" {
		t.Errorf("decisions = %+v", decisions)
	}
}

func TestProxyHTTPPlainForwardsAllowedAndDeniesUnlisted(t *testing.T) {
	targetServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(writer, "plain-ok:"+request.Host)
	}))
	defer targetServer.Close()
	resolver := newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}}, nil)
	recorder := &dialRecorder{target: strings.TrimPrefix(targetServer.URL, "http://")}
	proxy := startTestProxy(t, &EgressPolicy{Domains: []string{"allowed.test"}, Resolver: resolver}, nil, recorder.dialContext)
	proxyURL := &url.URL{Scheme: "http", Host: proxy.HTTPAddress().String()}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}
	response, err := client.Get("http://allowed.test:8081/hello")
	if err != nil {
		t.Fatalf("GET allowed: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "plain-ok:allowed.test:8081" || recorder.lastAddress() != "93.184.216.34:8081" {
		t.Errorf("plain = %d %q dialed=%q", response.StatusCode, string(body), recorder.lastAddress())
	}
	blockedResponse, err := client.Get("http://blocked.test/hello")
	if err != nil {
		t.Fatalf("GET blocked: %v", err)
	}
	blockedResponse.Body.Close()
	if blockedResponse.StatusCode != http.StatusForbidden || resolver.wasCalled("blocked.test") {
		t.Errorf("blocked = %d resolved=%v", blockedResponse.StatusCode, resolver.wasCalled("blocked.test"))
	}
	decisions := readAuditDecisions(t, proxy.config.AuditPath)
	if len(decisions) != 2 || decisions[0].Decision != DecisionAllow || decisions[0].Host != "allowed.test" || decisions[0].Port != 8081 || decisions[1].Decision != DecisionDeny {
		t.Errorf("decisions = %+v", decisions)
	}
}

func TestProxySOCKS5EnforcesPolicyAndPinsDial(t *testing.T) {
	resolver := newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}}, map[string]error{"unresolved.test": errors.New("dns down")})
	echoAddress := startEchoServer(t)
	echoPort := portOf(t, echoAddress)
	recorder := &dialRecorder{target: echoAddress}
	proxy := startTestProxy(t, &EgressPolicy{Domains: []string{"allowed.test", "unresolved.test"}, Resolver: resolver}, nil, recorder.dialContext)
	connection, reply := dialSOCKS5(t, proxy.SOCKS5Address().String(), "allowed.test", echoPort)
	if reply != 0 {
		t.Fatalf("SOCKS5 allow reply = %d", reply)
	}
	assertEcho(t, connection, "socks5-ok")
	connection.Close()
	if want := fmt.Sprintf("93.184.216.34:%d", echoPort); recorder.lastAddress() != want {
		t.Errorf("dialed %q, want %q", recorder.lastAddress(), want)
	}
	for _, testCase := range []struct {
		host string
		port int
		code byte
	}{{"blocked.test", 443, 0x02}, {"unresolved.test", 443, 0x04}, {"127.0.0.1", 80, 0x02}} {
		if _, code := dialSOCKS5(t, proxy.SOCKS5Address().String(), testCase.host, testCase.port); code != testCase.code {
			t.Errorf("SOCKS5 %s reply = %d, want %d", testCase.host, code, testCase.code)
		}
	}
	decisions := readAuditDecisions(t, proxy.config.AuditPath)
	if len(decisions) != 4 {
		t.Fatalf("decisions = %d, want 4", len(decisions))
	}
	if decisions[0].Decision != DecisionAllow || decisions[0].Protocol != ProtocolSOCKS5 || decisions[0].Host != "allowed.test" || decisions[0].Port != echoPort || decisions[0].ResolvedIP != "93.184.216.34" {
		t.Errorf("allow decision = %+v", decisions[0])
	}
	if decisions[1].Decision != DecisionDeny || decisions[1].Reason != ReasonNotApproved || decisions[2].Decision != DecisionResolveFailed || decisions[3].Decision != DecisionDeny || decisions[3].Reason != ReasonNeverListed {
		t.Errorf("later decisions = %+v", decisions[1:])
	}
}

func TestProxyCaptureConnectForwardsMarker(t *testing.T) {
	recordingListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen recording: %v", err)
	}
	defer recordingListener.Close()
	type capturedRequest struct{ method, target, token, taskID string }
	captured := make(chan capturedRequest, 1)
	go func() {
		connection, acceptErr := recordingListener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		request, readErr := http.ReadRequest(reader)
		if readErr != nil {
			return
		}
		captured <- capturedRequest{request.Method, request.RequestURI, request.Header.Get(CaptureTokenHeader), request.Header.Get(CaptureTaskHeader)}
		_, _ = io.WriteString(connection, "HTTP/1.1 200 Connection Established\r\n\r\n")
		echo := make([]byte, 5)
		if _, readErr := io.ReadFull(reader, echo); readErr == nil {
			_, _ = connection.Write(echo)
		}
	}()
	resolver := newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}}, nil)
	proxy := startTestProxy(t, &EgressPolicy{TaskID: "42", Domains: []string{"allowed.test"}, Resolver: resolver}, func(config *ProxyConfig) {
		config.CaptureUpstream = "http://" + recordingListener.Addr().String()
		config.CaptureToken = "capture-secret"
	}, func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, errors.New("front proxy must not dial targets during capture")
	})
	connection, status, body := dialHTTPProxyConnect(t, proxy.HTTPAddress().String(), "allowed.test:443", nil)
	if status != http.StatusOK {
		connection.Close()
		t.Fatalf("CONNECT = %d %q", status, body)
	}
	defer connection.Close()
	assertEcho(t, connection, "hello")
	select {
	case request := <-captured:
		if request.method != http.MethodConnect || request.target != "allowed.test:443" || request.token != "capture-secret" || request.taskID != "42" {
			t.Errorf("captured = %+v", request)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("recording proxy did not receive CONNECT")
	}
	if decisions := readAuditDecisions(t, proxy.config.AuditPath); len(decisions) != 1 || decisions[0].Decision != DecisionAllow {
		t.Errorf("decisions = %+v", decisions)
	}
}

func TestProxyCapturePlainForwardsMarker(t *testing.T) {
	type capturedRequest struct{ method, uri, token, taskID string }
	captured := make(chan capturedRequest, 1)
	recordingServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		captured <- capturedRequest{request.Method, request.RequestURI, request.Header.Get(CaptureTokenHeader), request.Header.Get(CaptureTaskHeader)}
		_, _ = io.WriteString(writer, "recorded-response")
	}))
	defer recordingServer.Close()
	resolver := newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}}, nil)
	proxy := startTestProxy(t, &EgressPolicy{TaskID: "7", Domains: []string{"allowed.test"}, Resolver: resolver}, func(config *ProxyConfig) {
		config.CaptureUpstream = recordingServer.URL
		config.CaptureToken = "capture-secret"
	}, nil)
	proxyURL := &url.URL{Scheme: "http", Host: proxy.HTTPAddress().String()}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}
	response, err := client.Get("http://allowed.test/capture")
	if err != nil {
		t.Fatalf("GET capture: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "recorded-response" {
		t.Errorf("capture response = %d %q", response.StatusCode, string(body))
	}
	select {
	case request := <-captured:
		if request.method != http.MethodGet || request.uri != "http://allowed.test/capture" || request.token != "capture-secret" || request.taskID != "7" {
			t.Errorf("captured plain = %+v", request)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("recording proxy did not receive plain request")
	}
	if decisions := readAuditDecisions(t, proxy.config.AuditPath); len(decisions) != 1 || decisions[0].Decision != DecisionAllow || decisions[0].Port != 80 {
		t.Errorf("decisions = %+v", decisions)
	}
}

func TestProxyBackLegRequiresTokenAndDialsVerifiedIP(t *testing.T) {
	resolver := newFakeResolver(map[string][]string{"allowed.test": {"93.184.216.34"}}, nil)
	echoAddress := startEchoServer(t)
	echoPort := portOf(t, echoAddress)
	recorder := &dialRecorder{target: echoAddress}
	proxy := startTestProxy(t, &EgressPolicy{TaskID: "9", Domains: []string{"allowed.test"}, Resolver: resolver}, func(config *ProxyConfig) {
		config.CaptureToken = "capture-secret"
	}, recorder.dialContext)
	if proxy.BackLegAddress() == nil {
		t.Fatal("back-leg listener not started")
	}
	unauthorized, status, _ := dialHTTPProxyConnect(t, proxy.BackLegAddress().String(), fmt.Sprintf("allowed.test:%d", echoPort), nil)
	unauthorized.Close()
	if status != http.StatusUnauthorized {
		t.Errorf("back-leg without token = %d, want 401", status)
	}
	connection, status, body := dialHTTPProxyConnect(t, proxy.BackLegAddress().String(), fmt.Sprintf("allowed.test:%d", echoPort), map[string]string{CaptureTokenHeader: "capture-secret"})
	if status != http.StatusOK {
		connection.Close()
		t.Fatalf("back-leg = %d %q", status, body)
	}
	defer connection.Close()
	assertEcho(t, connection, "backleg")
	if want := fmt.Sprintf("93.184.216.34:%d", echoPort); recorder.lastAddress() != want {
		t.Errorf("back-leg dialed %q, want %q", recorder.lastAddress(), want)
	}
	decisions := readAuditDecisions(t, proxy.config.AuditPath)
	if len(decisions) != 2 {
		t.Fatalf("decisions = %d, want 2", len(decisions))
	}
	if decisions[0].Decision != DecisionDeny || decisions[0].Reason != ReasonUnauthorized || decisions[0].Protocol != ProtocolBackLeg {
		t.Errorf("unauthorized decision = %+v", decisions[0])
	}
	if decisions[1].Decision != DecisionAllow || decisions[1].Protocol != ProtocolBackLeg || decisions[1].Host != "allowed.test" || decisions[1].ResolvedIP != "93.184.216.34" {
		t.Errorf("allow decision = %+v", decisions[1])
	}
}

func TestNewProxyRejectsInvalidConfig(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "egress.jsonl")
	if _, err := NewProxy(ProxyConfig{AuditPath: auditPath, Policy: &EgressPolicy{Domains: []string{"bad,domain"}}}); err == nil {
		t.Error("NewProxy accepted invalid policy")
	}
	policy := &EgressPolicy{Domains: []string{"allowed.test"}}
	if _, err := NewProxy(ProxyConfig{AuditPath: auditPath, Policy: policy, CaptureUpstream: "http://127.0.0.1:9999"}); err == nil {
		t.Error("NewProxy accepted capture upstream without token")
	}
	if _, err := NewProxy(ProxyConfig{AuditPath: auditPath, Policy: policy, CaptureUpstream: "ftp://127.0.0.1:9999", CaptureToken: "token"}); err == nil {
		t.Error("NewProxy accepted non-http capture upstream")
	}
	proxy, err := NewProxy(ProxyConfig{HTTPAddr: "127.0.0.1:0", SOCKS5Addr: "127.0.0.1:0", BackLegAddr: "127.0.0.1:0", AuditPath: auditPath, Policy: policy})
	if err != nil {
		t.Fatalf("NewProxy valid: %v", err)
	}
	if err := proxy.Close(); err != nil {
		t.Errorf("Close never-started proxy: %v", err)
	}
}
