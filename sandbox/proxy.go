package sandbox

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type proxyRole int

const (
	frontRole proxyRole = iota
	backLegRole
)

var errUnsupportedAddressType = errors.New("unsupported SOCKS5 address type")

type Proxy struct {
	config          ProxyConfig
	policy          *EgressPolicy
	audit           *auditLogger
	captureUpstream *url.URL
	dialContext     func(ctx context.Context, network, address string) (net.Conn, error)

	httpListener    net.Listener
	socksListener   net.Listener
	backLegListener net.Listener
	httpServer      *http.Server
	backLegServer   *http.Server
	closeMutex      sync.Mutex
	closing         atomic.Bool
	closed          bool
	serveWaitGroup  sync.WaitGroup
}

type auditLogger struct {
	mutex sync.Mutex
	file  *os.File
	path  string
}

type bufferedConnection struct {
	net.Conn
	reader *bufio.Reader
}

func (connection *bufferedConnection) Read(buffer []byte) (int, error) {
	return connection.reader.Read(buffer)
}

func (connection *bufferedConnection) CloseWrite() error {
	if closeWriter, ok := connection.Conn.(interface{ CloseWrite() error }); ok {
		return closeWriter.CloseWrite()
	}
	return connection.Conn.Close()
}

// NewProxy validates the policy and capture configuration and opens the audit log.
func NewProxy(config ProxyConfig) (*Proxy, error) {
	if strings.TrimSpace(config.HTTPAddr) == "" {
		config.HTTPAddr = ":3128"
	}
	if strings.TrimSpace(config.SOCKS5Addr) == "" {
		config.SOCKS5Addr = ":1080"
	}
	if strings.TrimSpace(config.BackLegAddr) == "" {
		config.BackLegAddr = ":3129"
	}
	if strings.TrimSpace(config.AuditPath) == "" {
		config.AuditPath = "egress.jsonl"
	}
	config.CaptureUpstream = strings.TrimSpace(config.CaptureUpstream)
	config.CaptureToken = strings.TrimSpace(config.CaptureToken)
	policy := config.Policy
	if policy == nil {
		policy = &EgressPolicy{}
	}
	if err := policy.Compile(); err != nil {
		return nil, fmt.Errorf("compile egress policy: %w", err)
	}
	var captureUpstream *url.URL
	if config.CaptureUpstream != "" {
		raw := config.CaptureUpstream
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" || parsed.Hostname() == "" {
			return nil, fmt.Errorf("invalid capture upstream %q", config.CaptureUpstream)
		}
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("capture upstream must use http or https: %q", config.CaptureUpstream)
		}
		if config.CaptureToken == "" {
			return nil, errors.New("capture token is required when capture upstream is configured")
		}
		captureUpstream = parsed
	}
	audit, err := openAuditLogger(config.AuditPath)
	if err != nil {
		return nil, err
	}
	return &Proxy{config: config, policy: policy, audit: audit, captureUpstream: captureUpstream}, nil
}

// Start binds the HTTP CONNECT, SOCKS5 and back-leg listeners.
func (proxy *Proxy) Start() error {
	proxy.closeMutex.Lock()
	if proxy.closed || proxy.httpListener != nil {
		proxy.closeMutex.Unlock()
		return errors.New("proxy is already started or closed")
	}
	proxy.closeMutex.Unlock()
	httpListener, err := net.Listen("tcp", proxy.config.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen HTTP proxy %s: %w", proxy.config.HTTPAddr, err)
	}
	socksListener, err := net.Listen("tcp", proxy.config.SOCKS5Addr)
	if err != nil {
		httpListener.Close()
		return fmt.Errorf("listen SOCKS5 proxy %s: %w", proxy.config.SOCKS5Addr, err)
	}
	var backLegListener net.Listener
	if strings.TrimSpace(proxy.config.BackLegAddr) != "" {
		backLegListener, err = net.Listen("tcp", proxy.config.BackLegAddr)
		if err != nil {
			httpListener.Close()
			socksListener.Close()
			return fmt.Errorf("listen back-leg proxy %s: %w", proxy.config.BackLegAddr, err)
		}
	}
	httpServer := &http.Server{
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			proxy.handleHTTPRequest(frontRole, writer, request)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	var backLegServer *http.Server
	if backLegListener != nil {
		backLegServer = &http.Server{
			Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				proxy.handleHTTPRequest(backLegRole, writer, request)
			}),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       90 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
	}
	proxy.closeMutex.Lock()
	proxy.httpListener = httpListener
	proxy.socksListener = socksListener
	proxy.backLegListener = backLegListener
	proxy.httpServer = httpServer
	proxy.backLegServer = backLegServer
	proxy.closeMutex.Unlock()
	proxy.serveWaitGroup.Add(2)
	if backLegServer != nil {
		proxy.serveWaitGroup.Add(1)
	}
	go func() {
		defer proxy.serveWaitGroup.Done()
		if err := httpServer.Serve(httpListener); err != nil && !errors.Is(err, http.ErrServerClosed) && !proxy.closing.Load() {
			log.Printf("[egress-proxy] HTTP proxy server stopped: %v", err)
		}
	}()
	if backLegServer != nil {
		go func() {
			defer proxy.serveWaitGroup.Done()
			if err := backLegServer.Serve(backLegListener); err != nil && !errors.Is(err, http.ErrServerClosed) && !proxy.closing.Load() {
				log.Printf("[egress-proxy] back-leg proxy server stopped: %v", err)
			}
		}()
	}
	go proxy.serveSOCKS5(socksListener)
	return nil
}

func (proxy *Proxy) HTTPAddress() net.Addr {
	proxy.closeMutex.Lock()
	defer proxy.closeMutex.Unlock()
	if proxy.httpListener == nil {
		return nil
	}
	return proxy.httpListener.Addr()
}

func (proxy *Proxy) SOCKS5Address() net.Addr {
	proxy.closeMutex.Lock()
	defer proxy.closeMutex.Unlock()
	if proxy.socksListener == nil {
		return nil
	}
	return proxy.socksListener.Addr()
}

func (proxy *Proxy) BackLegAddress() net.Addr {
	proxy.closeMutex.Lock()
	defer proxy.closeMutex.Unlock()
	if proxy.backLegListener == nil {
		return nil
	}
	return proxy.backLegListener.Addr()
}

func (proxy *Proxy) Close() error {
	proxy.closeMutex.Lock()
	if proxy.closed {
		proxy.closeMutex.Unlock()
		return nil
	}
	proxy.closed = true
	proxy.closing.Store(true)
	httpServer := proxy.httpServer
	backLegServer := proxy.backLegServer
	socksListener := proxy.socksListener
	audit := proxy.audit
	proxy.closeMutex.Unlock()
	var closeErrors []error
	shutdownContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if httpServer != nil {
		if err := httpServer.Shutdown(shutdownContext); err != nil {
			closeErrors = append(closeErrors, err)
		}
	}
	if backLegServer != nil {
		if err := backLegServer.Shutdown(shutdownContext); err != nil {
			closeErrors = append(closeErrors, err)
		}
	}
	cancel()
	if socksListener != nil {
		if err := socksListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErrors = append(closeErrors, err)
		}
	}
	proxy.serveWaitGroup.Wait()
	if audit != nil {
		if err := audit.close(); err != nil {
			closeErrors = append(closeErrors, err)
		}
	}
	return errors.Join(closeErrors...)
}

func openAuditLogger(path string) (*auditLogger, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "egress.jsonl"
	}
	directory := filepath.Dir(path)
	if directory != "." && directory != "" {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return nil, fmt.Errorf("create audit directory %s: %w", directory, err)
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open egress audit log %s: %w", path, err)
	}
	return &auditLogger{file: file, path: path}, nil
}

func (logger *auditLogger) log(decision EgressDecision) {
	line, err := json.Marshal(decision)
	if err != nil {
		log.Printf("[egress-proxy] marshal audit decision: %v", err)
		return
	}
	line = append(line, '\n')
	logger.mutex.Lock()
	defer logger.mutex.Unlock()
	if _, err := logger.file.Write(line); err != nil {
		log.Printf("[egress-proxy] write audit log %s: %v", logger.path, err)
	}
}

func (logger *auditLogger) close() error {
	logger.mutex.Lock()
	defer logger.mutex.Unlock()
	return logger.file.Close()
}

func (proxy *Proxy) evaluate(ctx context.Context, host string, port int, protocol string) (EgressDecision, []netip.Addr) {
	decision, verified := proxy.policy.CheckTarget(ctx, host, port, protocol)
	proxy.audit.log(decision)
	return decision, verified
}

func (proxy *Proxy) protocolFor(role proxyRole) string {
	if role == backLegRole {
		return ProtocolBackLeg
	}
	return ProtocolHTTP
}

func (proxy *Proxy) handleHTTPRequest(role proxyRole, writer http.ResponseWriter, request *http.Request) {
	if role == backLegRole && !proxy.authorizeBackLeg(request) {
		decision := EgressDecision{Timestamp: time.Now().UTC(), Host: request.Host, Protocol: ProtocolBackLeg, Decision: DecisionDeny, Reason: ReasonUnauthorized}
		proxy.audit.log(decision)
		writer.Header().Set("WWW-Authenticate", `Bearer realm="imtrex-egress"`)
		http.Error(writer, "unauthorized", http.StatusUnauthorized)
		return
	}
	if request.Method == http.MethodConnect {
		proxy.handleHTTPConnect(role, writer, request)
		return
	}
	proxy.handleHTTPPlain(role, writer, request)
}

func (proxy *Proxy) authorizeBackLeg(request *http.Request) bool {
	expected := proxy.config.CaptureToken
	if expected == "" {
		return true
	}
	provided := strings.TrimSpace(request.Header.Get(CaptureTokenHeader))
	if provided == "" {
		provided = bearerToken(request.Header.Get("Proxy-Authorization"))
	}
	if provided == "" {
		authorization := strings.TrimSpace(request.Header.Get("Proxy-Authorization"))
		if len(authorization) > 6 && strings.EqualFold(authorization[:6], "Basic ") {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authorization[6:]))
			if err == nil {
				credentials := string(decoded)
				if _, password, found := strings.Cut(credentials, ":"); found {
					provided = password
				} else {
					provided = credentials
				}
			}
		}
	}
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func bearerToken(headerValue string) string {
	headerValue = strings.TrimSpace(headerValue)
	if len(headerValue) < 7 || !strings.EqualFold(headerValue[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(headerValue[7:])
}

func writeResolveFailed(writer http.ResponseWriter) {
	writer.Header().Set("X-Imtrex-Egress-Error", ResolveFailedCode)
	writer.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(writer, ResolveFailedCode+"\n")
}

func writePolicyDenied(writer http.ResponseWriter, decision EgressDecision) {
	status := http.StatusForbidden
	if decision.Reason == ReasonInvalidTarget {
		status = http.StatusBadRequest
	}
	http.Error(writer, "egress denied: "+decision.Reason, status)
}

func (proxy *Proxy) handleHTTPConnect(role proxyRole, writer http.ResponseWriter, request *http.Request) {
	protocol := proxy.protocolFor(role)
	target := strings.TrimSpace(request.RequestURI)
	if target == "" || strings.HasPrefix(target, "/") {
		target = strings.TrimSpace(request.Host)
	}
	if target == "" && request.URL != nil {
		target = request.URL.Host
	}
	host, port, err := parseHostPort(target)
	if err != nil {
		decision := EgressDecision{Timestamp: time.Now().UTC(), Host: target, Protocol: protocol, Decision: DecisionDeny, Reason: ReasonInvalidTarget}
		proxy.audit.log(decision)
		http.Error(writer, "invalid target", http.StatusBadRequest)
		return
	}
	decision, verified := proxy.evaluate(request.Context(), host, port, protocol)
	switch decision.Decision {
	case DecisionResolveFailed:
		writeResolveFailed(writer)
		return
	case DecisionDeny:
		writePolicyDenied(writer, decision)
		return
	}
	var upstream net.Conn
	if role == frontRole && proxy.captureUpstream != nil {
		upstream, err = proxy.connectCaptureUpstream(request.Context(), net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			http.Error(writer, "capture upstream unavailable", http.StatusBadGateway)
			return
		}
	} else {
		upstream, err = proxy.dialVerified(request.Context(), verified, port)
		if err != nil {
			http.Error(writer, "egress dial failed", http.StatusBadGateway)
			return
		}
	}
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(writer, "connection hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConnection, buffered, err := hijacker.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if _, err := io.WriteString(clientConnection, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConnection.Close()
		upstream.Close()
		return
	}
	if buffered != nil && buffered.Reader != nil {
		clientConnection = &bufferedConnection{Conn: clientConnection, reader: buffered.Reader}
	}
	spliceTunnel(clientConnection, upstream)
}

func (proxy *Proxy) handleHTTPPlain(role proxyRole, writer http.ResponseWriter, request *http.Request) {
	protocol := proxy.protocolFor(role)
	targetURL, host, port, err := plainHTTPTarget(request)
	if err != nil {
		decision := EgressDecision{Timestamp: time.Now().UTC(), Host: request.Host, Protocol: protocol, Decision: DecisionDeny, Reason: ReasonInvalidTarget}
		proxy.audit.log(decision)
		http.Error(writer, "invalid target", http.StatusBadRequest)
		return
	}
	decision, verified := proxy.evaluate(request.Context(), host, port, protocol)
	switch decision.Decision {
	case DecisionResolveFailed:
		writeResolveFailed(writer)
		return
	case DecisionDeny:
		writePolicyDenied(writer, decision)
		return
	}
	outbound := request.Clone(request.Context())
	outbound.RequestURI = ""
	outbound.URL = cloneURL(targetURL)
	outbound.Header = request.Header.Clone()
	stripHopByHopHeaders(outbound.Header)
	transport := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()
	if role == frontRole && proxy.captureUpstream != nil {
		outbound.Header.Set(CaptureTokenHeader, proxy.config.CaptureToken)
		outbound.Header.Set(CaptureTaskHeader, strconv.FormatInt(proxy.policy.TaskID, 10))
		transport.Proxy = http.ProxyURL(proxy.captureUpstream)
		transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	} else {
		verifiedAddresses := verified
		transport.DialContext = func(dialContext context.Context, network, _ string) (net.Conn, error) {
			return proxy.dialVerified(dialContext, verifiedAddresses, port)
		}
	}
	response, err := transport.RoundTrip(outbound)
	if err != nil {
		http.Error(writer, "egress dial failed", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	copyResponseHeaders(writer.Header(), response.Header)
	writer.WriteHeader(response.StatusCode)
	_, _ = io.Copy(writer, response.Body)
}

func (proxy *Proxy) dialVerified(ctx context.Context, verified []netip.Addr, port int) (net.Conn, error) {
	dialContext := proxy.dialContext
	if dialContext == nil {
		dialContext = defaultDialer.DialContext
	}
	return dialVerifiedWith(ctx, verified, port, dialContext)
}

func (proxy *Proxy) connectCaptureUpstream(ctx context.Context, targetAddress string) (net.Conn, error) {
	connection, err := proxy.dialCaptureUpstream(ctx)
	if err != nil {
		return nil, err
	}
	requestText := "CONNECT " + targetAddress + " HTTP/1.1\r\nHost: " + targetAddress + "\r\n" +
		CaptureTokenHeader + ": " + proxy.config.CaptureToken + "\r\n" +
		CaptureTaskHeader + ": " + strconv.FormatInt(proxy.policy.TaskID, 10) + "\r\n\r\n"
	if _, err := io.WriteString(connection, requestText); err != nil {
		connection.Close()
		return nil, err
	}
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		connection.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		connection.Close()
		return nil, fmt.Errorf("capture upstream returned status %d", response.StatusCode)
	}
	return &bufferedConnection{Conn: connection, reader: reader}, nil
}

func (proxy *Proxy) dialCaptureUpstream(ctx context.Context) (net.Conn, error) {
	upstream := proxy.captureUpstream
	host := upstream.Hostname()
	port := upstream.Port()
	if port == "" {
		if strings.EqualFold(upstream.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(upstream.Scheme, "https") {
		tlsConnection := tls.Client(connection, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tlsConnection.HandshakeContext(ctx); err != nil {
			connection.Close()
			return nil, err
		}
		return tlsConnection, nil
	}
	return connection, nil
}

func (proxy *Proxy) serveSOCKS5(listener net.Listener) {
	defer proxy.serveWaitGroup.Done()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if proxy.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("[egress-proxy] accept SOCKS5 connection: %v", err)
			continue
		}
		go proxy.handleSOCKS5Connection(connection)
	}
}

func (proxy *Proxy) handleSOCKS5Connection(connection net.Conn) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(connection, greeting); err != nil || greeting[0] != 5 {
		return
	}
	methodCount := int(greeting[1])
	if methodCount == 0 {
		return
	}
	methods := make([]byte, methodCount)
	if _, err := io.ReadFull(connection, methods); err != nil {
		return
	}
	noAuthOffered := false
	for _, method := range methods {
		if method == 0 {
			noAuthOffered = true
			break
		}
	}
	if !noAuthOffered {
		_, _ = connection.Write([]byte{5, 0xff})
		return
	}
	if _, err := connection.Write([]byte{5, 0}); err != nil {
		return
	}
	requestHeader := make([]byte, 4)
	if _, err := io.ReadFull(connection, requestHeader); err != nil {
		return
	}
	if requestHeader[0] != 5 {
		return
	}
	if requestHeader[1] != 1 {
		_ = writeSOCKS5Reply(connection, 0x07)
		return
	}
	if requestHeader[2] != 0 {
		return
	}
	host, err := readSOCKS5Host(connection, requestHeader[3])
	if err != nil {
		if errors.Is(err, errUnsupportedAddressType) {
			_ = writeSOCKS5Reply(connection, 0x08)
		}
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(connection, portBytes); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	requestContext, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	decision, verified := proxy.evaluate(requestContext, host, port, ProtocolSOCKS5)
	switch decision.Decision {
	case DecisionResolveFailed:
		_ = writeSOCKS5Reply(connection, 0x04)
		return
	case DecisionDeny:
		_ = writeSOCKS5Reply(connection, 0x02)
		return
	}
	upstream, err := proxy.dialVerified(requestContext, verified, port)
	if err != nil {
		_ = writeSOCKS5Reply(connection, 0x05)
		return
	}
	if err := writeSOCKS5Reply(connection, 0); err != nil {
		upstream.Close()
		return
	}
	_ = connection.SetDeadline(time.Time{})
	spliceTunnel(connection, upstream)
}

func readSOCKS5Host(connection net.Conn, addressType byte) (string, error) {
	switch addressType {
	case 0x01:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(connection, raw); err != nil {
			return "", err
		}
		return netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]}).String(), nil
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(connection, length); err != nil {
			return "", err
		}
		if length[0] == 0 {
			return "", errors.New("empty SOCKS5 domain")
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(connection, raw); err != nil {
			return "", err
		}
		return string(raw), nil
	case 0x04:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(connection, raw); err != nil {
			return "", err
		}
		var address [16]byte
		copy(address[:], raw)
		return netip.AddrFrom16(address).String(), nil
	default:
		return "", errUnsupportedAddressType
	}
}

func writeSOCKS5Reply(connection net.Conn, reply byte) error {
	_, err := connection.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func parseHostPort(raw string) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty target")
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, fmt.Errorf("target must be host:port: %q", raw)
	}
	if host == "" {
		return "", 0, errors.New("target host is empty")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid target port %q", portText)
	}
	return host, port, nil
}

func plainHTTPTarget(request *http.Request) (*url.URL, string, int, error) {
	if request.URL != nil && request.URL.IsAbs() && request.URL.Host != "" {
		scheme := strings.ToLower(request.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, "", 0, fmt.Errorf("unsupported scheme %q", scheme)
		}
		host := request.URL.Hostname()
		if host == "" {
			return nil, "", 0, errors.New("missing target host")
		}
		port := 0
		if portText := request.URL.Port(); portText != "" {
			value, err := strconv.Atoi(portText)
			if err != nil || value < 1 || value > 65535 {
				return nil, "", 0, fmt.Errorf("invalid target port %q", portText)
			}
			port = value
		} else if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		return request.URL, host, port, nil
	}
	if request.Host == "" {
		return nil, "", 0, errors.New("missing target host")
	}
	host := request.Host
	port := 80
	if parsedHost, portText, err := net.SplitHostPort(request.Host); err == nil {
		value, convErr := strconv.Atoi(portText)
		if convErr != nil || value < 1 || value > 65535 {
			return nil, "", 0, fmt.Errorf("invalid target port %q", portText)
		}
		host = parsedHost
		port = value
	} else {
		host = strings.Trim(request.Host, "[]")
	}
	path := "/"
	rawQuery := ""
	if request.URL != nil {
		if request.URL.Path != "" {
			path = request.URL.Path
		}
		rawQuery = request.URL.RawQuery
	}
	targetURL := &url.URL{Scheme: "http", Host: request.Host, Path: path, RawQuery: rawQuery}
	return targetURL, host, port, nil
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return nil
	}
	copyURL := *source
	return &copyURL
}

func stripHopByHopHeaders(header http.Header) {
	for _, connectionValue := range header.Values("Connection") {
		for _, token := range strings.Split(connectionValue, ",") {
			if name := strings.TrimSpace(token); name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
		CaptureTokenHeader, CaptureTaskHeader,
	} {
		header.Del(name)
	}
}

func copyResponseHeaders(destination http.Header, source http.Header) {
	filtered := source.Clone()
	stripHopByHopHeaders(filtered)
	for key, values := range filtered {
		for _, value := range values {
			destination.Add(key, value)
		}
	}
}

func spliceTunnel(left net.Conn, right net.Conn) {
	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	go func() {
		defer waitGroup.Done()
		_, _ = io.Copy(right, left)
		closeWrite(right)
	}()
	go func() {
		defer waitGroup.Done()
		_, _ = io.Copy(left, right)
		closeWrite(left)
	}()
	waitGroup.Wait()
	_ = left.Close()
	_ = right.Close()
}

func closeWrite(connection net.Conn) {
	if closeWriter, ok := connection.(interface{ CloseWrite() error }); ok {
		_ = closeWriter.CloseWrite()
		return
	}
	_ = connection.Close()
}
