package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/egress"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
)

type ActivationReport struct {
	Saved       bool `json:"saved"`
	Recorder    bool `json:"recorder"`
	BrowserSync bool `json:"browser_sync"`
	Agents      bool `json:"agents"`
}

type CheckResult struct {
	OK       bool   `json:"ok"`
	EgressIP string `json:"egress_ip,omitempty"`
	Error    string `json:"error,omitempty"`
}

const (
	proxyCheckTimeout         = 15 * time.Second
	maxProxyCheckIPBytes      = 64
	maxProxyCheckBodyBytes    = 64 << 10
	proxyCheckResponseTimeout = 15 * time.Second
)

var (
	errProxyCheckInvalidURL = errors.New("invalid proxy check URL")
	errProxyCheckConnect    = errors.New("proxy connection failed")
	errProxyCheckAuth       = errors.New("proxy authentication failed")
	errProxyCheckHandshake  = errors.New("proxy handshake failed")
	errProxyCheckTimeout    = errors.New("proxy check timed out")
	errProxyCheckResponse   = errors.New("invalid proxy check response")
	errProxyCheckRedirect   = errors.New("proxy check redirects are not allowed")
	errProxyCheckTooLarge   = errors.New("proxy check response is too large")
)

type proxyPoolService struct {
	server *Server
}

type proxyPoolCheckKey struct {
	server *Server
	id     string
}

var (
	proxyPoolChecksMu sync.Mutex
	proxyPoolChecks   = map[proxyPoolCheckKey]struct{}{}
)

func newProxyPoolService(server *Server) *proxyPoolService {
	return &proxyPoolService{server: server}
}

func translateProxyPoolError(err error) error {
	switch {
	case errors.Is(err, db.ErrProxyPoolNotFound):
		return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error()}
	case errors.Is(err, db.ErrProxyPoolDuplicate),
		errors.Is(err, db.ErrProxyPoolActive),
		errors.Is(err, db.ErrProxyPoolDisabled),
		errors.Is(err, db.ErrProxyPoolEdited):
		return &api.ServiceError{Kind: api.ErrConflict, Message: err.Error()}
	default:
		return &api.ServiceError{Cause: err}
	}
}

func (service *proxyPoolService) ListProxyPool(ctx context.Context) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	entries, err := pg.ListProxyPool(ctx)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return entries, nil
}

func (service *proxyPoolService) CreateProxyPool(ctx context.Context, req api.ProxyPoolRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	label := ""
	if req.Label != nil {
		label = strings.TrimSpace(*req.Label)
	}
	if label == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "proxy label is required"}
	}
	if req.Address == nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "proxy address is required"}
	}
	if _, err := db.NormalizeProxyAddress(*req.Address); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	entry, err := pg.CreateProxyPoolEntry(ctx, label, *req.Address, enabled)
	if err != nil {
		return nil, translateProxyPoolError(err)
	}
	return entry, nil
}

func (service *proxyPoolService) UpdateProxyPool(ctx context.Context, id string, req api.ProxyPoolRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	var label *string
	if req.Label != nil {
		trimmed := strings.TrimSpace(*req.Label)
		if trimmed == "" {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "proxy label is required"}
		}
		label = &trimmed
	}
	if req.Address != nil {
		if _, err := db.NormalizeProxyAddress(*req.Address); err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
	}
	entry, err := pg.UpdateProxyPoolEntry(ctx, id, label, req.Address, req.Enabled)
	if err != nil {
		return nil, translateProxyPoolError(err)
	}
	return entry, nil
}

func (service *proxyPoolService) DeleteProxyPool(ctx context.Context, id string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteProxyPoolEntry(ctx, id); err != nil {
		return translateProxyPoolError(err)
	}
	return nil
}

func (service *proxyPoolService) ActivateProxyPool(ctx context.Context, id string) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	entry, err := pg.ActivateProxyPoolEntry(ctx, id)
	if err != nil {
		return nil, translateProxyPoolError(err)
	}
	return applyActivatedProxy(service.server, entry.Address), nil
}

func (service *proxyPoolService) CheckProxyPool(ctx context.Context, id string) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	entry, err := pg.GetProxyPoolEntry(ctx, id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if entry == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrProxyPoolNotFound.Error()}
	}
	if !service.beginCheck(id) {
		return nil, &api.ServiceError{Kind: api.ErrConflict, Message: "a proxy check is already in progress"}
	}
	defer service.endCheck(id)
	checkURL, err := pg.GetProxyCheckURL()
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "proxy check configuration is unavailable", Cause: err}
	}
	result := runProxyPoolCheck(ctx, entry.Address, checkURL)
	if _, err := pg.RecordProxyPoolCheck(ctx, entry, result.OK, result.EgressIP); err != nil {
		return nil, translateProxyPoolError(err)
	}
	return result, nil
}

func (service *proxyPoolService) beginCheck(id string) bool {
	key := proxyPoolCheckKey{server: service.server, id: id}
	proxyPoolChecksMu.Lock()
	defer proxyPoolChecksMu.Unlock()
	if _, running := proxyPoolChecks[key]; running {
		return false
	}
	proxyPoolChecks[key] = struct{}{}
	return true
}

func (service *proxyPoolService) endCheck(id string) {
	key := proxyPoolCheckKey{server: service.server, id: id}
	proxyPoolChecksMu.Lock()
	delete(proxyPoolChecks, key)
	proxyPoolChecksMu.Unlock()
}

func applyActivatedProxy(server *Server, address string) ActivationReport {
	report := ActivationReport{Saved: true, Recorder: true, BrowserSync: true, Agents: true}
	if server == nil || server.m == nil {
		return report
	}
	manager := server.m
	manager.mu.Lock()
	manager.globalProxy = address
	manager.mu.Unlock()
	if manager.traffic != nil {
		if err := manager.traffic.SetUpstreamProxy(address); err != nil {
			report.Recorder = false
		}
	}
	report.BrowserSync = syncBrowserMCPProxyForPool(manager)
	report.Agents = rebuildAgentsForProxy(server)
	return report
}

func syncBrowserMCPProxyForPool(manager *Manager) bool {
	if manager == nil || manager.pg == nil {
		return false
	}
	servers, err := manager.pg.ListMCP()
	if err != nil {
		return false
	}
	var server *db.MCPServer
	for _, candidate := range servers {
		if candidate.Name == browserMCPName {
			server = candidate
			break
		}
	}
	if server == nil {
		return true
	}
	proxy := manager.ProxyAddr()
	cert := manager.ProxyCACert()
	args := stripProxyArgs(decodeStrSlice(server.Args))
	env := decodeStrMap(server.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	server.Args = encodeJSON(args)
	server.Env = encodeJSON(env)
	if _, err := manager.pg.SaveMCP(server); err != nil {
		return false
	}
	return true
}

func rebuildAgentsForProxy(server *Server) bool {
	server.invalidateProfileAgents()
	server.cfgMu.Lock()
	cfg, on := server.llmCfg, server.llmOn
	server.cfgMu.Unlock()
	if on {
		if err := server.applyLLM(cfg); err != nil {
			return false
		}
	}
	return true
}

func applyManualGlobalProxy(manager *Manager, raw string) error {
	if manager == nil || manager.pg == nil {
		return errors.New("database unavailable")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		if _, err := traffic.ValidateProxyURL(trimmed); err != nil {
			return errors.New("invalid proxy address")
		}
	}
	if err := manager.pg.SetGlobalProxySettingDeactivatingPool(context.Background(), trimmed); err != nil {
		return err
	}
	manager.mu.Lock()
	manager.globalProxy = trimmed
	manager.mu.Unlock()
	if manager.traffic != nil {
		if err := manager.traffic.SetUpstreamProxy(trimmed); err != nil {
			return errors.New("invalid proxy address")
		}
	}
	_ = syncBrowserMCPProxyForPool(manager)
	return nil
}

func runProxyPoolCheck(parent context.Context, address, checkURL string) CheckResult {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, proxyCheckTimeout)
	defer cancel()
	var err error
	var egressIP string
	if strings.TrimSpace(checkURL) == "" {
		err = probeProxyHandshake(ctx, address)
	} else {
		egressIP, err = probeProxyExitIP(ctx, address, checkURL)
	}
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errProxyCheckTimeout) {
			err = errProxyCheckTimeout
		}
		return CheckResult{OK: false, Error: err.Error()}
	}
	return CheckResult{OK: true, EgressIP: egressIP}
}

func proxyCheckNetworkError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errProxyCheckTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errProxyCheckTimeout
	}
	return errProxyCheckHandshake
}

func parseStoredProxy(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" {
		return nil, errProxyCheckConnect
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	switch parsed.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, errProxyCheckConnect
	}
	return parsed, nil
}

func proxyHostPort(proxyURL *url.URL) string {
	port := proxyURL.Port()
	if port == "" {
		switch proxyURL.Scheme {
		case "https":
			port = "443"
		case "socks5":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(proxyURL.Hostname(), port)
}

func probeProxyHandshake(ctx context.Context, rawAddress string) error {
	proxyURL, err := parseStoredProxy(rawAddress)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", proxyHostPort(proxyURL))
	if err != nil {
		var netErr net.Error
		if ctx.Err() != nil || (errors.As(err, &netErr) && netErr.Timeout()) {
			return errProxyCheckTimeout
		}
		return errProxyCheckConnect
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	switch proxyURL.Scheme {
	case "http":
		return nil
	case "https":
		tlsConn := tls.Client(conn, &tls.Config{ServerName: proxyURL.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if ctx.Err() != nil {
				return errProxyCheckTimeout
			}
			return proxyCheckNetworkError(err)
		}
		return nil
	case "socks5":
		return socks5AuthHandshake(conn, proxyURL)
	default:
		return errProxyCheckHandshake
	}
}

func socks5AuthHandshake(conn net.Conn, proxyURL *url.URL) error {
	method := byte(0x00)
	username, password := "", ""
	if proxyURL.User != nil {
		method = 0x02
		username = proxyURL.User.Username()
		password, _ = proxyURL.User.Password()
	}
	if _, err := conn.Write([]byte{0x05, 0x01, method}); err != nil {
		return proxyCheckNetworkError(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return proxyCheckNetworkError(err)
	}
	if reply[0] != 0x05 {
		return errProxyCheckHandshake
	}
	if reply[1] != method {
		return errProxyCheckAuth
	}
	if method == 0x00 {
		return nil
	}
	if len(username) > 255 || len(password) > 255 {
		return errProxyCheckAuth
	}
	request := make([]byte, 0, 3+len(username)+len(password))
	request = append(request, 0x01, byte(len(username)))
	request = append(request, username...)
	request = append(request, byte(len(password)))
	request = append(request, password...)
	if _, err := conn.Write(request); err != nil {
		return proxyCheckNetworkError(err)
	}
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, authReply); err != nil {
		return proxyCheckNetworkError(err)
	}
	if authReply[0] != 0x01 || authReply[1] != 0x00 {
		return errProxyCheckAuth
	}
	return nil
}

type socks5Dialer struct {
	proxy *url.URL
}

func (dialer socks5Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errProxyCheckHandshake
	}
	baseDialer := &net.Dialer{}
	conn, err := baseDialer.DialContext(ctx, "tcp", proxyHostPort(dialer.proxy))
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, errProxyCheckTimeout
		}
		return nil, errProxyCheckConnect
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := socks5AuthHandshake(conn, dialer.proxy); err != nil {
		conn.Close()
		return nil, err
	}
	if err := socks5ConnectRequest(conn, address); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func socks5ConnectRequest(conn net.Conn, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return errProxyCheckHandshake
	}
	portNumber, err := strconv.Atoi(portText)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return errProxyCheckHandshake
	}
	request := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			request = append(request, 0x01)
			request = append(request, ipv4...)
		} else if ipv6 := ip.To16(); ipv6 != nil {
			request = append(request, 0x04)
			request = append(request, ipv6...)
		} else {
			return errProxyCheckHandshake
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errProxyCheckHandshake
		}
		request = append(request, 0x03, byte(len(host)))
		request = append(request, host...)
	}
	request = append(request, byte(portNumber>>8), byte(portNumber))
	if _, err := conn.Write(request); err != nil {
		return proxyCheckNetworkError(err)
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return proxyCheckNetworkError(err)
	}
	if header[0] != 0x05 || header[1] != 0x00 {
		return errProxyCheckHandshake
	}
	skip := 0
	switch header[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return proxyCheckNetworkError(err)
		}
		skip = int(length[0])
	default:
		return errProxyCheckHandshake
	}
	tail := make([]byte, skip+2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		return proxyCheckNetworkError(err)
	}
	return nil
}

func validateProxyCheckURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil || trimmed == "" || parsed.User != nil || parsed.Hostname() == "" {
		return "", errProxyCheckInvalidURL
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errProxyCheckInvalidURL
	}
	return parsed.String(), nil
}

func proxyCheckTransport(proxyURL *url.URL) (*http.Transport, error) {
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: proxyCheckResponseTimeout}).DialContext,
		TLSHandshakeTimeout:   proxyCheckResponseTimeout,
		ResponseHeaderTimeout: proxyCheckResponseTimeout,
		DisableKeepAlives:     true,
	}
	switch proxyURL.Scheme {
	case "http", "https":
		transport.Proxy = http.ProxyURL(proxyURL)
	case "socks5":
		transport.DialContext = socks5Dialer{proxy: proxyURL}.DialContext
	default:
		return nil, errProxyCheckConnect
	}
	return transport, nil
}

func probeProxyExitIP(ctx context.Context, rawProxy, rawCheckURL string) (string, error) {
	checkURL, err := validateProxyCheckURL(rawCheckURL)
	if err != nil {
		return "", err
	}
	proxyURL, err := parseStoredProxy(rawProxy)
	if err != nil {
		return "", err
	}
	transport, err := proxyCheckTransport(proxyURL)
	if err != nil {
		return "", err
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, checkURL, nil)
	if err != nil {
		return "", errProxyCheckInvalidURL
	}
	request.Header.Set("Accept", "*/*")
	release, err := egress.Default().Acquire(ctx, checkURL)
	if err != nil {
		if ctx.Err() != nil {
			return "", errProxyCheckTimeout
		}
		return "", errProxyCheckResponse
	}
	defer release()
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return "", errProxyCheckTimeout
		}
		switch {
		case errors.Is(err, errProxyCheckTimeout):
			return "", errProxyCheckTimeout
		case errors.Is(err, errProxyCheckAuth):
			return "", errProxyCheckAuth
		case errors.Is(err, errProxyCheckHandshake):
			return "", errProxyCheckHandshake
		default:
			return "", errProxyCheckConnect
		}
	}
	defer response.Body.Close()
	egress.Default().Observe(checkURL, response.StatusCode)
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return "", errProxyCheckRedirect
	}
	if response.StatusCode != http.StatusOK {
		return "", errProxyCheckResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxProxyCheckBodyBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return "", errProxyCheckTimeout
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "", errProxyCheckTimeout
		}
		return "", errProxyCheckResponse
	}
	if len(body) > maxProxyCheckBodyBytes {
		return "", errProxyCheckTooLarge
	}
	trimmed := strings.TrimSpace(string(body))
	if len(trimmed) == 0 || len(trimmed) > maxProxyCheckIPBytes {
		return "", errProxyCheckResponse
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return "", errProxyCheckResponse
	}
	return ip.String(), nil
}
