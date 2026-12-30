package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/intercept"
	"github.com/RabbITCybErSeC/IMTREX/sandbox"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
)

const (
	maxReplayResponseBytes = 32 << 20
	replayTimeout          = 30 * time.Second
	proxyProbeTimeout      = 150 * time.Millisecond
)

func (service *explorationService) ReplayTraffic(ctx context.Context, request api.TrafficReplayRequest) (map[string]any, error) {
	if service == nil || service.server == nil || service.server.m == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic replay is unavailable"}
	}
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	exchangeID := strings.TrimSpace(request.ID)
	if exchangeID == "" {
		exchangeID = strings.TrimSpace(request.ExchangeID)
	}
	method := request.Method
	if strings.ContainsAny(request.URL, "\r\n\x00") {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the replay URL contains control characters"}
	}
	rawURL := strings.TrimSpace(request.URL)
	headers := make(http.Header)
	var body []byte
	if exchangeID != "" {
		stored, err := trafficStore.LoadStoredRequest(exchangeID)
		if err != nil {
			return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
		}
		method = stored.Method
		rawURL = stored.URL
		headers = stored.Headers
		body = stored.Body
	}
	if request.Method != "" {
		method = request.Method
	}
	urlOverridden := request.URL != ""
	if urlOverridden {
		rawURL = strings.TrimSpace(request.URL)
	}
	headersOverridden := len(bytes.TrimSpace(request.Headers)) > 0
	if headersOverridden {
		parsedHeaders, err := parseReplayHeaders(request.Headers)
		if err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
		headers = parsedHeaders
	}
	if urlOverridden && !headersOverridden {
		headers.Del("Host")
	}
	if request.BodyBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(request.BodyBase64))
		if err != nil {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid body_base64", Cause: err}
		}
		body = decoded
	} else if request.Body != nil {
		body = []byte(*request.Body)
	}
	if method == "" {
		method = http.MethodGet
	}
	if !traffic.ValidHTTPMethod(method) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("invalid HTTP method %q", method)}
	}
	if rawURL == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "missing replay URL"}
	}
	if strings.ContainsAny(rawURL, "\r\n\x00") {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the replay URL contains control characters"}
	}
	targetURL, err := url.Parse(rawURL)
	if err != nil || targetURL.Host == "" || (targetURL.Scheme != "http" && targetURL.Scheme != "https") {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid replay URL"}
	}
	if err := validateReplayHeaders(headers); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	headers = headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Del(traffic.ReplayNonceHeader)
	headers.Del("Content-Length")
	hostOverride := strings.TrimSpace(headers.Get("Host"))
	headers.Del("Host")

	var gate *intercept.TargetGate
	var scope intercept.TargetScope
	if taskIDText := strings.TrimSpace(request.TaskID); taskIDText != "" {
		taskID, parseErr := strconv.ParseInt(taskIDText, 10, 64)
		if parseErr != nil || taskID <= 0 {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "task_id must be a positive integer"}
		}
		gate, scope, err = service.replayTaskContext(ctx, taskID, targetURL)
		if err != nil {
			return nil, err
		}
	}

	outbound, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	outbound.Header = headers
	if hostOverride != "" {
		outbound.Host = hostOverride
	}

	var transport http.RoundTripper
	proxyUsed := false
	if gate != nil {
		transport = gate.PinnedTransport(scope, replayTLSConfig(trafficStore))
	} else if proxyURL, reachable := reachableRecordingProxy(trafficStore); reachable {
		trafficStore.EnsureReplayNonceStripping()
		transport = &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			TLSClientConfig:     replayTLSConfig(trafficStore),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 12 * time.Second,
		}
		proxyUsed = true
	} else {
		transport = &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     replayTLSConfig(trafficStore),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 12 * time.Second,
		}
	}
	if !request.ApplyRules {
		outbound.Header.Set(traffic.ReplayNonceHeader, newReplayNonce())
	}
	if !proxyUsed {
		outbound.Header.Del(traffic.ReplayNonceHeader)
	}

	runCtx, cancel := context.WithTimeout(ctx, replayTimeout)
	defer cancel()
	outbound = outbound.WithContext(runCtx)
	client := &http.Client{
		Transport: transport,
		Timeout:   replayTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	started := time.Now()
	response, err := client.Do(outbound)
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrUpstream, Message: "replay request failed: " + err.Error(), Cause: err}
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxReplayResponseBytes))
	if err != nil {
		return nil, &api.ServiceError{Kind: api.ErrUpstream, Message: "read the replay response: " + err.Error(), Cause: err}
	}
	return map[string]any{
		"status":       response.StatusCode,
		"status_code":  response.StatusCode,
		"status_text":  response.Status,
		"headers":      response.Header,
		"body":         string(responseBody),
		"content_type": response.Header.Get("Content-Type"),
		"duration_ms":  time.Since(started).Milliseconds(),
		"method":       method,
		"url":          targetURL.String(),
		"apply_rules":  request.ApplyRules,
	}, nil
}

func (service *explorationService) ImportTrafficHAR(raw []byte) (traffic.HARImportResult, error) {
	result := traffic.HARImportResult{Errors: []string{}}
	if service == nil || service.server == nil || service.server.m == nil {
		return result, &api.ServiceError{Kind: api.ErrUnavailable, Message: "HAR import is unavailable"}
	}
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return result, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	imported, err := trafficStore.ImportHAR(raw)
	if err != nil {
		if errors.Is(err, traffic.ErrHARTooLarge) {
			return result, &api.ServiceError{Kind: api.ErrTooLarge, Message: err.Error(), Cause: err}
		}
		message := err.Error()
		if strings.HasPrefix(message, "invalid HAR") || strings.HasPrefix(message, "unsupported HAR") {
			return result, &api.ServiceError{Kind: api.ErrValidation, Message: message, Cause: err}
		}
		return result, &api.ServiceError{Cause: err}
	}
	return imported, nil
}

func (service *explorationService) ExportTrafficHAR(ctx context.Context, query api.TrafficPageQuery) ([]byte, traffic.HARExportMeta, error) {
	meta := traffic.HARExportMeta{}
	if service == nil || service.server == nil || service.server.m == nil {
		return nil, meta, &api.ServiceError{Kind: api.ErrUnavailable, Message: "HAR export is unavailable"}
	}
	trafficStore := service.server.m.Traffic()
	if trafficStore == nil {
		return nil, meta, &api.ServiceError{Kind: api.ErrNotFound, Message: "traffic disabled"}
	}
	exportQuery := traffic.HARExportQuery{
		Host:    query.Host,
		Method:  query.Method,
		Keyword: query.Keyword,
		Body:    query.Body,
		Path:    query.Path,
		Status:  query.Status,
		RespMin: query.RespMin,
		RespMax: query.RespMax,
		Sort:    query.Sort,
		Order:   query.Order,
		TaskID:  query.TaskID,
	}
	if company := strings.TrimSpace(query.Company); company != "" {
		hosts, domains, err := service.resolveCompanyTrafficFilter(ctx, company)
		if err != nil {
			return nil, meta, err
		}
		exportQuery.Company = company
		exportQuery.CompanyHosts = hosts
		exportQuery.CompanyDomains = domains
	}
	raw, meta, err := trafficStore.ExportHAR(exportQuery)
	if err != nil {
		return nil, meta, &api.ServiceError{Cause: err}
	}
	return raw, meta, nil
}

func (service *explorationService) replayTaskContext(ctx context.Context, taskID int64, targetURL *url.URL) (*intercept.TargetGate, intercept.TargetScope, error) {
	scope := intercept.TargetScope{TaskID: taskID}
	if service.server.m.pg == nil {
		return nil, scope, nil
	}
	taskText := strconv.FormatInt(taskID, 10)
	if service.server.m.ResolveTask(taskText) == nil {
		persisted, err := service.server.m.pg.GetTask(taskID)
		if err != nil {
			return nil, scope, &api.ServiceError{Cause: err}
		}
		if persisted == nil {
			return nil, scope, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
		}
	}
	gate := intercept.NewTargetGate(service.server.m.pg, nil)
	target, err := intercept.ParseURLTarget(targetURL.String())
	if err != nil {
		return nil, scope, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid replay URL: " + err.Error(), Cause: err}
	}
	decision, err := gate.CheckCoveredTarget(ctx, scope, target)
	if err != nil {
		return nil, scope, &api.ServiceError{Kind: api.ErrForbidden, Message: "target gate denied the replay: " + err.Error(), Cause: err}
	}
	if !decision.Allowed {
		return nil, scope, &api.ServiceError{Kind: api.ErrForbidden, Message: "target gate denied the replay: " + decision.Reason}
	}
	if executionSandboxRequired() {
		grants, err := service.server.m.pg.TaskScopeGrants(ctx, taskID)
		if err != nil {
			return nil, scope, &api.ServiceError{Kind: api.ErrUnavailable, Message: "could not load the task egress policy", Cause: err}
		}
		policy := &sandbox.EgressPolicy{TaskID: taskID}
		for _, grant := range grants {
			value := strings.TrimSpace(grant.Value)
			if value == "" {
				continue
			}
			switch grant.Kind {
			case "domain_suffix", "exact_domain":
				policy.Domains = append(policy.Domains, value)
			case "exact_ip", "cidr":
				policy.Networks = append(policy.Networks, value)
			}
		}
		scopeRows, queryErr := service.server.m.pg.QueryContext(ctx,
			`SELECT kind,COALESCE(domain,''),COALESCE(net::text,'') FROM task_scope
WHERE task_id=$1 AND approved_by_operator=true AND kind IN ('root_domain','subdomain','domain','ip','cidr')`, taskID)
		if queryErr != nil {
			return nil, scope, &api.ServiceError{Kind: api.ErrUnavailable, Message: "could not load the task egress scope", Cause: queryErr}
		}
		for scopeRows.Next() {
			var kind, domain, network string
			if scanErr := scopeRows.Scan(&kind, &domain, &network); scanErr != nil {
				scopeRows.Close()
				return nil, scope, &api.ServiceError{Kind: api.ErrUnavailable, Message: "could not read the task egress scope", Cause: scanErr}
			}
			switch kind {
			case "root_domain", "subdomain", "domain":
				if value := strings.TrimSpace(domain); value != "" {
					policy.Domains = append(policy.Domains, value)
				}
			case "ip", "cidr":
				if value := strings.TrimSpace(network); value != "" {
					policy.Networks = append(policy.Networks, value)
				}
			}
		}
		if err := scopeRows.Err(); err != nil {
			scopeRows.Close()
			return nil, scope, &api.ServiceError{Kind: api.ErrUnavailable, Message: "could not read the task egress scope", Cause: err}
		}
		scopeRows.Close()
		sandboxDecision, _ := policy.CheckURL(ctx, targetURL.String(), sandbox.ProtocolHTTP)
		if sandboxDecision.Decision != sandbox.DecisionAllow {
			reason := sandboxDecision.Reason
			if reason == "" {
				reason = "not allowed"
			}
			return nil, scope, &api.ServiceError{Kind: api.ErrForbidden, Message: "sandbox egress policy denied the replay: " + reason}
		}
	}
	gateEnabled, err := gate.Enabled(ctx, scope)
	if err != nil {
		return nil, scope, &api.ServiceError{Cause: err}
	}
	if !gateEnabled {
		gate = nil
	}
	return gate, scope, nil
}

func executionSandboxRequired() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("IMTREX_SANDBOX")), "required")
}

func parseReplayHeaders(raw json.RawMessage) (http.Header, error) {
	headers := make(http.Header)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return headers, nil
	}
	switch trimmed[0] {
	case '{':
		var values map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &values); err != nil {
			return nil, fmt.Errorf("invalid headers: %w", err)
		}
		for name, rawValue := range values {
			var single string
			if err := json.Unmarshal(rawValue, &single); err == nil {
				headers.Add(name, single)
				continue
			}
			var list []string
			if err := json.Unmarshal(rawValue, &list); err == nil {
				for _, value := range list {
					headers.Add(name, value)
				}
				continue
			}
			return nil, fmt.Errorf("header %q must be a string or a string array", name)
		}
	case '[':
		var items []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, fmt.Errorf("invalid headers: %w", err)
		}
		for _, item := range items {
			headers.Add(item.Name, item.Value)
		}
	default:
		return nil, errors.New("headers must be an object or an array of name/value pairs")
	}
	if err := validateReplayHeaders(headers); err != nil {
		return nil, err
	}
	return headers, nil
}

func validateReplayHeaders(headers http.Header) error {
	for name, values := range headers {
		if strings.ContainsAny(name, "\r\n\x00") || len(name) > 256 || !traffic.ValidHTTPToken(name) {
			return fmt.Errorf("invalid HTTP header name %q", name)
		}
		for _, value := range values {
			if strings.ContainsAny(value, "\r\n\x00") {
				return fmt.Errorf("HTTP header %q contains CR, LF or NUL", name)
			}
		}
	}
	return nil
}

func newReplayNonce() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err == nil {
		return hex.EncodeToString(buffer)
	}
	return strconv.FormatInt(time.Now().UnixNano(), 16)
}

func replayTLSConfig(trafficStore *traffic.Traffic) *tls.Config {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if trafficStore != nil {
		if pem, readErr := os.ReadFile(trafficStore.CACertPath()); readErr == nil {
			pool.AppendCertsFromPEM(pem)
		}
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

func reachableRecordingProxy(trafficStore *traffic.Traffic) (*url.URL, bool) {
	if trafficStore == nil {
		return nil, false
	}
	raw := strings.TrimSpace(trafficStore.ProxyAddr())
	if raw == "" {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Port() == "" || parsed.Port() == "0" {
		return nil, false
	}
	connection, err := net.DialTimeout("tcp", parsed.Host, proxyProbeTimeout)
	if err != nil {
		return nil, false
	}
	_ = connection.Close()
	return parsed, true
}

func (service *explorationService) resolveCompanyTrafficFilter(ctx context.Context, companyFilter string) (hosts []string, domains []string, err error) {
	if service.server.m.pg == nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "company filtering requires the database"}
	}
	pg := service.server.m.pg
	var companyID int64
	if parsed, parseErr := strconv.ParseInt(companyFilter, 10, 64); parseErr == nil {
		companyID = parsed
	} else {
		company, lookupErr := pg.Companies().GetCompanyByName(companyFilter)
		if lookupErr != nil {
			return nil, nil, &api.ServiceError{Cause: lookupErr}
		}
		if company == nil {
			return nil, nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "company not found"}
		}
		companyID = company.ID
	}
	if companyID <= 0 {
		return nil, nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid company"}
	}
	company, err := pg.Companies().GetCompany(companyID)
	if err != nil {
		return nil, nil, &api.ServiceError{Cause: err}
	}
	if company == nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "company not found"}
	}

	hostSet := map[string]struct{}{}
	domainSet := map[string]struct{}{}
	var networks []netip.Prefix
	assetRows, err := pg.QueryContext(ctx, `SELECT COALESCE(type,''),COALESCE(domain,''),COALESCE(root_domain,''),COALESCE(url,''),COALESCE(ip,'')
FROM assets WHERE company_id=$1`, companyID)
	if err != nil {
		return nil, nil, &api.ServiceError{Cause: err}
	}
	for assetRows.Next() {
		var assetType, domain, rootDomain, assetURL, ipText string
		if scanErr := assetRows.Scan(&assetType, &domain, &rootDomain, &assetURL, &ipText); scanErr != nil {
			assetRows.Close()
			return nil, nil, &api.ServiceError{Cause: scanErr}
		}
		if host := normalizeCompanyHost(domain); host != "" {
			hostSet[host] = struct{}{}
			if assetType == "root_domain" {
				domainSet[host] = struct{}{}
			}
		}
		if host := normalizeCompanyHost(rootDomain); host != "" {
			domainSet[host] = struct{}{}
			hostSet[host] = struct{}{}
		}
		if host := normalizeCompanyHost(assetURL); host != "" {
			hostSet[host] = struct{}{}
		}
		if host := normalizeCompanyHost(ipText); host != "" {
			hostSet[host] = struct{}{}
		}
	}
	if err := assetRows.Err(); err != nil {
		assetRows.Close()
		return nil, nil, &api.ServiceError{Cause: err}
	}
	assetRows.Close()

	scopeRows, err := pg.QueryContext(ctx, `SELECT kind,COALESCE(domain,''),COALESCE(net::text,'')
FROM company_scope WHERE company_id=$1 AND kind IN ('domain','ip','cidr')`, companyID)
	if err != nil {
		return nil, nil, &api.ServiceError{Cause: err}
	}
	for scopeRows.Next() {
		var kind, domain, network string
		if scanErr := scopeRows.Scan(&kind, &domain, &network); scanErr != nil {
			scopeRows.Close()
			return nil, nil, &api.ServiceError{Cause: scanErr}
		}
		switch kind {
		case "domain":
			if host := normalizeCompanyHost(domain); host != "" {
				domainSet[host] = struct{}{}
				hostSet[host] = struct{}{}
			}
		case "ip", "cidr":
			network = strings.TrimSpace(network)
			if prefix, parseErr := netip.ParsePrefix(network); parseErr == nil {
				networks = append(networks, prefix.Masked())
			} else if address, parseErr := netip.ParseAddr(network); parseErr == nil {
				hostSet[address.Unmap().String()] = struct{}{}
			}
		}
	}
	if err := scopeRows.Err(); err != nil {
		scopeRows.Close()
		return nil, nil, &api.ServiceError{Cause: err}
	}
	scopeRows.Close()

	if len(networks) > 0 {
		trafficStore := service.server.m.Traffic()
		if trafficStore != nil && trafficStore.DB() != nil {
			hostRows, queryErr := trafficStore.DB().Query(`SELECT DISTINCT host FROM exchanges`)
			if queryErr != nil {
				return nil, nil, &api.ServiceError{Cause: queryErr}
			}
			for hostRows.Next() {
				var host string
				if scanErr := hostRows.Scan(&host); scanErr != nil {
					hostRows.Close()
					return nil, nil, &api.ServiceError{Cause: scanErr}
				}
				address, parseErr := netip.ParseAddr(strings.TrimSpace(host))
				if parseErr != nil {
					continue
				}
				address = address.Unmap()
				for _, prefix := range networks {
					if prefix.Contains(address) {
						hostSet[strings.ToLower(strings.TrimSpace(host))] = struct{}{}
						break
					}
				}
			}
			if err := hostRows.Err(); err != nil {
				hostRows.Close()
				return nil, nil, &api.ServiceError{Cause: err}
			}
			hostRows.Close()
		}
	}

	hosts = make([]string, 0, len(hostSet))
	for host := range hostSet {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	domains = make([]string, 0, len(domainSet))
	for domain := range domainSet {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return hosts, domains, nil
}

func normalizeCompanyHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		raw = parsed.Hostname()
	} else if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if raw == "" || strings.ContainsAny(raw, " ,\r\n\t\x00/") {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}
