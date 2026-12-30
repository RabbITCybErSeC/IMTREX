package ghidra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultTimeout          = 30 * time.Second
	defaultPollInterval     = time.Second
	defaultAnalysisTimeout  = 5 * time.Minute
	defaultMaxResponseBytes = 4 << 20
	defaultMaxUploadBytes   = 32 << 20

	uploadPath    = "/api/v1/upload"
	analyzePath   = "/api/v1/analyze"
	decompilePath = "/api/v1/decompile"
	stringsPath   = "/api/v1/strings"
	importsPath   = "/api/v1/imports"
	functionsPath = "/api/v1/functions"
)

var blockedSpecialAddressPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

var blockedSidecarHostnames = map[string]bool{
	"metadata.google.internal":   true,
	"metadata.goog":              true,
	"instance-data":              true,
	"instance-data.ec2.internal": true,
}

var (
	nat64Prefix     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
)

type Client struct {
	baseURL          string
	apiToken         string
	configured       bool
	httpClient       *http.Client
	pollInterval     time.Duration
	maxResponseBytes int64
	maxUploadBytes   int64
}

func NewClient(config Config) (*Client, error) {
	baseURL := strings.TrimSpace(config.BaseURL)
	if baseURL == "" {
		return &Client{}, nil
	}
	parsed, err := validateBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	pollInterval := config.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}
	maxResponseBytes := config.MaxResponseBytes
	if maxResponseBytes <= 0 {
		maxResponseBytes = defaultMaxResponseBytes
	}
	maxUploadBytes := config.MaxUploadBytes
	if maxUploadBytes <= 0 {
		maxUploadBytes = defaultMaxUploadBytes
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   sidecarDialControl,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &Client{
		baseURL:      strings.TrimRight(parsed.String(), "/"),
		apiToken:     strings.TrimSpace(config.APIToken),
		configured:   true,
		pollInterval: pollInterval,
		httpClient: &http.Client{
			Timeout:       timeout,
			Transport:     transport,
			CheckRedirect: refuseRedirect,
		},
		maxResponseBytes: maxResponseBytes,
		maxUploadBytes:   maxUploadBytes,
	}, nil
}

func NewClientFromEnv() (*Client, error) {
	token := strings.TrimSpace(os.Getenv(APITokenEnvironment))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("IMTREX_GHIDRA_TOKEN"))
	}
	return NewClient(Config{
		BaseURL:  os.Getenv(BaseURLEnvironment),
		APIToken: token,
	})
}

func (client *Client) IsConfigured() bool {
	return client != nil && client.configured
}

func (client *Client) UploadBinary(ctx context.Context, runDirectory string, relativePath string) (UploadResponse, error) {
	var response UploadResponse
	if err := client.ensureConfigured(); err != nil {
		return response, err
	}
	data, name, err := readRunBinary(runDirectory, relativePath, client.maxUploadBytes)
	if err != nil {
		return response, err
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", name)
	if err != nil {
		return response, fmt.Errorf("build Ghidra upload body: %w", err)
	}
	if _, err := part.Write(data); err != nil {
		return response, fmt.Errorf("write Ghidra upload body: %w", err)
	}
	if err := writer.Close(); err != nil {
		return response, fmt.Errorf("close Ghidra upload body: %w", err)
	}
	if err := client.doRequest(ctx, http.MethodPost, uploadPath, &body, writer.FormDataContentType(), &response); err != nil {
		return UploadResponse{}, err
	}
	if strings.TrimSpace(response.BinaryID) == "" {
		return UploadResponse{}, errors.New("Ghidra upload response is missing binary_id")
	}
	return response, nil
}

func (client *Client) Analyze(ctx context.Context, binaryID string) (AnalysisStatus, error) {
	var status AnalysisStatus
	binaryID = strings.TrimSpace(binaryID)
	if binaryID == "" {
		return status, errors.New("Ghidra binary_id is required")
	}
	if err := client.postJSON(ctx, analyzePath, AnalyzeRequest{BinaryID: binaryID}, &status); err != nil {
		return AnalysisStatus{}, err
	}
	if strings.TrimSpace(status.BinaryID) == "" {
		status.BinaryID = binaryID
	}
	switch normalizeAnalysisStatus(status.Status) {
	case AnalysisCompleted:
		return status, nil
	case AnalysisFailed:
		return status, analysisFailure(status)
	}
	analysisContext, cancel := context.WithTimeout(ctx, defaultAnalysisTimeout)
	defer cancel()
	for {
		if err := waitForPoll(analysisContext, client.pollInterval); err != nil {
			return status, fmt.Errorf("Ghidra analysis %s did not complete: %w", binaryID, err)
		}
		var next AnalysisStatus
		statusPath := "/api/v1/binaries/" + url.PathEscape(binaryID) + "/analysis"
		if err := client.getJSON(analysisContext, statusPath, &next); err != nil {
			return status, err
		}
		if strings.TrimSpace(next.BinaryID) == "" {
			next.BinaryID = binaryID
		}
		status = next
		switch normalizeAnalysisStatus(status.Status) {
		case AnalysisCompleted:
			return status, nil
		case AnalysisFailed:
			return status, analysisFailure(status)
		}
	}
}

func (client *Client) Decompile(ctx context.Context, binaryID string, function string) (DecompileResponse, error) {
	var response DecompileResponse
	binaryID = strings.TrimSpace(binaryID)
	function = strings.TrimSpace(function)
	if binaryID == "" {
		return response, errors.New("Ghidra binary_id is required")
	}
	if function == "" {
		return response, errors.New("Ghidra function is required")
	}
	request := DecompileRequest{BinaryID: binaryID, Function: function}
	if err := client.postJSON(ctx, decompilePath, request, &response); err != nil {
		return DecompileResponse{}, err
	}
	if strings.TrimSpace(response.Function) == "" {
		response.Function = function
	}
	return response, nil
}

func (client *Client) Strings(ctx context.Context, binaryID string, minLength int, limit int) (StringsResponse, error) {
	var response StringsResponse
	binaryID = strings.TrimSpace(binaryID)
	if binaryID == "" {
		return response, errors.New("Ghidra binary_id is required")
	}
	if minLength <= 0 {
		minLength = 4
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	request := StringsRequest{BinaryID: binaryID, MinLength: minLength, Limit: limit}
	if err := client.postJSON(ctx, stringsPath, request, &response); err != nil {
		return StringsResponse{}, err
	}
	if response.Strings == nil {
		response.Strings = []string{}
	}
	return response, nil
}

func (client *Client) Imports(ctx context.Context, binaryID string) (ImportsResponse, error) {
	var response ImportsResponse
	binaryID = strings.TrimSpace(binaryID)
	if binaryID == "" {
		return response, errors.New("Ghidra binary_id is required")
	}
	if err := client.postJSON(ctx, importsPath, ImportsRequest{BinaryID: binaryID}, &response); err != nil {
		return ImportsResponse{}, err
	}
	if response.Imports == nil {
		response.Imports = []ImportEntry{}
	}
	return response, nil
}

func (client *Client) Functions(ctx context.Context, binaryID string, limit int) (FunctionsResponse, error) {
	var response FunctionsResponse
	binaryID = strings.TrimSpace(binaryID)
	if binaryID == "" {
		return response, errors.New("Ghidra binary_id is required")
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	request := FunctionsRequest{BinaryID: binaryID, Limit: limit}
	if err := client.postJSON(ctx, functionsPath, request, &response); err != nil {
		return FunctionsResponse{}, err
	}
	if response.Functions == nil {
		response.Functions = []FunctionEntry{}
	}
	return response, nil
}

func (client *Client) ensureConfigured() error {
	if client == nil || !client.configured {
		return ErrNotConfigured
	}
	return nil
}

func (client *Client) postJSON(ctx context.Context, endpoint string, payload any, result any) error {
	if err := client.ensureConfigured(); err != nil {
		return err
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode Ghidra request: %w", err)
	}
	return client.doRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded), "application/json", result)
}

func (client *Client) getJSON(ctx context.Context, endpoint string, result any) error {
	if err := client.ensureConfigured(); err != nil {
		return err
	}
	return client.doRequest(ctx, http.MethodGet, endpoint, nil, "", result)
}

func (client *Client) doRequest(ctx context.Context, method string, endpoint string, body io.Reader, contentType string, result any) error {
	if err := client.ensureConfigured(); err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, client.baseURL+endpoint, body)
	if err != nil {
		return fmt.Errorf("build Ghidra request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "imtrex-ghidra-client/1")
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if client.apiToken != "" {
		request.Header.Set("Authorization", "Bearer "+client.apiToken)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("Ghidra request failed: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, client.maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read Ghidra response: %w", err)
	}
	if int64(len(data)) > client.maxResponseBytes {
		return fmt.Errorf("Ghidra response exceeds %d bytes", client.maxResponseBytes)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Ghidra sidecar returned HTTP %d: %s", response.StatusCode, decodeErrorMessage(data, response.Status))
	}
	if result == nil {
		return nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("Ghidra sidecar returned an empty response")
	}
	if err := json.Unmarshal(data, result); err != nil {
		return fmt.Errorf("decode Ghidra response: %w", err)
	}
	return nil
}

func validateBaseURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid Ghidra URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("Ghidra URL scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return nil, errors.New("Ghidra URL host is required")
	}
	if parsed.User != nil {
		return nil, errors.New("Ghidra URL must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("Ghidra URL must not include a query or fragment")
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return nil, fmt.Errorf("Ghidra URL port %q is invalid", port)
		}
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if strings.Contains(host, "%") {
		return nil, errors.New("Ghidra URL must not contain an IPv6 zone identifier")
	}
	if blockedSidecarHostnames[host] {
		return nil, fmt.Errorf("Ghidra URL host %q is not allowed", parsed.Hostname())
	}
	if address, err := netip.ParseAddr(host); err == nil && blockedSidecarAddress(address) {
		return nil, fmt.Errorf("Ghidra URL address %s is not allowed", address)
	}
	return parsed, nil
}

func blockedSidecarAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return true
	}
	address = address.Unmap()
	if address.IsLoopback() || address.IsPrivate() {
		return false
	}
	if address.IsUnspecified() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
		address.IsInterfaceLocalMulticast() || address.IsMulticast() {
		return true
	}
	if address.Is6() {
		bytes := address.As16()
		if nat64Prefix.Contains(address) {
			return blockedSidecarAddress(netip.AddrFrom4([4]byte{bytes[12], bytes[13], bytes[14], bytes[15]}))
		}
		if sixToFourPrefix.Contains(address) {
			return blockedSidecarAddress(netip.AddrFrom4([4]byte{bytes[2], bytes[3], bytes[4], bytes[5]}))
		}
	}
	for _, prefix := range blockedSpecialAddressPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func sidecarDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot resolve Ghidra target %q", host)
	}
	parsed, ok := netip.AddrFromSlice(ip)
	if !ok || blockedSidecarAddress(parsed) {
		return fmt.Errorf("refusing to connect Ghidra client to blocked address %s", host)
	}
	return nil
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return errors.New("Ghidra client refuses redirects")
}

func normalizeAnalysisStatus(status string) string {
	return strings.ToLower(strings.TrimSpace(status))
}

func analysisFailure(status AnalysisStatus) error {
	message := strings.TrimSpace(status.Message)
	if message == "" {
		return fmt.Errorf("Ghidra analysis %s failed", status.BinaryID)
	}
	return fmt.Errorf("Ghidra analysis %s failed: %s", status.BinaryID, truncateText(message, 512))
}

func waitForPoll(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func decodeErrorMessage(data []byte, statusText string) string {
	var payload ErrorResponse
	if json.Unmarshal(data, &payload) == nil {
		if message := strings.TrimSpace(payload.Error); message != "" {
			return truncateText(message, 512)
		}
		if message := strings.TrimSpace(payload.Message); message != "" {
			return truncateText(message, 512)
		}
	}
	message := strings.TrimSpace(string(data))
	if message == "" {
		return statusText
	}
	return truncateText(message, 512)
}

func truncateText(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}

func readRunBinary(runDirectory string, relativePath string, maxBytes int64) ([]byte, string, error) {
	rootPath := strings.TrimSpace(runDirectory)
	if rootPath == "" {
		return nil, "", errors.New("Ghidra upload requires a run directory")
	}
	cleaned, err := cleanUploadPath(relativePath)
	if err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, "", fmt.Errorf("open Ghidra run directory: %w", err)
	}
	defer root.Close()
	if err := rejectSymlinkComponents(root, cleaned); err != nil {
		return nil, "", err
	}
	listed, err := root.Lstat(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("inspect Ghidra upload file: %w", err)
	}
	if listed.Mode()&os.ModeSymlink != 0 {
		return nil, "", fmt.Errorf("Ghidra upload refuses symlink: %s", cleaned)
	}
	if !listed.Mode().IsRegular() {
		return nil, "", fmt.Errorf("Ghidra upload requires a regular file: %s", cleaned)
	}
	if listed.Size() < 0 || listed.Size() > maxBytes {
		return nil, "", fmt.Errorf("Ghidra upload file exceeds %d bytes", maxBytes)
	}
	file, err := root.OpenFile(cleaned, os.O_RDONLY, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open Ghidra upload file: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("inspect opened Ghidra upload file: %w", err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		return nil, "", fmt.Errorf("Ghidra upload file changed while opening: %s", cleaned)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read Ghidra upload file: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, "", fmt.Errorf("Ghidra upload file exceeds %d bytes", maxBytes)
	}
	return data, path.Base(cleaned), nil
}

func cleanUploadPath(relativePath string) (string, error) {
	if strings.IndexByte(relativePath, 0) >= 0 {
		return "", errors.New("Ghidra upload path contains a NUL byte")
	}
	relativePath = strings.TrimSpace(relativePath)
	if relativePath == "" {
		return "", errors.New("Ghidra upload path is required")
	}
	if strings.Contains(relativePath, `\`) {
		return "", errors.New("Ghidra upload path must use forward slashes")
	}
	if strings.HasPrefix(relativePath, "/") {
		return "", fmt.Errorf("Ghidra upload path must be relative: %s", relativePath)
	}
	for _, part := range strings.Split(relativePath, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("Ghidra upload path has an illegal component: %s", relativePath)
		}
	}
	return path.Clean(relativePath), nil
}

func rejectSymlinkComponents(root *os.Root, relativePath string) error {
	parts := strings.Split(relativePath, "/")
	current := ""
	for index, part := range parts {
		if current == "" {
			current = part
		} else {
			current += "/" + part
		}
		info, err := root.Lstat(current)
		if err != nil {
			return fmt.Errorf("inspect Ghidra upload path %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("Ghidra upload refuses symlink: %s", current)
		}
		if index < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("Ghidra upload path component is not a directory: %s", current)
		}
	}
	return nil
}
