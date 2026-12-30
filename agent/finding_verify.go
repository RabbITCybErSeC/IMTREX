package agent

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

const (
	verificationMaxBodyBytes  = 4 << 20
	verificationMinQuoteRunes = 8
)

// VerificationInput is the machine-checkable evidence for one finding.
// Traffic contains the bound evidence snapshots already loaded by the host.
type VerificationInput struct {
	POELevel       int
	VulnClass      string
	Evidence       string
	Quotes         []string
	EvidenceQuotes []string
	AssetHosts     []string
	Hosts          []string
	Traffic        []VerificationTraffic
}

// VerificationTraffic is one bound traffic snapshot. Live is true only for a
// binding that still points at a current, unreferenced snapshot.
type VerificationTraffic struct {
	Live            bool
	Host            string
	URL             string
	RequestHead     string
	ResponseHead    string
	ContentType     string
	ContentEncoding string
	RequestBody     []byte
	ResponseBody    []byte
	SourceTrafficID string
}

// VerificationResult is the persisted outcome of machine verification.
type VerificationResult struct {
	POELevel           int
	Status             string
	Verified           bool
	Note               string
	VerificationStatus string
	VerificationNote   string
}

// VerifyFinding applies the S1 verification rules. It never trusts caller
// supplied status: only POE >= 3, a matching live traffic host, verbatim
// evidence quotes in a bound decoded body, and CORS proof checks can verify.
func VerifyFinding(input VerificationInput) VerificationResult {
	result := VerificationResult{POELevel: input.POELevel}
	finish := func(status, note string) VerificationResult {
		result.Status = status
		result.VerificationStatus = status
		result.Note = note
		result.VerificationNote = note
		result.Verified = status == db.VerificationVerified
		return result
	}
	if input.POELevel < 3 || input.POELevel > 4 {
		return finish(db.VerificationUnverified, fmt.Sprintf("POE level %d is below the required level 3", input.POELevel))
	}

	quotes := verificationQuotes(input)
	if len(quotes) == 0 {
		return finish(db.VerificationUnverified, fmt.Sprintf("no evidence quote of at least %d runes was provided", verificationMinQuoteRunes))
	}

	assetHosts := normalizedHosts(append(append([]string{}, input.AssetHosts...), input.Hosts...))
	if len(assetHosts) == 0 {
		return finish(db.VerificationUnverified, "finding has no linked asset host")
	}

	lowerClass := strings.ToLower(input.VulnClass)
	isCORS := strings.Contains(lowerClass, "cors") || strings.Contains(lowerClass, "cross-origin") || strings.Contains(lowerClass, "cross origin")
	liveCount := 0
	hostMatchCount := 0
	unsupportedEncoding := ""
	var failureNotes []string
	for _, traffic := range input.Traffic {
		if !traffic.Live {
			continue
		}
		liveCount++
		trafficHost := verificationTrafficHost(traffic)
		if trafficHost == "" || !hostMatches(trafficHost, assetHosts) {
			continue
		}
		hostMatchCount++

		requestEncoding := headerValue(traffic.RequestHead, "Content-Encoding")
		responseEncoding := traffic.ContentEncoding
		if responseEncoding == "" {
			responseEncoding = headerValue(traffic.ResponseHead, "Content-Encoding")
		}
		requestText, requestStatus, requestNote := decodeVerificationBody(traffic.RequestBody, requestEncoding)
		if requestStatus == db.VerificationNotAssessed {
			unsupportedEncoding = requestNote
			continue
		}
		if requestStatus == db.VerificationUnverified {
			failureNotes = append(failureNotes, requestNote)
			continue
		}
		responseText, responseStatus, responseNote := decodeVerificationBody(traffic.ResponseBody, responseEncoding)
		if responseStatus == db.VerificationNotAssessed {
			unsupportedEncoding = responseNote
			continue
		}
		if responseStatus == db.VerificationUnverified {
			failureNotes = append(failureNotes, responseNote)
			continue
		}

		if isCORS {
			if valid, note := validateCORSProof(traffic); !valid {
				failureNotes = append(failureNotes, note)
				continue
			}
		}

		body := requestText + "\n" + responseText
		if missingQuote := firstMissingQuote(body, quotes); missingQuote != "" {
			failureNotes = append(failureNotes, fmt.Sprintf("evidence quote %q was not found verbatim in the bound traffic body", missingQuote))
			continue
		}

		return finish(db.VerificationVerified, fmt.Sprintf("verified by machine check: POE level %d, live traffic host %s, %d quote(s) matched", input.POELevel, trafficHost, len(quotes)))
	}

	status := db.VerificationUnverified
	note := "no bound live traffic reference could be verified"
	switch {
	case liveCount == 0:
		note = "no bound live traffic reference is available"
	case hostMatchCount == 0:
		note = "no bound live traffic reference matches the finding's linked asset host"
	case unsupportedEncoding != "":
		status = db.VerificationNotAssessed
		note = unsupportedEncoding
	case len(failureNotes) > 0:
		note = failureNotes[0]
	}
	return finish(status, note)
}

func verificationQuotes(input VerificationInput) []string {
	quotes := make([]string, 0)
	seen := map[string]bool{}
	add := func(raw string) {
		quote := strings.TrimSpace(raw)
		if utf8.RuneCountInString(quote) < verificationMinQuoteRunes || seen[quote] {
			return
		}
		seen[quote] = true
		quotes = append(quotes, quote)
	}
	explicitQuotes := append(append([]string{}, input.Quotes...), input.EvidenceQuotes...)
	if len(explicitQuotes) > 0 {
		for _, quote := range explicitQuotes {
			add(quote)
		}
		if len(quotes) > 0 {
			return quotes
		}
	}
	for _, quote := range quotedSpans(input.Evidence) {
		add(quote)
	}
	if len(quotes) > 0 {
		return quotes
	}
	for _, line := range strings.Split(input.Evidence, "\n") {
		add(line)
	}
	return quotes
}

// quotedSpans extracts explicitly quoted spans from free-form evidence (double,
// single or backtick quotes, plus smart double quotes).
func quotedSpans(evidence string) []string {
	var spans []string
	runes := []rune(evidence)
	for i := 0; i < len(runes); i++ {
		var closing rune
		switch runes[i] {
		case '"':
			closing = '"'
		case '\'':
			closing = '\''
		case '`':
			closing = '`'
		case '“':
			closing = '”'
		default:
			continue
		}
		start := i + 1
		for j := start; j < len(runes); j++ {
			if closing == '"' && runes[j] == '\\' && j+1 < len(runes) {
				j++
				continue
			}
			if runes[j] == closing {
				spans = append(spans, string(runes[start:j]))
				i = j
				break
			}
		}
	}
	return spans
}

func normalizedHosts(hosts []string) []string {
	normalized := make([]string, 0, len(hosts))
	seen := map[string]bool{}
	for _, raw := range hosts {
		host := normalizeVerificationHost(raw)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		normalized = append(normalized, host)
	}
	return normalized
}

func normalizeVerificationHost(raw string) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		parsed, err := url.Parse(host)
		if err != nil {
			return ""
		}
		host = parsed.Hostname()
	} else if strings.HasPrefix(host, "[") {
		if parsed, err := url.Parse("http://" + host); err == nil {
			host = parsed.Hostname()
		}
	} else if index := strings.LastIndex(host, ":"); index > 0 && !strings.Contains(host[index+1:], ":") {
		port := host[index+1:]
		if isDigits(port) {
			host = host[:index]
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return host
}

func isDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func verificationTrafficHost(traffic VerificationTraffic) string {
	if host := normalizeVerificationHost(traffic.Host); host != "" {
		return host
	}
	if host := normalizeVerificationHost(traffic.URL); host != "" {
		return host
	}
	if host := headerValue(traffic.RequestHead, "Host"); host != "" {
		return normalizeVerificationHost(host)
	}
	return ""
}

func hostMatches(trafficHost string, assetHosts []string) bool {
	for _, assetHost := range assetHosts {
		if trafficHost == assetHost {
			return true
		}
	}
	return false
}

func decodeVerificationBody(body []byte, contentEncoding string) (string, string, string) {
	encodings := contentEncodings(contentEncoding)
	if len(encodings) == 0 {
		// Hosts that populate only bodies still get gzip/zlib single-layer
		// decoding when the payload carries a valid container header.
		if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
			encodings = []string{"gzip"}
		} else if len(body) >= 2 && body[0]&0x0f == 8 && (int(body[0])<<8|int(body[1]))%31 == 0 {
			encodings = []string{"deflate"}
		} else {
			return string(body), db.VerificationVerified, ""
		}
	}
	if len(encodings) > 1 {
		return "", db.VerificationNotAssessed, fmt.Sprintf("unsupported content encoding %q: only single-layer gzip/deflate can be checked", contentEncoding)
	}
	encoding := encodings[0]
	switch encoding {
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return "", db.VerificationUnverified, fmt.Sprintf("invalid gzip response body: %v", err)
		}
		decoded, err := readBoundedBody(reader)
		_ = reader.Close()
		if err != nil {
			return "", db.VerificationUnverified, fmt.Sprintf("gzip response body failed verification: %v", err)
		}
		return decoded, db.VerificationVerified, ""
	case "deflate":
		if decoded, err := readDeflateBody(body, true); err == nil {
			return decoded, db.VerificationVerified, ""
		}
		if decoded, err := readDeflateBody(body, false); err == nil {
			return decoded, db.VerificationVerified, ""
		}
		return "", db.VerificationUnverified, "invalid deflate response body"
	case "br", "brotli", "zstd", "zst":
		return "", db.VerificationNotAssessed, fmt.Sprintf("content encoding %q is not supported by machine verification", encoding)
	default:
		return "", db.VerificationNotAssessed, fmt.Sprintf("content encoding %q is not supported by machine verification", encoding)
	}
}

func contentEncodings(value string) []string {
	var out []string
	for _, part := range strings.Split(value, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" || part == "identity" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func readDeflateBody(body []byte, zlibWrapped bool) (string, error) {
	var reader io.ReadCloser
	if zlibWrapped {
		opened, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		reader = opened
	} else {
		reader = flate.NewReader(bytes.NewReader(body))
	}
	defer reader.Close()
	return readBoundedBody(reader)
}

// readBoundedBody caps decompressed output at 4 MiB and fails closed rather
// than allocating an unbounded gzip/deflate bomb.
func readBoundedBody(reader io.Reader) (string, error) {
	decoded, err := io.ReadAll(io.LimitReader(reader, verificationMaxBodyBytes+1))
	if err != nil {
		return "", err
	}
	if len(decoded) > verificationMaxBodyBytes {
		return "", fmt.Errorf("decompressed body exceeds %d bytes", verificationMaxBodyBytes)
	}
	return string(decoded), nil
}

func firstMissingQuote(body string, quotes []string) string {
	for _, quote := range quotes {
		if !strings.Contains(body, quote) {
			return quote
		}
	}
	return ""
}

func validateCORSProof(traffic VerificationTraffic) (bool, string) {
	origins := headerValues(traffic.RequestHead, "Origin")
	if len(origins) != 1 {
		if len(origins) == 0 {
			return false, "CORS proof requires a bound request Origin header"
		}
		return false, "CORS proof has multiple Origin headers"
	}
	origin := strings.TrimSpace(origins[0])
	if !isSerializedOrigin(origin) {
		return false, fmt.Sprintf("CORS Origin header %q is not an RFC 6454 serialized origin", origin)
	}
	allowedOrigins := headerValues(traffic.ResponseHead, "Access-Control-Allow-Origin")
	if len(allowedOrigins) != 1 {
		if len(allowedOrigins) == 0 {
			return false, "CORS proof requires an Access-Control-Allow-Origin response header"
		}
		return false, "CORS proof has multiple Access-Control-Allow-Origin headers"
	}
	allowedOrigin := strings.TrimSpace(allowedOrigins[0])
	if allowedOrigin == "*" {
		if requestHasCredentials(traffic.RequestHead) || responseAllowsCredentials(traffic.ResponseHead) {
			return false, "CORS wildcard Access-Control-Allow-Origin is invalid with credentials"
		}
		return true, ""
	}
	if !isSerializedOrigin(allowedOrigin) {
		return false, fmt.Sprintf("Access-Control-Allow-Origin %q is not an RFC 6454 serialized origin", allowedOrigin)
	}
	if allowedOrigin != origin {
		return false, fmt.Sprintf("Access-Control-Allow-Origin %q does not match Origin %q", allowedOrigin, origin)
	}
	return true, ""
}

// isSerializedOrigin accepts the RFC 6454 ASCII serialization: scheme://host
// with an optional non-default port, or the opaque "null" serialization.
func isSerializedOrigin(origin string) bool {
	if origin == "" || strings.ContainsAny(origin, " \t\r\n") {
		return false
	}
	if origin == "null" {
		return true
	}
	if origin != strings.ToLower(origin) || strings.ContainsAny(origin, "?#@") {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return false
	}
	if parsed.User != nil || parsed.Opaque != "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if !strings.HasPrefix(origin, parsed.Scheme+"://") {
		return false
	}
	hostPart := strings.TrimPrefix(origin, parsed.Scheme+"://")
	if strings.Contains(hostPart, "/") {
		return false
	}
	if parsed.Port() != "" && !isDigits(parsed.Port()) {
		return false
	}
	if parsed.Scheme == "http" && parsed.Port() == "80" {
		return false
	}
	if parsed.Scheme == "https" && parsed.Port() == "443" {
		return false
	}
	return true
}

func requestHasCredentials(requestHead string) bool {
	if headerValue(requestHead, "Cookie") != "" || headerValue(requestHead, "Authorization") != "" {
		return true
	}
	return false
}

func responseAllowsCredentials(responseHead string) bool {
	return strings.EqualFold(strings.TrimSpace(headerValue(responseHead, "Access-Control-Allow-Credentials")), "true")
}

func headerValue(head, name string) string {
	values := headerValues(head, name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func headerValues(head, name string) []string {
	var values []string
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	for _, line := range lines {
		if line == "" {
			continue
		}
		separator := strings.IndexByte(line, ':')
		if separator <= 0 {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(line[:separator]), name) {
			continue
		}
		values = append(values, strings.TrimSpace(line[separator+1:]))
	}
	return values
}
