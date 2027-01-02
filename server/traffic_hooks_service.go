package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/traffic/hookvm"
)

type trafficHookService struct {
	server *Server
}

type trafficHookDTO struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Phase       string    `json:"phase"`
	Enabled     bool      `json:"enabled"`
	Source      string    `json:"source"`
	Version     int       `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type trafficHookVersionDTO struct {
	ID        string    `json:"id"`
	HookID    string    `json:"hook_id"`
	Version   int       `json:"version"`
	Source    string    `json:"source"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type trafficHookChange struct {
	Path   string `json:"path"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

type trafficHookTraceLine struct {
	Line      int    `json:"line"`
	Statement string `json:"statement"`
	Steps     int    `json:"steps,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

var trafficHookMaskKey = newTrafficHookMaskKey()

func newTrafficHookMaskKey() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		sum := sha256.Sum256([]byte("imtrex-traffic-hook-mask-fallback"))
		return sum[:]
	}
	return key
}

func newTrafficHookService(server *Server) *trafficHookService {
	return &trafficHookService{server: server}
}

func trafficHookToDTO(hook db.TrafficHook) trafficHookDTO {
	return trafficHookDTO{
		ID:          hook.ID,
		Name:        hook.Name,
		Description: hook.Description,
		Phase:       hook.Phase,
		Enabled:     hook.Enabled,
		Source:      hook.Source,
		Version:     hook.Version,
		CreatedAt:   hook.CreatedAt,
		UpdatedAt:   hook.UpdatedAt,
	}
}

func trafficHookVersionToDTO(version db.TrafficHookVersion) trafficHookVersionDTO {
	return trafficHookVersionDTO{
		ID:        version.ID,
		HookID:    version.HookID,
		Version:   version.Version,
		Source:    version.Source,
		Note:      version.Note,
		CreatedAt: version.CreatedAt,
	}
}

func translateTrafficHookError(err error) error {
	if err == nil {
		return nil
	}
	var serviceErr *api.ServiceError
	if errors.As(err, &serviceErr) {
		return err
	}
	switch {
	case errors.Is(err, db.ErrTrafficHookNotFound), errors.Is(err, db.ErrTrafficHookVersionNotFound):
		return &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error()}
	case errors.Is(err, db.ErrTrafficHookLimit),
		errors.Is(err, db.ErrTrafficHookEnabledLimit),
		errors.Is(err, db.ErrTrafficHookSourceRequired):
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error()}
	default:
		return &api.ServiceError{Cause: err}
	}
}

func trafficHookValidationError(err error) error {
	return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
}

func compileTrafficHookSpec(spec hookvm.HookSpec) error {
	if err := hookvm.ValidateHookSpec(spec); err != nil {
		return trafficHookValidationError(err)
	}
	if _, err := hookvm.Compile(spec); err != nil {
		return trafficHookValidationError(err)
	}
	return nil
}

func applyTrafficHookRequest(incoming hookvm.HookSpec, request api.TrafficHookRequest) hookvm.HookSpec {
	if request.Name != nil {
		incoming.Name = *request.Name
	}
	if request.Description != nil {
		incoming.Description = *request.Description
	}
	if request.Phase != nil {
		incoming.Phase = *request.Phase
	}
	if request.Source != nil {
		incoming.Source = *request.Source
	}
	if request.Enabled != nil {
		incoming.Enabled = *request.Enabled
	}
	return incoming
}

func (service *trafficHookService) ListTrafficHooks(ctx context.Context) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	records, err := pg.ListTrafficHooks(ctx)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	hooks := make([]trafficHookDTO, 0, len(records))
	enabledCount := 0
	for _, record := range records {
		if record.Enabled {
			enabledCount++
		}
		hooks = append(hooks, trafficHookToDTO(record))
	}
	limits := hookvm.DefaultLimits()
	return map[string]any{
		"hooks":           hooks,
		"total":           len(hooks),
		"enabled":         enabledCount,
		"feature_enabled": hookvm.Enabled(),
		"max_hooks":       db.MaxTrafficTamperHooks,
		"max_enabled":     db.MaxEnabledTrafficTamperHooks,
		"limits": map[string]any{
			"max_steps":           limits.MaxSteps,
			"max_hook_duration":   limits.MaxHookDuration.String(),
			"max_phase_duration":  limits.MaxPhaseDuration.String(),
			"max_memory_bytes":    limits.MaxMemoryBytes,
			"max_string_bytes":    limits.MaxStringBytes,
			"max_recursion_depth": limits.MaxRecursionDepth,
		},
	}, nil
}

func (service *trafficHookService) GetTrafficHook(ctx context.Context, id string) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	record, err := pg.GetTrafficHook(ctx, id)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	if record == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficHookNotFound.Error()}
	}
	return trafficHookToDTO(*record), nil
}

func (service *trafficHookService) CreateTrafficHook(ctx context.Context, request api.TrafficHookRequest) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	spec := applyTrafficHookRequest(hookvm.HookSpec{}, request)
	spec.Enabled = false
	spec = hookvm.NormalizeHookSpec(spec)
	if err := compileTrafficHookSpec(spec); err != nil {
		return nil, err
	}
	saved, err := pg.CreateTrafficHook(ctx, db.TrafficHook{
		Name:        spec.Name,
		Description: spec.Description,
		Phase:       spec.Phase,
		Enabled:     false,
		Source:      spec.Source,
	})
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	return trafficHookToDTO(*saved), nil
}

func (service *trafficHookService) UpdateTrafficHook(ctx context.Context, id string, request api.TrafficHookRequest) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	existing, err := pg.GetTrafficHook(ctx, id)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	if existing == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficHookNotFound.Error()}
	}
	spec := hookvm.HookSpec{
		ID:          existing.ID,
		Name:        existing.Name,
		Description: existing.Description,
		Phase:       existing.Phase,
		Source:      existing.Source,
		Enabled:     existing.Enabled,
		Version:     existing.Version,
	}
	spec = applyTrafficHookRequest(spec, request)
	spec.ID = id
	spec = hookvm.NormalizeHookSpec(spec)
	if err := compileTrafficHookSpec(spec); err != nil {
		return nil, err
	}
	saved, err := pg.UpdateTrafficHook(ctx, db.TrafficHook{
		ID:          id,
		Name:        spec.Name,
		Description: spec.Description,
		Phase:       spec.Phase,
		Enabled:     spec.Enabled,
		Source:      spec.Source,
	})
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	return trafficHookToDTO(*saved), nil
}

func (service *trafficHookService) DeleteTrafficHook(ctx context.Context, id string) error {
	if service == nil || service.server == nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteTrafficHook(ctx, id); err != nil {
		return translateTrafficHookError(err)
	}
	return nil
}

func (service *trafficHookService) ToggleTrafficHook(ctx context.Context, id string, enabled *bool) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	target := false
	if enabled != nil {
		target = *enabled
	} else {
		existing, err := pg.GetTrafficHook(ctx, id)
		if err != nil {
			return nil, translateTrafficHookError(err)
		}
		if existing == nil {
			return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficHookNotFound.Error()}
		}
		target = !existing.Enabled
	}
	saved, err := pg.SetTrafficHookEnabled(ctx, id, target)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	return trafficHookToDTO(*saved), nil
}

func (service *trafficHookService) ListTrafficHookVersions(ctx context.Context, id string) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	records, err := pg.ListTrafficHookVersions(ctx, id)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	versions := make([]trafficHookVersionDTO, 0, len(records))
	for _, record := range records {
		versions = append(versions, trafficHookVersionToDTO(record))
	}
	return map[string]any{
		"hook_id":  id,
		"versions": versions,
		"total":    len(versions),
	}, nil
}

func (service *trafficHookService) RollbackTrafficHook(ctx context.Context, id string, version int) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	restored, err := pg.RollbackTrafficHook(ctx, id, version)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	spec := hookvm.NormalizeHookSpec(hookvm.HookSpec{
		ID:          restored.ID,
		Name:        restored.Name,
		Description: restored.Description,
		Phase:       restored.Phase,
		Source:      restored.Source,
		Enabled:     restored.Enabled,
		Version:     restored.Version,
	})
	if _, compileErr := hookvm.Compile(spec); compileErr != nil {
		return nil, trafficHookValidationError(compileErr)
	}
	return trafficHookToDTO(*restored), nil
}

func (service *trafficHookService) DryRunTrafficHook(ctx context.Context, id string, request api.TrafficHookDryRunRequest) (any, error) {
	if service == nil || service.server == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic hooks are unavailable"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	hook, err := pg.GetTrafficHook(ctx, id)
	if err != nil {
		return nil, translateTrafficHookError(err)
	}
	if hook == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: db.ErrTrafficHookNotFound.Error()}
	}
	phase := hook.Phase
	if strings.TrimSpace(request.Phase) != "" {
		normalized, phaseErr := hookvm.NormalizeHookPhase(request.Phase)
		if phaseErr != nil {
			return nil, trafficHookValidationError(phaseErr)
		}
		phase = normalized
	}
	source := hook.Source
	if request.Source != nil && strings.TrimSpace(*request.Source) != "" {
		source = *request.Source
	}
	spec := hookvm.HookSpec{
		ID:          hook.ID,
		Name:        hook.Name,
		Description: hook.Description,
		Phase:       phase,
		Source:      source,
		Enabled:     hook.Enabled,
		Version:     hook.Version,
	}
	compiled, compileErr := hookvm.Compile(spec)
	if compileErr != nil {
		return nil, trafficHookValidationError(compileErr)
	}
	input, inputErr := service.trafficHookDryRunInput(ctx, phase, request)
	if inputErr != nil {
		return nil, inputErr
	}
	output := input
	trace := hookvm.ExecTrace{}
	skipReason := trafficHookSkipReason(input)
	var runErr error
	if skipReason == "" {
		output, trace, runErr = compiled.Run(ctx, input)
	}
	failedOpen := runErr != nil
	if failedOpen {
		output = input
	}
	secrets := mergeHookSecrets(input, output)
	sanitizedInput := sanitizeHookContextWithSecrets(input, secrets)
	sanitizedOutput := sanitizeHookContextWithSecrets(output, secrets)
	changes := diffHookContexts(sanitizedInput, sanitizedOutput)
	traceLines := sanitizeHookTrace(trace, secrets)
	errorMessage := ""
	if runErr != nil {
		errorMessage = runErr.Error()
	}
	return map[string]any{
		"hook_id":         hook.ID,
		"hook_version":    hook.Version,
		"phase":           phase,
		"feature_enabled": hookvm.Enabled(),
		"input":           sanitizedInput,
		"output":          sanitizedOutput,
		"mutated_output":  sanitizedOutput,
		"changed_fields":  changes,
		"trace":           traceLines,
		"steps":           trace.Steps,
		"memory_bytes":    trace.MemoryBytes,
		"duration_ms":     float64(trace.Duration) / float64(time.Millisecond),
		"error":           errorMessage,
		"failed_open":     failedOpen,
		"skipped_reason":  skipReason,
	}, nil
}

func (service *trafficHookService) trafficHookDryRunInput(ctx context.Context, phase string, request api.TrafficHookDryRunRequest) (hookvm.HookContext, error) {
	exchangeID := strings.TrimSpace(request.ExchangeID)
	if exchangeID == "" {
		exchangeID = strings.TrimSpace(request.ID)
	}
	if exchangeID != "" {
		if service.server.m == nil || service.server.m.Traffic() == nil {
			return hookvm.HookContext{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "traffic capture is unavailable"}
		}
		rawRequest, rawResponse, err := service.server.m.Traffic().Get(exchangeID)
		if err != nil {
			return hookvm.HookContext{}, &api.ServiceError{Kind: api.ErrNotFound, Message: err.Error(), Cause: err}
		}
		input, parseErr := parseCapturedHookExchange(rawRequest, rawResponse)
		if parseErr != nil {
			return hookvm.HookContext{}, trafficHookValidationError(parseErr)
		}
		input.Phase = phase
		return input, nil
	}
	if request.Request == nil && request.Response == nil {
		return hookvm.HookContext{}, &api.ServiceError{Kind: api.ErrValidation, Message: "dry-run needs an exchange_id or synthetic request/response"}
	}
	input := hookvm.HookContext{Phase: phase}
	if request.Request != nil {
		input.Request = *request.Request
		input.Request.Headers = copyStringMap(request.Request.Headers)
	}
	if input.Request.Method == "" {
		input.Request.Method = "GET"
	}
	if input.Request.URL == "" {
		input.Request.URL = "https://example.com/"
	}
	if request.Response != nil {
		input.Response = *request.Response
		input.Response.Headers = copyStringMap(request.Response.Headers)
	} else {
		input.Response.Status = 200
	}
	if input.Response.Status == 0 {
		input.Response.Status = 200
	}
	return input, nil
}

func copyStringMap(source map[string]string) map[string]string {
	copied := map[string]string{}
	for name, value := range source {
		copied[name] = value
	}
	return copied
}

func parseCapturedHookExchange(rawRequest, rawResponse string) (hookvm.HookContext, error) {
	requestHead, requestBody := splitRawHTTPMessage(rawRequest)
	responseHead, responseBody := splitRawHTTPMessage(rawResponse)
	requestLines := splitHeaderLines(requestHead)
	responseLines := splitHeaderLines(responseHead)
	if len(requestLines) == 0 {
		return hookvm.HookContext{}, errors.New("captured request is empty")
	}
	requestFields := strings.Fields(requestLines[0])
	if len(requestFields) < 2 {
		return hookvm.HookContext{}, errors.New("captured request line is invalid")
	}
	requestHeaders := parseRawHeaders(requestLines[1:])
	target := requestFields[1]
	host := requestHeaders["Host"]
	if host == "" {
		for name, value := range requestHeaders {
			if strings.EqualFold(name, "Host") {
				host = value
				break
			}
		}
	}
	requestURL := target
	if !strings.HasPrefix(requestURL, "http://") && !strings.HasPrefix(requestURL, "https://") {
		if host != "" {
			requestURL = "http://" + host + target
		}
	}
	responseStatus := 0
	responseHeaders := map[string]string{}
	if len(responseLines) > 0 {
		responseFields := strings.Fields(responseLines[0])
		if len(responseFields) >= 2 {
			responseStatus, _ = strconv.Atoi(responseFields[1])
		}
		responseHeaders = parseRawHeaders(responseLines[1:])
	}
	if responseStatus == 0 {
		responseStatus = 200
	}
	return hookvm.HookContext{
		Request: hookvm.HookRequest{
			Method:  requestFields[0],
			URL:     requestURL,
			Host:    host,
			Headers: requestHeaders,
			Body:    requestBody,
		},
		Response: hookvm.HookResponse{
			Status:  responseStatus,
			Headers: responseHeaders,
			Body:    responseBody,
		},
	}, nil
}

func splitRawHTTPMessage(raw string) (string, string) {
	if index := strings.Index(raw, "\r\n\r\n"); index >= 0 {
		return raw[:index], raw[index+4:]
	}
	if index := strings.Index(raw, "\n\n"); index >= 0 {
		return raw[:index], raw[index+2:]
	}
	return strings.TrimRight(raw, "\r\n"), ""
}

func splitHeaderLines(head string) []string {
	lines := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func parseRawHeaders(lines []string) map[string]string {
	headers := map[string]string{}
	for _, line := range lines {
		index := strings.IndexByte(line, ':')
		if index <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:index])
		value := strings.TrimSpace(line[index+1:])
		if existing, exists := headers[name]; exists && existing != "" {
			headers[name] = existing + ", " + value
		} else {
			headers[name] = value
		}
	}
	return headers
}

func trafficHookSkipReason(input hookvm.HookContext) string {
	if len(input.Request.Body) > hookvm.MaxBodyBytes {
		return "request body exceeds 1 MiB"
	}
	if len(input.Response.Body) > hookvm.MaxBodyBytes {
		return "response body exceeds 1 MiB"
	}
	for _, message := range []struct {
		name    string
		headers map[string]string
		body    string
	}{
		{"request", input.Request.Headers, input.Request.Body},
		{"response", input.Response.Headers, input.Response.Body},
	} {
		if encoding := headerValueFold(message.headers, "Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
			return message.name + " body is compressed"
		}
		if isBinaryHookBody(message.body) {
			return message.name + " body is binary"
		}
	}
	return ""
}

func headerValueFold(headers map[string]string, name string) string {
	for headerName, value := range headers {
		if strings.EqualFold(headerName, name) {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func isBinaryHookBody(body string) bool {
	if body == "" {
		return false
	}
	head := body
	if len(head) > 512 {
		head = head[:512]
	}
	for index := 0; index < len(head); index++ {
		if head[index] == 0 {
			return true
		}
	}
	magics := []string{"\x1f\x8b", "\x78\x01", "\x78\x9c", "\x78\xda", "\x28\xb5\x2f\xfd", "PK\x03\x04", "\x42\x5a\x68"}
	for _, magic := range magics {
		if strings.HasPrefix(body, magic) {
			return true
		}
	}
	return false
}

func isSensitiveHookFieldName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, marker := range []string{"authorization", "proxy-authorization", "cookie", "set-cookie", "token", "secret", "password", "credential", "api-key", "apikey", "session"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func maskHookSensitiveValue(value string) string {
	if value == "" {
		return ""
	}
	mac := hmac.New(sha256.New, trafficHookMaskKey)
	_, _ = mac.Write([]byte(value))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

func sanitizeHookContextWithSecrets(input hookvm.HookContext, secrets []string) hookvm.HookContext {
	output := input
	output.Request.Headers = sanitizeHookHeaders(input.Request.Headers, secrets)
	output.Response.Headers = sanitizeHookHeaders(input.Response.Headers, secrets)
	output.Request.Body = sanitizeHookBody(input.Request.Body, output.Request.Headers, secrets)
	output.Response.Body = sanitizeHookBody(input.Response.Body, output.Response.Headers, secrets)
	output.Request.URL = sanitizeHookURL(input.Request.URL)
	output.Request.URL = redactHookTraceText(output.Request.URL, secrets)
	return output
}

func sanitizeHookHeaders(headers map[string]string, secrets []string) map[string]string {
	output := map[string]string{}
	for name, value := range headers {
		if isSensitiveHookFieldName(name) {
			output[name] = maskHookSensitiveValue(value)
			continue
		}
		output[name] = redactHookTraceText(value, secrets)
	}
	return output
}

func mergeHookSecrets(contexts ...hookvm.HookContext) []string {
	seen := map[string]bool{}
	var secrets []string
	add := func(value string) {
		if value == "" || len(value) < 4 || seen[value] {
			return
		}
		seen[value] = true
		secrets = append(secrets, value)
	}
	for _, input := range contexts {
		for _, secret := range collectHookSecrets(input) {
			add(secret)
		}
	}
	sort.Slice(secrets, func(first, second int) bool { return len(secrets[first]) > len(secrets[second]) })
	return secrets
}

func sanitizeHookURL(rawURL string) string {
	if rawURL == "" || !strings.Contains(rawURL, "?") {
		return rawURL
	}
	queryIndex := strings.IndexByte(rawURL, '?')
	prefix := rawURL[:queryIndex]
	query := rawURL[queryIndex+1:]
	parts := strings.Split(query, "&")
	changed := false
	for index, part := range parts {
		name, value, hasValue := strings.Cut(part, "=")
		if hasValue && isSensitiveHookFieldName(name) && value != "" {
			parts[index] = name + "=" + maskHookSensitiveValue(value)
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	return prefix + "?" + strings.Join(parts, "&")
}

func collectHookSecrets(input hookvm.HookContext) []string {
	seen := map[string]bool{}
	var secrets []string
	add := func(value string) {
		if value == "" || len(value) < 4 || seen[value] {
			return
		}
		seen[value] = true
		secrets = append(secrets, value)
	}
	for _, headers := range []map[string]string{input.Request.Headers, input.Response.Headers} {
		for name, value := range headers {
			if isSensitiveHookFieldName(name) {
				add(value)
			}
		}
	}
	for _, body := range []string{input.Request.Body, input.Response.Body} {
		collectJSONSecrets(body, add)
	}
	sort.Slice(secrets, func(first, second int) bool { return len(secrets[first]) > len(secrets[second]) })
	return secrets
}

func collectJSONSecrets(body string, add func(string)) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return
	}
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, item := range typed {
				if isSensitiveHookFieldName(key) {
					add(scalarString(item))
				}
				walk(item)
			}
		case []any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(parsed)
}

func scalarString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	case nil:
		return ""
	default:
		encoded, _ := json.Marshal(value)
		return string(encoded)
	}
}

func sanitizeHookBody(body string, headers map[string]string, secrets []string) string {
	if body == "" {
		return body
	}
	result := body
	contentType := headerValueFold(headers, "Content-Type")
	trimmed := strings.TrimSpace(result)
	if strings.Contains(strings.ToLower(contentType), "json") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			redacted := redactJSONValue(parsed)
			if encoded, marshalErr := json.Marshal(redacted); marshalErr == nil {
				result = string(encoded)
			}
		}
	}
	for _, secret := range secrets {
		if secret != "" {
			result = strings.ReplaceAll(result, secret, maskHookSensitiveValue(secret))
		}
	}
	return result
}

func redactJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		output := map[string]any{}
		for key, item := range typed {
			if isSensitiveHookFieldName(key) {
				output[key] = maskHookSensitiveValue(scalarString(item))
				continue
			}
			output[key] = redactJSONValue(item)
		}
		return output
	case []any:
		output := make([]any, len(typed))
		for index, item := range typed {
			output[index] = redactJSONValue(item)
		}
		return output
	default:
		return value
	}
}

func diffHookContexts(before, after hookvm.HookContext) []trafficHookChange {
	changes := []trafficHookChange{}
	add := func(path string, beforeValue, afterValue any) {
		if fmt.Sprint(beforeValue) != fmt.Sprint(afterValue) {
			changes = append(changes, trafficHookChange{Path: path, Before: beforeValue, After: afterValue})
		}
	}
	add("request.method", before.Request.Method, after.Request.Method)
	add("request.url", before.Request.URL, after.Request.URL)
	add("request.host", before.Request.Host, after.Request.Host)
	add("request.body", before.Request.Body, after.Request.Body)
	add("response.status", before.Response.Status, after.Response.Status)
	add("response.body", before.Response.Body, after.Response.Body)
	changes = append(changes, diffHookHeaders("request.headers", before.Request.Headers, after.Request.Headers)...)
	changes = append(changes, diffHookHeaders("response.headers", before.Response.Headers, after.Response.Headers)...)
	return changes
}

func diffHookHeaders(prefix string, before, after map[string]string) []trafficHookChange {
	changes := []trafficHookChange{}
	names := map[string]bool{}
	for name := range before {
		names[name] = true
	}
	for name := range after {
		names[name] = true
	}
	sortedNames := make([]string, 0, len(names))
	for name := range names {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)
	for _, name := range sortedNames {
		beforeValue, beforeExists := before[name]
		afterValue, afterExists := after[name]
		if beforeExists == afterExists && beforeValue == afterValue {
			continue
		}
		path := prefix + "." + name
		if beforeExists {
			changes = append(changes, trafficHookChange{Path: path, Before: beforeValue, After: afterValue})
		} else {
			changes = append(changes, trafficHookChange{Path: path, Before: nil, After: afterValue})
		}
	}
	return changes
}

func sanitizeHookTrace(trace hookvm.ExecTrace, secrets []string) []trafficHookTraceLine {
	lines := make([]trafficHookTraceLine, 0, len(trace.Entries))
	for _, entry := range trace.Entries {
		statement := redactHookTraceText(entry.Statement, secrets)
		detail := redactHookTraceText(entry.Detail, secrets)
		lines = append(lines, trafficHookTraceLine{
			Line:      entry.Line,
			Statement: statement,
			Steps:     entry.Steps,
			Detail:    detail,
		})
	}
	return lines
}

func redactHookTraceText(text string, secrets []string) string {
	result := text
	for _, secret := range secrets {
		if secret != "" {
			result = strings.ReplaceAll(result, secret, maskHookSensitiveValue(secret))
		}
	}
	return result
}
