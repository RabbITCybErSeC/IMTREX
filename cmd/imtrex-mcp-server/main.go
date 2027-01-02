package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"
)

const (
	defaultBaseURL       = "http://127.0.0.1:8787"
	maxMessageBytes      = 8 << 20
	maxTextArgumentBytes = 64 << 10
)

var errMessageTooLong = errors.New("message exceeds 8 MiB limit")

type mcpServer struct {
	client *apiClient
	logger *log.Logger
}

type toolDefinition struct {
	name        string
	description string
	schema      mcpInputSchema
	run         func(arguments json.RawMessage) (string, error)
}

type listTasksArguments struct{}

type taskIDArguments struct {
	TaskID string `json:"task_id"`
}

type startTaskArguments struct {
	Goal           string `json:"goal"`
	Description    string `json:"description,omitempty"`
	Name           string `json:"name,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

type listFindingsArguments struct {
	TaskID             string `json:"task_id,omitempty"`
	Severity           string `json:"severity,omitempty"`
	Status             string `json:"status,omitempty"`
	VulnClass          string `json:"vulnclass,omitempty"`
	Query              string `json:"query,omitempty"`
	Sort               string `json:"sort,omitempty"`
	AssetScope         string `json:"asset_scope,omitempty"`
	VerificationStatus string `json:"verification_status,omitempty"`
	ReportState        string `json:"report_state,omitempty"`
	Page               int    `json:"page,omitempty"`
	Limit              int    `json:"limit,omitempty"`
}

type getFindingArguments struct {
	FindingID   string `json:"finding_id"`
	ContextTask string `json:"context_task,omitempty"`
}

type startFindingRetestArguments struct {
	FindingID string `json:"finding_id"`
	Notes     string `json:"notes,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet(serverName, flag.ContinueOnError)
	flags.SetOutput(stderr)
	baseURLFlag := flags.String("url", "", "IMTREX API base URL (defaults to IMTREX_URL or "+defaultBaseURL+")")
	tokenFlag := flags.String("token", "", "IMTREX API bearer token (defaults to IMTREX_API_TOKEN)")
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [-url <base-url>] [-token <bearer-token>]\n", serverName)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument: %s\n", flags.Arg(0))
		return 2
	}
	baseURL := strings.TrimSpace(*baseURLFlag)
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv("IMTREX_URL"))
	}
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("IMTREX_API_TOKEN"))
	}
	if token == "" {
		fmt.Fprintln(stderr, "error: IMTREX_API_TOKEN is required; set the environment variable or pass -token")
		return 1
	}
	client, err := newAPIClient(baseURL, token)
	if err != nil {
		fmt.Fprintf(stderr, "error: invalid IMTREX_URL: %v\n", err)
		return 1
	}
	server := &mcpServer{
		client: client,
		logger: log.New(stderr, "["+serverName+"] ", log.LstdFlags),
	}
	if err := server.serve(stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func (server *mcpServer) serve(stdin io.Reader, stdout io.Writer) error {
	reader := bufio.NewReaderSize(stdin, 64<<10)
	for {
		line, err := readMessageLine(reader, maxMessageBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, errMessageTooLong) {
				server.logger.Printf("rejected overlong JSON-RPC line")
				response := errorResponse(nil, -32600, "request exceeds 8 MiB limit")
				if writeErr := writeResponse(stdout, response); writeErr != nil {
					return writeErr
				}
				continue
			}
			return fmt.Errorf("read request: %w", err)
		}
		if len(line) == 0 {
			continue
		}
		response := server.handleLine(line)
		if response == nil {
			continue
		}
		if err := writeResponse(stdout, response); err != nil {
			return err
		}
	}
}

func readMessageLine(reader *bufio.Reader, limit int) ([]byte, error) {
	line := make([]byte, 0, 4096)
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(line)+len(chunk) > limit {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = reader.ReadSlice('\n')
			}
			return nil, errMessageTooLong
		}
		line = append(line, chunk...)
		if err == nil {
			return bytes.TrimSpace(line), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				return nil, io.EOF
			}
			return bytes.TrimSpace(line), nil
		}
		return nil, err
	}
}

func (server *mcpServer) handleLine(line []byte) *rpcResponse {
	var request rpcRequest
	if err := json.Unmarshal(line, &request); err != nil {
		server.logger.Printf("invalid JSON-RPC request: %v", err)
		return errorResponse(nil, -32700, "Parse error")
	}
	trimmedID := bytes.TrimSpace(request.ID)
	hasID := len(trimmedID) > 0 && !bytes.Equal(trimmedID, []byte("null"))
	if request.JSONRPC != jsonRPCVersion {
		return errorResponse(request.ID, -32600, "Invalid Request: jsonrpc must be 2.0")
	}
	if strings.TrimSpace(request.Method) == "" {
		return errorResponse(request.ID, -32600, "Invalid Request: method is required")
	}
	if !hasID {
		return nil
	}
	switch request.Method {
	case "initialize":
		return server.handleInitialize(request.ID, request.Params)
	case "tools/list":
		return successResponse(request.ID, mcpListToolsResult{Tools: server.listTools()})
	case "tools/call":
		return server.handleCallTool(request.ID, request.Params)
	default:
		return errorResponse(request.ID, -32601, "Method not found: "+request.Method)
	}
}

func (server *mcpServer) handleInitialize(id json.RawMessage, rawParams json.RawMessage) *rpcResponse {
	var params mcpInitializeParams
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &params); err != nil {
			return errorResponse(id, -32602, "Invalid params: "+err.Error())
		}
	}
	return successResponse(id, mcpInitializeResult{
		ProtocolVersion: negotiateProtocolVersion(params.ProtocolVersion),
		Capabilities:    mcpServerCapability{Tools: mcpToolsCapability{}},
		ServerInfo:      mcpServerInfo{Name: serverName, Version: serverVersion},
	})
}

func negotiateProtocolVersion(requested string) string {
	requested = strings.TrimSpace(requested)
	for _, version := range supportedProtocolVersions {
		if requested == version {
			return version
		}
	}
	return preferredProtocolVersion
}

func (server *mcpServer) handleCallTool(id json.RawMessage, rawParams json.RawMessage) *rpcResponse {
	var params mcpCallToolParams
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 {
		return errorResponse(id, -32602, "Invalid params: tool name is required")
	}
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return errorResponse(id, -32602, "Invalid params: "+err.Error())
	}
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return errorResponse(id, -32602, "Invalid params: tool name is required")
	}
	for _, tool := range server.toolCatalog() {
		if tool.name != name {
			continue
		}
		text, err := tool.run(params.Arguments)
		if err != nil {
			server.logger.Printf("tool %s failed: %v", name, err)
			return successResponse(id, errorToolResult(err.Error()))
		}
		return successResponse(id, mcpCallToolResult{
			Content: []mcpContentBlock{{Type: "text", Text: text}},
			IsError: false,
		})
	}
	return errorResponse(id, -32602, "unknown tool: "+name)
}

func (server *mcpServer) listTools() []mcpTool {
	catalog := server.toolCatalog()
	tools := make([]mcpTool, 0, len(catalog))
	for _, tool := range catalog {
		tools = append(tools, mcpTool{Name: tool.name, Description: tool.description, InputSchema: tool.schema})
	}
	return tools
}

func (server *mcpServer) toolCatalog() []toolDefinition {
	return []toolDefinition{
		{
			name:        "list_tasks",
			description: "List IMTREX tasks with status, findings counts, token totals, and the active task ID.",
			schema:      objectSchema(nil),
			run:         server.runListTasks,
		},
		{
			name:        "get_task",
			description: "Get details for one IMTREX task by task_id.",
			schema: objectSchema(map[string]any{
				"task_id": stringProperty("IMTREX task ID."),
			}, "task_id"),
			run: server.runGetTask,
		},
		{
			name:        "start_task",
			description: "Create and launch a new IMTREX task from a goal. The goal must be at least 80 characters unless it includes [targetless].",
			schema: objectSchema(map[string]any{
				"goal":            stringProperty("Task objective; at least 80 characters unless marked [targetless]."),
				"description":     stringProperty("Optional short task description."),
				"name":            stringProperty("Optional task name."),
				"timeout_seconds": integerProperty("Optional task timeout in seconds; 0 uses the server default."),
			}, "goal"),
			run: server.runStartTask,
		},
		{
			name:        "pause_task",
			description: "Pause a running or queued IMTREX task.",
			schema: objectSchema(map[string]any{
				"task_id": stringProperty("IMTREX task ID."),
			}, "task_id"),
			run: server.runPauseTask,
		},
		{
			name:        "resume_task",
			description: "Resume a paused IMTREX task.",
			schema: objectSchema(map[string]any{
				"task_id": stringProperty("IMTREX task ID."),
			}, "task_id"),
			run: server.runResumeTask,
		},
		{
			name:        "get_task_coverage",
			description: "Get asset coverage metrics for one IMTREX task.",
			schema: objectSchema(map[string]any{
				"task_id": stringProperty("IMTREX task ID."),
			}, "task_id"),
			run: server.runGetTaskCoverage,
		},
		{
			name:        "get_task_egress",
			description: "Get the egress allowlist, audit metadata, and recent decisions for one IMTREX task.",
			schema: objectSchema(map[string]any{
				"task_id": stringProperty("IMTREX task ID."),
			}, "task_id"),
			run: server.runGetTaskEgress,
		},
		{
			name:        "list_findings",
			description: "List IMTREX findings with optional filters and pagination (default page 1, limit 20; maximum limit 200).",
			schema: objectSchema(map[string]any{
				"task_id":             stringProperty("Filter by task ID."),
				"severity":            stringProperty("Filter by severity."),
				"status":              stringProperty("Filter by finding status."),
				"vulnclass":           stringProperty("Filter by vulnerability class."),
				"query":               stringProperty("Free-text search query."),
				"sort":                stringProperty("Sort order, for example severity or time."),
				"asset_scope":         stringProperty("Filter by asset scope."),
				"verification_status": stringProperty("Filter by verification status."),
				"report_state":        stringProperty("Filter by report state."),
				"page":                integerProperty("Page number starting at 1 (default 1)."),
				"limit":               integerProperty("Page size from 1 to 200 (default 20)."),
			}),
			run: server.runListFindings,
		},
		{
			name:        "get_finding",
			description: "Get one IMTREX finding by string finding_id, optionally with context_task for task visibility.",
			schema: objectSchema(map[string]any{
				"finding_id":   stringProperty("15-character finding ID."),
				"context_task": stringProperty("Optional task ID used for inherited finding visibility."),
			}, "finding_id"),
			run: server.runGetFinding,
		},
		{
			name:        "start_finding_retest",
			description: "Start an automated retest for one IMTREX finding by string finding_id.",
			schema: objectSchema(map[string]any{
				"finding_id": stringProperty("15-character finding ID."),
				"notes":      stringProperty("Optional retest notes, up to 64 KiB."),
			}, "finding_id"),
			run: server.runStartFindingRetest,
		},
		{
			name:        "get_task_report",
			description: "Generate the Markdown report for one IMTREX task.",
			schema: objectSchema(map[string]any{
				"task_id": stringProperty("IMTREX task ID."),
			}, "task_id"),
			run: server.runGetTaskReport,
		},
	}
}

func (server *mcpServer) runListTasks(arguments json.RawMessage) (string, error) {
	var args listTasksArguments
	if err := decodeArguments(arguments, &args); err != nil {
		return "", err
	}
	return server.client.get("/api/tasks", nil)
}

func (server *mcpServer) runGetTask(arguments json.RawMessage) (string, error) {
	taskID, err := decodeTaskIDArgument(arguments)
	if err != nil {
		return "", err
	}
	return server.client.get("/api/tasks/"+url.PathEscape(taskID), nil)
}

func (server *mcpServer) runStartTask(arguments json.RawMessage) (string, error) {
	var args startTaskArguments
	if err := decodeArguments(arguments, &args); err != nil {
		return "", err
	}
	args.Goal = strings.TrimSpace(args.Goal)
	if args.Goal == "" {
		return "", fmt.Errorf("invalid arguments: goal is required")
	}
	if len(args.Goal) > maxTextArgumentBytes {
		return "", fmt.Errorf("invalid arguments: goal must not exceed %d bytes", maxTextArgumentBytes)
	}
	args.Description = strings.TrimSpace(args.Description)
	if len(args.Description) > maxTextArgumentBytes {
		return "", fmt.Errorf("invalid arguments: description must not exceed %d bytes", maxTextArgumentBytes)
	}
	args.Name = strings.TrimSpace(args.Name)
	if len(args.Name) > maxTextArgumentBytes {
		return "", fmt.Errorf("invalid arguments: name must not exceed %d bytes", maxTextArgumentBytes)
	}
	if args.TimeoutSeconds < 0 {
		return "", fmt.Errorf("invalid arguments: timeout_seconds must not be negative")
	}
	return server.client.post("/api/tasks", args)
}

func (server *mcpServer) runPauseTask(arguments json.RawMessage) (string, error) {
	return server.runTaskControl("pause", arguments)
}

func (server *mcpServer) runResumeTask(arguments json.RawMessage) (string, error) {
	return server.runTaskControl("resume", arguments)
}

func (server *mcpServer) runTaskControl(action string, arguments json.RawMessage) (string, error) {
	taskID, err := decodeTaskIDArgument(arguments)
	if err != nil {
		return "", err
	}
	return server.client.post("/api/tasks/"+url.PathEscape(taskID)+"/control", map[string]string{"action": action})
}

func (server *mcpServer) runGetTaskCoverage(arguments json.RawMessage) (string, error) {
	taskID, err := decodeTaskIDArgument(arguments)
	if err != nil {
		return "", err
	}
	return server.client.get("/api/tasks/"+url.PathEscape(taskID)+"/coverage", nil)
}

func (server *mcpServer) runGetTaskEgress(arguments json.RawMessage) (string, error) {
	taskID, err := decodeTaskIDArgument(arguments)
	if err != nil {
		return "", err
	}
	return server.client.get("/api/tasks/"+url.PathEscape(taskID)+"/egress", nil)
}

func (server *mcpServer) runListFindings(arguments json.RawMessage) (string, error) {
	var args listFindingsArguments
	if err := decodeArguments(arguments, &args); err != nil {
		return "", err
	}
	if args.Page < 0 {
		return "", fmt.Errorf("invalid arguments: page must be a positive integer")
	}
	if args.Limit < 0 || args.Limit > 200 {
		return "", fmt.Errorf("invalid arguments: limit must be between 1 and 200")
	}
	page := args.Page
	if page == 0 {
		page = 1
	}
	limit := args.Limit
	if limit == 0 {
		limit = 20
	}
	query := url.Values{}
	query.Set("page", strconv.Itoa(page))
	query.Set("limit", strconv.Itoa(limit))
	setQueryValue(query, "task_id", args.TaskID)
	setQueryValue(query, "severity", args.Severity)
	setQueryValue(query, "status", args.Status)
	setQueryValue(query, "vulnclass", args.VulnClass)
	setQueryValue(query, "q", args.Query)
	setQueryValue(query, "sort", args.Sort)
	setQueryValue(query, "asset_scope", args.AssetScope)
	setQueryValue(query, "verification_status", args.VerificationStatus)
	setQueryValue(query, "report_state", args.ReportState)
	return server.client.get("/api/exploration/findings", query)
}

func (server *mcpServer) runGetFinding(arguments json.RawMessage) (string, error) {
	var args getFindingArguments
	if err := decodeArguments(arguments, &args); err != nil {
		return "", err
	}
	findingID := strings.TrimSpace(args.FindingID)
	if findingID == "" {
		return "", fmt.Errorf("invalid arguments: finding_id is required")
	}
	query := url.Values{}
	setQueryValue(query, "context_task", args.ContextTask)
	path := "/api/exploration/findings/" + url.PathEscape(findingID)
	return server.client.get(path, query)
}

func (server *mcpServer) runStartFindingRetest(arguments json.RawMessage) (string, error) {
	var args startFindingRetestArguments
	if err := decodeArguments(arguments, &args); err != nil {
		return "", err
	}
	findingID := strings.TrimSpace(args.FindingID)
	if findingID == "" {
		return "", fmt.Errorf("invalid arguments: finding_id is required")
	}
	notes := strings.TrimSpace(args.Notes)
	if len(notes) > maxTextArgumentBytes {
		return "", fmt.Errorf("invalid arguments: notes must not exceed %d bytes", maxTextArgumentBytes)
	}
	path := "/api/exploration/findings/" + url.PathEscape(findingID) + "/retests"
	return server.client.post(path, map[string]string{"notes": notes})
}

func (server *mcpServer) runGetTaskReport(arguments json.RawMessage) (string, error) {
	taskID, err := decodeTaskIDArgument(arguments)
	if err != nil {
		return "", err
	}
	query := url.Values{}
	query.Set("task", taskID)
	return server.client.get("/api/report", query)
}

func decodeArguments(arguments json.RawMessage, destination any) error {
	trimmed := bytes.TrimSpace(arguments)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid arguments: unexpected trailing data")
	}
	return nil
}

func decodeTaskIDArgument(arguments json.RawMessage) (string, error) {
	var args taskIDArguments
	if err := decodeArguments(arguments, &args); err != nil {
		return "", err
	}
	taskID := strings.TrimSpace(args.TaskID)
	if taskID == "" {
		return "", fmt.Errorf("invalid arguments: task_id is required")
	}
	if !isSafeTaskID(taskID) {
		return "", fmt.Errorf("invalid arguments: task_id contains invalid characters")
	}
	return taskID, nil
}

func isSafeTaskID(taskID string) bool {
	if len(taskID) > 128 {
		return false
	}
	for _, character := range taskID {
		if unicode.IsControl(character) || unicode.IsSpace(character) || character == '/' || character == '\\' {
			return false
		}
	}
	return true
}

func setQueryValue(query url.Values, key string, value string) {
	trimmed := strings.TrimSpace(value)
	if trimmed != "" {
		query.Set(key, trimmed)
	}
}

func objectSchema(properties map[string]any, required ...string) mcpInputSchema {
	return mcpInputSchema{
		Type:                 "object",
		Properties:           properties,
		Required:             required,
		AdditionalProperties: false,
	}
}

func stringProperty(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func integerProperty(description string) map[string]any {
	return map[string]any{"type": "integer", "description": description}
}

func errorToolResult(message string) mcpCallToolResult {
	return mcpCallToolResult{
		Content: []mcpContentBlock{{Type: "text", Text: message}},
		IsError: true,
	}
}

func successResponse(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: jsonRPCVersion, ID: id, Result: result}
}

func errorResponse(id json.RawMessage, code int, message string) *rpcResponse {
	return &rpcResponse{JSONRPC: jsonRPCVersion, ID: id, Error: &rpcError{Code: code, Message: message}}
}

func writeResponse(writer io.Writer, response *rpcResponse) error {
	encoded, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	encoded = append(encoded, '\n')
	if _, err := writer.Write(encoded); err != nil {
		return fmt.Errorf("write response: %w", err)
	}
	return nil
}
