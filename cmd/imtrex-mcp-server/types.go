package main

import (
	"encoding/json"
	"net/http"
)

const (
	jsonRPCVersion           = "2.0"
	preferredProtocolVersion = "2025-11-25"
	protocolVersion20250618  = "2025-06-18"
	serverName               = "imtrex-mcp-server"
	serverVersion            = "1.0.0"
)

var supportedProtocolVersions = []string{preferredProtocolVersion, protocolVersion20250618}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpInitializeParams struct {
	ProtocolVersion string `json:"protocolVersion"`
	Capabilities    any    `json:"capabilities,omitempty"`
	ClientInfo      any    `json:"clientInfo,omitempty"`
}

type mcpInitializeResult struct {
	ProtocolVersion string              `json:"protocolVersion"`
	Capabilities    mcpServerCapability `json:"capabilities"`
	ServerInfo      mcpServerInfo       `json:"serverInfo"`
}

type mcpServerCapability struct {
	Tools mcpToolsCapability `json:"tools"`
}

type mcpToolsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

type mcpServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type mcpListToolsResult struct {
	Tools []mcpTool `json:"tools"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema mcpInputSchema `json:"inputSchema"`
}

type mcpInputSchema struct {
	Type                 string         `json:"type"`
	Properties           map[string]any `json:"properties,omitempty"`
	Required             []string       `json:"required,omitempty"`
	AdditionalProperties bool           `json:"additionalProperties"`
}

type mcpCallToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type mcpCallToolResult struct {
	Content []mcpContentBlock `json:"content"`
	IsError bool              `json:"isError"`
}

type mcpContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type apiClient struct {
	baseURL    string
	token      string
	httpClient *http.Client
}
