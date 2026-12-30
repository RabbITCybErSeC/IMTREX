package ghidra

import (
	"errors"
	"time"
)

const (
	BaseURLEnvironment  = "IMTREX_GHIDRA_URL"
	APITokenEnvironment = "IMTREX_GHIDRA_API_TOKEN"

	NotConfiguredMessage = "Ghidra is not configured (set IMTREX_GHIDRA_URL to enable the optional analysis sidecar)"
)

var ErrNotConfigured = errors.New(NotConfiguredMessage)

const (
	AnalysisQueued    = "queued"
	AnalysisRunning   = "running"
	AnalysisCompleted = "completed"
	AnalysisFailed    = "failed"
)

type Config struct {
	BaseURL          string
	APIToken         string
	Timeout          time.Duration
	PollInterval     time.Duration
	MaxResponseBytes int64
	MaxUploadBytes   int64
}

type UploadResponse struct {
	BinaryID string `json:"binary_id"`
	Name     string `json:"name,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Status   string `json:"status,omitempty"`
}

type AnalyzeRequest struct {
	BinaryID string `json:"binary_id"`
}

type AnalysisStatus struct {
	BinaryID  string `json:"binary_id"`
	Status    string `json:"status"`
	Message   string `json:"message,omitempty"`
	Functions int    `json:"functions,omitempty"`
	Imports   int    `json:"imports,omitempty"`
	Strings   int    `json:"strings,omitempty"`
}

type DecompileRequest struct {
	BinaryID string `json:"binary_id"`
	Function string `json:"function"`
}

type DecompileResponse struct {
	BinaryID  string `json:"binary_id,omitempty"`
	Function  string `json:"function"`
	Address   string `json:"address,omitempty"`
	Signature string `json:"signature,omitempty"`
	Code      string `json:"code"`
}

type StringsRequest struct {
	BinaryID  string `json:"binary_id"`
	MinLength int    `json:"min_length,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type StringsResponse struct {
	BinaryID string   `json:"binary_id,omitempty"`
	Strings  []string `json:"strings"`
}

type ImportsRequest struct {
	BinaryID string `json:"binary_id"`
}

type ImportEntry struct {
	Name    string `json:"name"`
	Library string `json:"library,omitempty"`
	Address string `json:"address,omitempty"`
}

type ImportsResponse struct {
	BinaryID string        `json:"binary_id,omitempty"`
	Imports  []ImportEntry `json:"imports"`
}

type FunctionsRequest struct {
	BinaryID string `json:"binary_id"`
	Limit    int    `json:"limit,omitempty"`
}

type FunctionEntry struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
}

type FunctionsResponse struct {
	BinaryID  string          `json:"binary_id,omitempty"`
	Functions []FunctionEntry `json:"functions"`
}

type ErrorResponse struct {
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}
