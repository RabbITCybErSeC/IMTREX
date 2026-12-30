package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestOllamaConfigFromNormalizesBaseURLAndIsKeyless(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		baseURL   string
		apiKey    string
		wantBase  string
		wantModel string
	}{
		{
			name:      "empty uses local default",
			wantBase:  "http://127.0.0.1:11434/v1",
			wantModel: "llama3.2",
		},
		{
			name:      "host port without path gains v1",
			baseURL:   "http://10.0.0.5:11434",
			apiKey:    "should-not-be-used",
			wantBase:  "http://10.0.0.5:11434/v1",
			wantModel: "qwen2.5",
		},
		{
			name:      "trailing slash normalized",
			baseURL:   "http://localhost:11434/",
			wantBase:  "http://localhost:11434/v1",
			wantModel: "llama3.2",
		},
		{
			name:      "existing v1 trailing slash normalized",
			baseURL:   "http://localhost:11434/v1/",
			wantBase:  "http://localhost:11434/v1",
			wantModel: "llama3.2",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			model := ""
			if testCase.wantModel == "qwen2.5" {
				model = "qwen2.5"
			}
			config := ConfigFrom("OLLAMA", model, testCase.baseURL, testCase.apiKey, "")
			if config.Format != ProviderFormatOllama {
				t.Fatalf("format=%v, want ollama", config.Format)
			}
			if config.BaseURL != testCase.wantBase {
				t.Fatalf("base_url=%q, want %q", config.BaseURL, testCase.wantBase)
			}
			if config.Model != testCase.wantModel {
				t.Fatalf("model=%q, want %q", config.Model, testCase.wantModel)
			}
			if config.APIKey != "" {
				t.Fatalf("ollama api key=%q, want empty (keyless)", config.APIKey)
			}
			if config.Provider() != "ollama" {
				t.Fatalf("provider=%q, want ollama", config.Provider())
			}
		})
	}
}

func TestBedrockGatewayConfigFromAndProviderName(t *testing.T) {
	t.Parallel()

	config := ConfigFrom("BEDROCK-GATEWAY", "claude-sonnet", "https://gateway.example/v1/chat/completions/", "key", "")
	if config.Format != ProviderFormatBedrockGateway {
		t.Fatalf("format=%v, want bedrock-gateway", config.Format)
	}
	if config.BaseURL != "https://gateway.example/v1" {
		t.Fatalf("base_url=%q, want https://gateway.example/v1", config.BaseURL)
	}
	if config.Provider() != "bedrock-gateway" {
		t.Fatalf("provider=%q, want bedrock-gateway", config.Provider())
	}
	if _, err := config.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

func TestOllamaProviderFromEnvIsKeylessAndCaseInsensitive(t *testing.T) {
	t.Setenv("IMTREX_LLM_PROVIDER", "OLLAMA")
	t.Setenv("IMTREX_LLM_BASE_URL", "http://10.1.2.3:11434/")
	t.Setenv("IMTREX_LLM_MODEL", "")
	t.Setenv("OPENAI_API_KEY", "sk-openai-must-not-be-used")

	config, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false for explicit ollama provider")
	}
	if config.Format != ProviderFormatOllama {
		t.Fatalf("format=%v, want ollama", config.Format)
	}
	if config.BaseURL != "http://10.1.2.3:11434/v1" {
		t.Fatalf("base_url=%q, want normalized /v1", config.BaseURL)
	}
	if config.APIKey != "" {
		t.Fatalf("ollama inherited API key %q", config.APIKey)
	}
	if config.Model == "" {
		t.Fatal("empty ollama model default")
	}

	t.Setenv("IMTREX_LLM_BASE_URL", "")
	config, ok = FromEnv()
	if !ok || config.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("FromEnv default base_url=%q ok=%v", config.BaseURL, ok)
	}
}

func TestProviderOpenAIResponsesDefaultModelUpdated(t *testing.T) {
	t.Parallel()

	config := ConfigFrom("openai-responses", "", "https://gateway.example/v1", "key", "")
	if config.Model == "gpt-5" {
		t.Fatal("openai-responses still defaults to retired gpt-5")
	}
	if config.Model == "" {
		t.Fatal("openai-responses default model is empty")
	}
}

func TestProviderValidatesUserAgentAndCustomHeaders(t *testing.T) {
	t.Parallel()

	if got, err := ValidateUserAgent("  imtrex-gateway/1.0  "); err != nil || got != "imtrex-gateway/1.0" {
		t.Fatalf("ValidateUserAgent trim = %q, %v", got, err)
	}
	if _, err := ValidateUserAgent("agent\r\nX-Injected: 1"); err == nil {
		t.Fatal("ValidateUserAgent accepted CR/LF")
	}
	if _, err := ValidateUserAgent(strings.Repeat("a", 257)); err == nil {
		t.Fatal("ValidateUserAgent accepted more than 256 bytes")
	}
	if _, err := ValidateCustomHeaders(HeaderConfig{"Bad Header": "value"}); err == nil {
		t.Fatal("ValidateCustomHeaders accepted an invalid header name")
	}
	if _, err := ValidateCustomHeaders(HeaderConfig{"X-Test": "value\nInjected: 1"}); err == nil {
		t.Fatal("ValidateCustomHeaders accepted a control character")
	}

	config := ConfigFrom("bedrock-gateway", "model", "https://gateway.example/v1", "key", "")
	config.UserAgent = "bad\nagent"
	if _, err := config.NewProvider(); err == nil {
		t.Fatal("NewProvider accepted a control character in User-Agent")
	}
}

func TestOllamaConnectionIsKeylessAgainstOpenAIMock(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-openai-env-should-not-be-sent")

	var (
		requestCount  int
		authorization string
		requestPath   string
	)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestCount++
		authorization = request.Header.Get("Authorization")
		requestPath = request.URL.Path
		writer.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()

	config := ConfigFrom("ollama", "llama3.2", server.URL, "", "")
	config.Stream = false
	_, reply, err := TestConnection(context.Background(), config)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if reply != "OK" {
		t.Fatalf("reply=%q, want OK", reply)
	}
	if requestCount != 1 {
		t.Fatalf("requests=%d, want 1", requestCount)
	}
	if requestPath != "/v1/chat/completions" {
		t.Fatalf("path=%q, want /v1/chat/completions", requestPath)
	}
	if authorization != "" {
		t.Fatalf("ollama sent Authorization header %q", authorization)
	}
}

func TestProviderClipBodySanitizesCRLF(t *testing.T) {
	t.Parallel()

	body := clipBody("line one\r\nline two\nline three")
	if strings.ContainsAny(body, "\r\n") {
		t.Fatalf("clipBody left raw CR/LF in %q", body)
	}
	if !strings.Contains(body, "line one") || !strings.Contains(body, "line three") {
		t.Fatalf("clipBody lost body content: %q", body)
	}
}

func TestBedrockGatewaySendsCustomHeadersAndUserAgent(t *testing.T) {
	t.Parallel()

	var (
		mutex         sync.Mutex
		requestCount  int
		receivedToken string
		receivedUA    string
		receivedAuth  string
	)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		mutex.Lock()
		requestCount++
		receivedToken = request.Header.Get("X-Gateway-Token")
		receivedUA = request.Header.Get("User-Agent")
		receivedAuth = request.Header.Get("Authorization")
		mutex.Unlock()
		writer.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(writer, `{"choices":[{"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`)
	}))
	defer server.Close()

	config := ConfigFrom("bedrock-gateway", "bedrock-model", server.URL+"/v1", "gateway-key", "")
	config.Stream = false
	config.CustomHeaders = HeaderConfig{"X-Gateway-Token": "header-secret"}
	config.UserAgent = "imtrex-bedrock/1.0"

	_, reply, err := TestConnection(context.Background(), config)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if reply != "OK" {
		t.Fatalf("reply=%q, want OK", reply)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if requestCount != 1 {
		t.Fatalf("requests=%d, want 1", requestCount)
	}
	if receivedToken != "header-secret" {
		t.Fatalf("X-Gateway-Token=%q, want header-secret", receivedToken)
	}
	if receivedUA != "imtrex-bedrock/1.0" {
		t.Fatalf("User-Agent=%q, want imtrex-bedrock/1.0", receivedUA)
	}
	if receivedAuth != "Bearer gateway-key" {
		t.Fatalf("Authorization=%q, want Bearer gateway-key", receivedAuth)
	}
}
