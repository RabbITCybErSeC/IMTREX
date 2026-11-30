package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type capturedConnectionRequest struct {
	Path          string
	SessionHeader string
	Body          map[string]any
}

func TestConnectionMirrorsProtocolAndSessionHeader(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		provider       string
		model          string
		streaming      bool
		thinkingType   string
		effort         string
		maxTokensField string
		wantPath       string
		responseType   string
		responseBody   string
		checkBody      func(t *testing.T, body map[string]any)
	}{
		{
			name:         "anthropic stream",
			provider:     "anthropic",
			model:        "claude-test",
			streaming:    true,
			thinkingType: "disabled",
			effort:       "low",
			wantPath:     "/v1/messages",
			responseType: "text/event-stream",
			responseBody: strings.Join([]string{
				`event: message_start`,
				`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":5,"output_tokens":1}}}`,
				``,
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"OK"}}`,
				``,
				`event: message_delta`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}`,
				``,
				`event: message_stop`,
				`data: {"type":"message_stop"}`,
				``,
			}, "\n"),
			checkBody: func(t *testing.T, body map[string]any) {
				t.Helper()
				thinking, _ := body["thinking"].(map[string]any)
				if thinking["type"] != "disabled" {
					t.Fatalf("thinking=%v, want type=disabled", body["thinking"])
				}
				outputConfig, _ := body["output_config"].(map[string]any)
				if outputConfig["effort"] != "low" {
					t.Fatalf("output_config=%v, want effort=low", body["output_config"])
				}
			},
		},
		{
			name:           "openai non-streaming max_completion_tokens",
			provider:       "openai",
			model:          "gpt-5-test",
			streaming:      false,
			effort:         "medium",
			maxTokensField: "max_completion_tokens",
			wantPath:       "/chat/completions",
			responseType:   "application/json",
			responseBody:   `{"choices":[{"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":1}}`,
			checkBody: func(t *testing.T, body map[string]any) {
				t.Helper()
				if body["reasoning_effort"] != "medium" {
					t.Fatalf("reasoning_effort=%v, want medium", body["reasoning_effort"])
				}
				if _, ok := body["max_completion_tokens"]; !ok {
					t.Fatalf("expected max_completion_tokens in request body: %v", body)
				}
				if _, hasLegacyMax := body["max_tokens"]; hasLegacyMax {
					t.Fatalf("unexpected legacy max_tokens alongside max_completion_tokens: %v", body)
				}
			},
		},
		{
			name:         "openai-responses non-streaming",
			provider:     "openai-responses",
			model:        "gpt-5-resp",
			streaming:    false,
			effort:       "low",
			wantPath:     "/responses",
			responseType: "application/json",
			responseBody: `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"OK"}]}],"usage":{"input_tokens":5,"output_tokens":1}}`,
			checkBody: func(t *testing.T, body map[string]any) {
				t.Helper()
				reasoning, _ := body["reasoning"].(map[string]any)
				if reasoning["effort"] != "low" {
					t.Fatalf("reasoning=%v, want effort=low", body["reasoning"])
				}
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var captured capturedConnectionRequest
			var requestCount atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				requestCount.Add(1)
				rawBody, err := io.ReadAll(request.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
				}
				var parsed map[string]any
				if err := json.Unmarshal(rawBody, &parsed); err != nil {
					t.Errorf("unmarshal body: %v", err)
				}
				captured = capturedConnectionRequest{
					Path:          request.URL.Path,
					SessionHeader: request.Header.Get("x-opencode-session"),
					Body:          parsed,
				}
				writer.Header().Set("content-type", testCase.responseType)
				_, _ = io.WriteString(writer, testCase.responseBody)
			}))
			defer server.Close()

			config := ConfigFrom(testCase.provider, testCase.model, server.URL, "test-key", "")
			config.Stream = testCase.streaming
			config.ThinkingType = testCase.thinkingType
			config.ReasoningEffort = testCase.effort
			config.MaxTokensField = testCase.maxTokensField
			config.SessionHeaderKey = "x-opencode-session"

			_, reply, err := TestConnection(context.Background(), config)
			if err != nil {
				t.Fatalf("TestConnection failed: %v", err)
			}
			if reply != "OK" {
				t.Fatalf("reply=%q, want %q", reply, "OK")
			}
			if requestCount.Load() != 1 {
				t.Fatalf("requests=%d, want 1", requestCount.Load())
			}
			if captured.Path != testCase.wantPath {
				t.Fatalf("path=%q, want %q", captured.Path, testCase.wantPath)
			}
			if !strings.HasPrefix(captured.SessionHeader, "conntest-") || len(captured.SessionHeader) <= len("conntest-") {
				t.Fatalf("session header=%q, want nonempty conntest-* value", captured.SessionHeader)
			}
			if _, hasTools := captured.Body["tools"]; hasTools {
				t.Fatalf("connection test must not send tools, got %v", captured.Body["tools"])
			}
			testCase.checkBody(t, captured.Body)
		})
	}
}

func TestConnectionRejectsEmptyAndUnexpectedToolCalls(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		provider     string
		streaming    bool
		responseType string
		responseBody string
		wantErrPart  string
	}{
		{
			name:         "non-streaming whitespace only",
			provider:     "openai",
			streaming:    false,
			responseType: "application/json",
			responseBody: `{"choices":[{"message":{"role":"assistant","content":"   \n\t  "},"finish_reason":"stop"}]}`,
			wantErrPart:  "no content",
		},
		{
			name:         "streaming thinking only without text",
			provider:     "anthropic",
			streaming:    true,
			responseType: "text/event-stream",
			responseBody: strings.Join([]string{
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"pondering"}}`,
				``,
				`event: message_delta`,
				`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}`,
				``,
				`event: message_stop`,
				`data: {"type":"message_stop"}`,
				``,
			}, "\n"),
			wantErrPart: "no content",
		},
		{
			name:         "streaming unexpected tool call",
			provider:     "anthropic",
			streaming:    true,
			responseType: "text/event-stream",
			responseBody: strings.Join([]string{
				`event: content_block_start`,
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"Bash"}}`,
				``,
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"id\"}"}}`,
				``,
				`event: message_delta`,
				`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}`,
				``,
				`event: message_stop`,
				`data: {"type":"message_stop"}`,
				``,
			}, "\n"),
			wantErrPart: "unexpected tool call",
		},
		{
			name:         "non-streaming unexpected tool call",
			provider:     "openai",
			streaming:    false,
			responseType: "application/json",
			responseBody: `{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"id\"}"}}]},"finish_reason":"tool_calls"}]}`,
			wantErrPart:  "unexpected tool call",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var requestCount atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				requestCount.Add(1)
				writer.Header().Set("content-type", testCase.responseType)
				_, _ = io.WriteString(writer, testCase.responseBody)
			}))
			defer server.Close()

			config := ConfigFrom(testCase.provider, "test-model", server.URL, "test-key", "")
			config.Stream = testCase.streaming
			config.Retry.EmptyAttempts = -1

			_, reply, err := TestConnection(context.Background(), config)
			if err == nil {
				t.Fatalf("expected error containing %q, got reply=%q", testCase.wantErrPart, reply)
			}
			if !strings.Contains(err.Error(), testCase.wantErrPart) {
				t.Fatalf("error=%q, want substring %q", err.Error(), testCase.wantErrPart)
			}
			if requestCount.Load() != 1 {
				t.Fatalf("requests=%d, want 1 (no follow-up or retry)", requestCount.Load())
			}
		})
	}
}

func TestConnectionPropagatesCancellationWithoutRetry(t *testing.T) {
	t.Parallel()

	var requestCount atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		requestCount.Add(1)
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-request.Context().Done():
		case <-release:
		}
	}))
	// LIFO defer order unblocks the handler before httptest.Server.Close waits for active requests.
	defer server.Close()
	defer close(release)

	config := ConfigFrom("openai", "test-model", server.URL, "test-key", "")
	config.Stream = true

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := TestConnection(ctx, config)
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for outbound connection check request")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TestConnection did not terminate promptly after cancellation")
	}
	if requestCount.Load() != 1 {
		t.Fatalf("requests=%d, want 1 (no retry after cancellation)", requestCount.Load())
	}
}
