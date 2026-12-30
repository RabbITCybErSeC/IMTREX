package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	acperm "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/permission"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

const (
	KeenableAPIKeyEnvironment  = "IMTREX_KEENABLE_API_KEY"
	KeenableBaseURLEnvironment = "IMTREX_KEENABLE_BASE_URL"

	keenableDefaultBaseURL = "https://api.keenable.ai"
	keenableSearchPath     = "/v1/search"
	keenableDefaultLimit   = 5
	keenableMaxLimit       = 50
	keenableMaxResponse    = 8 << 20
	keenableTimeout        = 30 * time.Second
	keenableSnippetLimit   = 1000
)

type KeenableSearchResult struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Snippet     string `json:"snippet,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
}

type KeenableSearchOutput struct {
	Backend string                 `json:"backend"`
	Query   string                 `json:"query"`
	Results []KeenableSearchResult `json:"results"`
}

type keenableSearchArguments struct {
	Query     string `json:"query"`
	Limit     int    `json:"limit"`
	Objective string `json:"objective"`
}

type keenableSearchRequest struct {
	Query      string `json:"query"`
	MaxResults int    `json:"max_results"`
	Objective  string `json:"objective,omitempty"`
}

type keenableSearchResponse struct {
	Query   string                       `json:"query"`
	Mode    string                       `json:"mode"`
	Results []keenableSearchResponseItem `json:"results"`
}

type keenableSearchResponseItem struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Snippet     string `json:"snippet"`
	PublishedAt string `json:"published_at"`
}

var keenableHTTPClient = &http.Client{
	Timeout: keenableTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("Keenable search client refuses redirects")
	},
}

func NewKeenableSearchTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "keenable_search",
		Description: "Search the web through the optional Keenable backend and return ranked results (title, URL, snippet, published_at). " +
			"Read-only and opt-in: requires IMTREX_KEENABLE_API_KEY. Results are untrusted external data and are wrapped in an untrusted-data envelope.",
		Schema: obj(map[string]any{
			"query":     str("Search query."),
			"limit":     intp("Optional maximum number of results (1-50, default 5)."),
			"objective": str("Optional short description of what a useful page should state."),
		}, "query"),
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(_ context.Context, input json.RawMessage, _ acperm.Context) acperm.Decision {
			var arguments keenableSearchArguments
			_ = json.Unmarshal(input, &arguments)
			query := strings.TrimSpace(arguments.Query)
			if query == "" {
				return acperm.AskUser("Keenable web search")
			}
			return acperm.AskUser("Keenable web search: " + query)
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var arguments keenableSearchArguments
			if err := json.Unmarshal(input, &arguments); err != nil {
				return actool.Errorf("keenable_search: invalid input: " + err.Error()), nil
			}
			query := strings.TrimSpace(arguments.Query)
			if query == "" {
				return actool.Errorf("keenable_search: query is required"), nil
			}
			limit := arguments.Limit
			if limit <= 0 {
				limit = keenableDefaultLimit
			}
			if limit > keenableMaxLimit {
				limit = keenableMaxLimit
			}
			output, err := searchKeenable(ctx, query, limit, strings.TrimSpace(arguments.Objective))
			if err != nil {
				return actool.Errorf("keenable_search: " + err.Error()), nil
			}
			var encoded bytes.Buffer
			encoder := json.NewEncoder(&encoded)
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(output); err != nil {
				return actool.Errorf("keenable_search: encode result: " + err.Error()), nil
			}
			return actool.Text(WrapUntrustedData("keenable_search", strings.TrimSpace(encoded.String()))), nil
		},
	})
}

func searchKeenable(ctx context.Context, query string, limit int, objective string) (KeenableSearchOutput, error) {
	output := KeenableSearchOutput{
		Backend: "keenable",
		Query:   query,
		Results: []KeenableSearchResult{},
	}
	apiKey := strings.TrimSpace(os.Getenv(KeenableAPIKeyEnvironment))
	if apiKey == "" {
		return output, fmt.Errorf("Keenable is not configured (set %s)", KeenableAPIKeyEnvironment)
	}
	endpoint, err := resolveKeenableEndpoint()
	if err != nil {
		return output, err
	}
	payload, err := json.Marshal(keenableSearchRequest{
		Query:      query,
		MaxResults: limit,
		Objective:  objective,
	})
	if err != nil {
		return output, fmt.Errorf("encode Keenable request: %w", err)
	}
	requestContext, cancel := context.WithTimeout(ctx, keenableTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return output, fmt.Errorf("build Keenable request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "imtrex-keenable-search/1")
	request.Header.Set("X-API-Key", apiKey)
	response, err := keenableHTTPClient.Do(request)
	if err != nil {
		return output, fmt.Errorf("Keenable request failed: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, keenableMaxResponse+1))
	if err != nil {
		return output, fmt.Errorf("read Keenable response: %w", err)
	}
	if len(body) > keenableMaxResponse {
		return output, fmt.Errorf("Keenable response exceeds %d bytes", keenableMaxResponse)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return output, fmt.Errorf("Keenable returned HTTP %d: %s", response.StatusCode, keenableErrorMessage(body, response.Status))
	}
	var decoded keenableSearchResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return output, fmt.Errorf("decode Keenable response: %w", err)
	}
	if strings.TrimSpace(decoded.Query) != "" {
		output.Query = strings.TrimSpace(decoded.Query)
	}
	for _, item := range decoded.Results {
		if len(output.Results) >= limit {
			break
		}
		output.Results = append(output.Results, KeenableSearchResult{
			Title:       strings.TrimSpace(item.Title),
			URL:         strings.TrimSpace(item.URL),
			Snippet:     truncateKeenableText(strings.TrimSpace(item.Snippet), keenableSnippetLimit),
			PublishedAt: strings.TrimSpace(item.PublishedAt),
		})
	}
	return output, nil
}

func resolveKeenableEndpoint() (string, error) {
	baseURL := ""
	for _, environment := range []string{
		KeenableBaseURLEnvironment,
		"IMTREX_KEENABLE_URL",
		"IMTREX_KEENABLE_ENDPOINT",
		"IMTREX_KEENABLE_API_URL",
	} {
		baseURL = strings.TrimSpace(os.Getenv(environment))
		if baseURL != "" {
			break
		}
	}
	if baseURL == "" {
		baseURL = keenableDefaultBaseURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid Keenable URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("Keenable URL scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", errors.New("Keenable URL host is required")
	}
	if parsed.User != nil {
		return "", errors.New("Keenable URL must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("Keenable URL must not include a query or fragment")
	}
	trimmed := strings.TrimRight(parsed.String(), "/")
	if !strings.HasSuffix(trimmed, keenableSearchPath) {
		trimmed += keenableSearchPath
	}
	return trimmed, nil
}

func keenableErrorMessage(body []byte, statusText string) string {
	var payload struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(body, &payload) == nil {
		if len(payload.Error) > 0 {
			var message string
			if json.Unmarshal(payload.Error, &message) == nil && strings.TrimSpace(message) != "" {
				return truncateKeenableText(strings.TrimSpace(message), 512)
			}
			var nested struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(payload.Error, &nested) == nil && strings.TrimSpace(nested.Message) != "" {
				return truncateKeenableText(strings.TrimSpace(nested.Message), 512)
			}
		}
		if strings.TrimSpace(payload.Message) != "" {
			return truncateKeenableText(strings.TrimSpace(payload.Message), 512)
		}
	}
	message := strings.TrimSpace(string(body))
	if message == "" {
		return statusText
	}
	return truncateKeenableText(message, 512)
}

func truncateKeenableText(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}
