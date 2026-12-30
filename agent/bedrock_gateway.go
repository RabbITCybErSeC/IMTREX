package agent

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
)

const (
	defaultOllamaBaseURL        = "http://127.0.0.1:11434/v1"
	defaultOllamaModel          = "llama3.2"
	defaultOpenAIResponsesModel = "gpt-5.1"
	maxUserAgentBytes           = 256
)

// NormalizeProviderBaseURL canonicalizes a provider base URL: trailing slashes
// and a copied full endpoint path are removed, and Ollama gains the /v1 root its
// OpenAI-compatible API expects.
func NormalizeProviderBaseURL(provider, raw string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case string(ProviderFormatOllama):
		return normalizeOllamaBaseURL(raw)
	case string(ProviderFormatOpenAI), string(ProviderFormatBedrockGateway):
		trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
		return strings.TrimRight(strings.TrimSuffix(trimmed, "/chat/completions"), "/")
	case string(ProviderFormatOpenAIResponses):
		trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
		return strings.TrimRight(strings.TrimSuffix(trimmed, "/responses"), "/")
	case string(ProviderFormatAnthropic):
		trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
		return strings.TrimRight(strings.TrimSuffix(trimmed, "/v1/messages"), "/")
	default:
		return strings.TrimRight(strings.TrimSpace(raw), "/")
	}
}

func normalizeOllamaBaseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultOllamaBaseURL
	}
	trimmed = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(trimmed, "/"), "/chat/completions"), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return trimmed
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/v1"
		return strings.TrimRight(parsed.String(), "/")
	}
	return trimmed
}

func resolveHeaderConfig(value any) (HeaderConfig, error) {
	switch headers := value.(type) {
	case nil:
		return nil, nil
	case HeaderConfig:
		return headers, nil
	case map[string]string:
		return HeaderConfig(headers), nil
	default:
		return nil, fmt.Errorf("custom headers must be a string map")
	}
}

// ValidateCustomHeaders trims and validates custom HTTP header names and
// values. Control characters are rejected so a header cannot inject extra lines.
func ValidateCustomHeaders(headers HeaderConfig) (HeaderConfig, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	cleaned := make(HeaderConfig, len(headers))
	for rawName, rawValue := range headers {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, fmt.Errorf("custom header name must not be empty")
		}
		if !validHeaderName(name) {
			return nil, fmt.Errorf("invalid custom header name %q", name)
		}
		if !validHeaderValue(rawValue) {
			return nil, fmt.Errorf("custom header %q contains control characters", name)
		}
		cleaned[name] = strings.TrimSpace(rawValue)
	}
	return cleaned, nil
}

func validHeaderName(name string) bool {
	for index := 0; index < len(name); index++ {
		character := name[index]
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func validHeaderValue(value string) bool {
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

// ValidateUserAgent trims a User-Agent value, limits it to 256 bytes, and
// rejects control characters (including CR and LF).
func ValidateUserAgent(raw string) (string, error) {
	for _, character := range raw {
		if unicode.IsControl(character) {
			return "", fmt.Errorf("user_agent must not contain control characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > maxUserAgentBytes {
		return "", fmt.Errorf("user_agent must be at most %d bytes", maxUserAgentBytes)
	}
	return trimmed, nil
}
