// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the dual SQLite graph. See docs/IMTREX-architecture-design.md
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic- or OpenAI-format endpoint. If no key is configured, FromEnv
// returns ok=false and the exploration engine stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/agentcore"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/compaction"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/harness"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/transcript"
	"github.com/RabbITCybErSeC/IMTREX/llmrec"
)

// ProviderFormat identifies one supported provider wire format. Ollama and
// Bedrock Gateway reuse the OpenAI Chat Completions adapter with provider
// specific URL, credential, and header handling.
type ProviderFormat = llm.Format

const (
	ProviderFormatOpenAI          ProviderFormat = llm.FormatOpenAI
	ProviderFormatAnthropic       ProviderFormat = llm.FormatAnthropic
	ProviderFormatOpenAIResponses ProviderFormat = llm.FormatOpenAIResponses
	ProviderFormatOllama          ProviderFormat = "ollama"
	ProviderFormatBedrockGateway  ProviderFormat = "bedrock-gateway"
)

// HeaderConfig carries custom HTTP headers applied to every provider request.
type HeaderConfig map[string]string

// Config describes the LLM backend resolved from the environment.
type Config struct {
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int
	// ThinkingType independently controls the thinking "switch" field (thinking.type):
	//   "" = do not send (the default, compatible with models that lack the field); "disabled" = explicitly off;
	//   "enabled" = on. Fully decoupled from ReasoningEffort -- some APIs have no thinking field and
	//   activate thinking with the effort parameter alone, so the two can be set independently.
	ThinkingType string
	// ReasoningEffort independently controls the thinking "effort" field:
	//   "" = do not send (the default); "low"/"medium"/"high"/"xhigh"/"max" = the corresponding effort.
	//   OpenAI maps it to the top-level reasoning_effort; Anthropic maps it to output_config.effort.
	ReasoningEffort string
	// Stream controls whether this profile uses the streaming (SSE) API. true (the default) = streaming;
	// false = genuinely non-streaming (sends stream:false, takes the complete JSON in one go, via
	// Provider.Complete). Non-streaming can sidestep a gateway's poor SSE implementation (empty frames,
	// dropped thinking frames) at the cost of losing live progress and live token counts during a run.
	// It maps to agentcore.Options.NonStreaming = !Stream.
	Stream bool
	// MaxTokens is the output cap (tokens) for one reply. 0 = do not send the field and let the server
	// default decide (the historical behaviour). It differs from ContextWindowK: the latter is the
	// model's total capacity, used locally only to compute the compaction threshold and never appearing
	// in a request, while this value is sent with every request. It maps to agentcore.Options.MaxTokens.
	MaxTokens int
	// MaxTokensField picks which request field name carries MaxTokens, only for format=openai:
	//   "" = max_tokens (the default); "max_completion_tokens" = the newer field.
	// OpenAI reasoning models (the o series / GPT-5) accept only the latter and reject max_tokens with
	// unsupported_parameter, while most compatible gateways accept only the former, so it is not inferred automatically and is left to the user to pick per endpoint.
	MaxTokensField string
	// SessionHeaderKey, when non-empty, makes every LLM request carry a custom HTTP header named by this
	// value whose value is [the current session's session id] (a chat session = conv-<id>, a worker =
	// exp<x>-worker-i<intent> and so on, see WorkerSessionID). It is for gateways doing prompt caching /
	// sticky routing by a session-id header.
	// Empty = do not send it. The value is attached to the request context by transcript.WithSessionID and
	// read by the RoundTripper, so even one shared provider can emit a different header value per session.
	SessionHeaderKey string
	// CustomHeaders are extra HTTP headers sent on every provider request.
	// It accepts HeaderConfig or map[string]string; the interface keeps Config
	// comparable for the server's cached-provider equality check.
	CustomHeaders any
	// UserAgent overrides the outgoing User-Agent header when non-empty.
	UserAgent string
	// Retry holds this configuration's resolved retry parameters (profile override -> global policy ->
	// builtin defaults, resolved on the server side). The meaning of the three layers is in RetryConfig; a zero value = the builtin defaults throughout.
	Retry RetryConfig
}

// RetryConfig holds the retry parameters that travel with an LLM configuration. Every layer's "count"
// has uniform semantics: 0 = use the builtin default count; negative = disable that layer; >0 = use this
// value. Every layer's "interval": 0 = use that layer's original exponential backoff; >0 = use this fixed interval.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval: SDK connection retries (connection reset/timeout/429/5xx, before
	// the stream starts), mapping directly to llm.Config.MaxRetries / RetryInterval. Default 3 attempts, exponential from 0.5s (capped at 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval: SDK empty-response retries (completed with no content block, openai
	// format only), mapping to llm.Config.EmptyResponseRetries / EmptyResponseInterval.
	// Default 2 attempts on the same exponential ladder.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval: same-provider safe-window retries -- a layer this project adds on top
	// of the SDK, replaying a dropped stream / overload / in-stream 429 only while "no output has been
	// delivered to the caller yet". The SDK cannot see it;
	// it is consumed by server/task_llm.go. Default 2 attempts, exponential from 0.5s (capped at 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK = 200  // unset → assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens (user request)
)

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// a 200K default; otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowK
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	return &compaction.Config{ContextWindow: windowTokens}
}

// FromEnv resolves the LLM provider config:
//
//	IMTREX_LLM_PROVIDER = anthropic|openai (default: inferred from keys)
//	IMTREX_LLM_MODEL    = model id        (default: per provider)
//	IMTREX_LLM_BASE_URL = endpoint        (optional)
//	IMTREX_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials
func FromEnv() (Config, bool) {
	prov := strings.ToLower(strings.TrimSpace(os.Getenv("IMTREX_LLM_PROVIDER")))
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = string(ProviderFormatAnthropic)
		case oaiKey != "":
			prov = string(ProviderFormatOpenAI)
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("IMTREX_LLM_BASE_URL"),
		Model:   os.Getenv("IMTREX_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("IMTREX_LLM_PROXY")),
		// Streaming by default; IMTREX_LLM_STREAM=false/0/off turns it off explicitly for non-streaming.
		Stream: !isFalsy(os.Getenv("IMTREX_LLM_STREAM")),
	}
	switch prov {
	case string(ProviderFormatOpenAI):
		c.Format = ProviderFormatOpenAI
		c.APIKey = oaiKey
		c.BaseURL = NormalizeProviderBaseURL(prov, c.BaseURL)
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case string(ProviderFormatOpenAIResponses):
		c.Format = ProviderFormatOpenAIResponses
		c.APIKey = oaiKey
		c.BaseURL = NormalizeProviderBaseURL(prov, c.BaseURL)
		if c.Model == "" {
			c.Model = defaultOpenAIResponsesModel
		}
	case string(ProviderFormatOllama):
		c.Format = ProviderFormatOllama
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		c.APIKey = ""
		if c.Model == "" {
			c.Model = defaultOllamaModel
		}
		return c, true
	case string(ProviderFormatBedrockGateway):
		c.Format = ProviderFormatBedrockGateway
		c.APIKey = oaiKey
		c.BaseURL = NormalizeProviderBaseURL(prov, c.BaseURL)
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
		return c, true
	default:
		c.Format = ProviderFormatAnthropic
		c.APIKey = anthKey
		c.BaseURL = NormalizeProviderBaseURL(string(ProviderFormatAnthropic), c.BaseURL)
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	if c.APIKey == "" {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	provider = strings.ToLower(strings.TrimSpace(provider))
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // streaming by default; the caller overrides it per profile
	}
	switch provider {
	case string(ProviderFormatOpenAI):
		c.Format = ProviderFormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = NormalizeProviderBaseURL(provider, c.BaseURL)
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case string(ProviderFormatOpenAIResponses):
		c.Format = ProviderFormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = NormalizeProviderBaseURL(provider, c.BaseURL)
		if c.Model == "" {
			c.Model = defaultOpenAIResponsesModel
		}
	case string(ProviderFormatOllama):
		c.Format = ProviderFormatOllama
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		c.APIKey = ""
		if c.Model == "" {
			c.Model = defaultOllamaModel
		}
	case string(ProviderFormatBedrockGateway):
		c.Format = ProviderFormatBedrockGateway
		c.BaseURL = NormalizeProviderBaseURL(provider, c.BaseURL)
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	default:
		c.Format = ProviderFormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = NormalizeProviderBaseURL(string(ProviderFormatAnthropic), c.BaseURL)
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name ("anthropic"/"openai"/...).
func (c Config) Provider() string {
	switch c.Format {
	case ProviderFormatOpenAI:
		return string(ProviderFormatOpenAI)
	case ProviderFormatOpenAIResponses:
		return string(ProviderFormatOpenAIResponses)
	case ProviderFormatOllama:
		return string(ProviderFormatOllama)
	case ProviderFormatBedrockGateway:
		return string(ProviderFormatBedrockGateway)
	}
	return string(ProviderFormatAnthropic)
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	rawHeaders, err := resolveHeaderConfig(c.CustomHeaders)
	if err != nil {
		return nil, err
	}
	headers, err := ValidateCustomHeaders(rawHeaders)
	if err != nil {
		return nil, err
	}
	userAgent, err := ValidateUserAgent(c.UserAgent)
	if err != nil {
		return nil, err
	}
	wireFormat := c.Format
	baseURL := c.BaseURL
	apiKey := strings.TrimSpace(c.APIKey)
	keyless := false
	switch c.Format {
	case ProviderFormatOllama:
		wireFormat = llm.FormatOpenAI
		baseURL = normalizeOllamaBaseURL(baseURL)
		apiKey = ""
		keyless = true
	case ProviderFormatBedrockGateway:
		wireFormat = llm.FormatOpenAI
		baseURL = NormalizeProviderBaseURL(string(ProviderFormatBedrockGateway), baseURL)
		if apiKey == "" {
			keyless = true
		}
	}
	if keyless {
		// llm.NewProvider fills an empty key from OPENAI_API_KEY. A keyless
		// format must never inherit that credential; the transport strips the
		// placeholder Authorization header before sending.
		apiKey = "keyless"
	}
	client, err := quotaAwareHTTPClientWithHeaders(c.Proxy, c.SessionHeaderKey, headers, userAgent, keyless)
	if err != nil {
		return nil, err
	}
	lc := llm.Config{
		Format:     wireFormat,
		BaseURL:    baseURL,
		APIKey:     apiKey,
		Model:      c.Model,
		HTTPClient: client,
	}
	// The thinking switch and effort fields are passed through independently (empty = do not send that field). They are decoupled:
	// you may send only thinking.type, only effort, both, or neither.
	lc.ThinkingType = c.ThinkingType
	lc.ReasoningEffort = c.ReasoningEffort
	// The choice of field name for the output cap (empty = use max_tokens). The cap's "value" is not here:
	// it travels each round with agentcore.Options.MaxTokens, and the provider only decides which key it goes into.
	lc.MaxTokensField = c.MaxTokensField
	// The retry parameters have the same semantics as the SDK's (count 0=default/negative=off, interval 0=exponential backoff/>0=fixed) and are passed through as-is.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	return llm.NewProvider(lc)
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		// Chinese markers are DATA, not UI text: these are the literal phrases Chinese LLM
		// gateways (DeepSeek, Zhipu, Moonshot and the like) put in their error bodies when an
		// account runs out of credit. Dropping them would stop failover from recognizing an
		// exhausted account on those providers.
		"余额不足", "额度不足", "额度已用尽", "欠费",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey  string
	customHeaders     HeaderConfig
	userAgent         string
	omitAuthorization bool
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.omitAuthorization {
		req.Header.Del("Authorization")
	}
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions — exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present.
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	for name, value := range t.customHeaders {
		req.Header.Set(name, value)
	}
	if t.userAgent != "" {
		req.Header.Set("User-Agent", t.userAgent)
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	capt.SetRequest(requestBodySnapshot(req))

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey string) (*http.Client, error) {
	return quotaAwareHTTPClientWithHeaders(proxy, sessionHeaderKey, nil, "", false)
}

func quotaAwareHTTPClientWithHeaders(proxy, sessionHeaderKey string, customHeaders HeaderConfig, userAgent string, omitAuthorization bool) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // empty = direct connection, without falling back to the HTTP_PROXY/HTTPS_PROXY environment variables
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: quotaAwareTransport{
		base:              transport,
		sessionHeaderKey:  strings.TrimSpace(sessionHeaderKey),
		customHeaders:     customHeaders,
		userAgent:         userAgent,
		omitAuthorization: omitAuthorization,
	}}, nil
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "click test" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s -- no HTTP request was issued at all (configuration parsing or connecting failed outright)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s -- attempt %d/%d HTTP %d\nresponse body: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response. CR/LF and other
// line breaks are escaped so a gateway response cannot forge extra log lines.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	s = strings.NewReplacer("\r\n", "\\n", "\r", "\\r", "\n", "\\n").Replace(s)
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("...(truncated, %d bytes in total)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, config Config) (time.Duration, string, error) {
	provider, err := config.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Capture the raw wire messages so logs show the exact gateway status code and body
	// before the provider decodes the response into StreamEvents.
	ctx, capture := llmrec.NewCapture(ctx)
	defer logTestConnection(config, capture)
	// Attach a one-off session id so endpoints requiring SessionHeaderKey (e.g. x-opencode-session)
	// receive the same header wiring as a real conversation without affecting endpoints that omit it.
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	request := llm.CompletionRequest{
		System:    []string{"You are a connection test. Output exactly the two characters OK, with no thinking, no explanation and nothing else."},
		Messages:  []llm.Message{llm.UserText("ping")},
		MaxTokens: 8192,
	}
	start := time.Now()
	reply, err := runConnectionCheck(ctx, provider, request, config.Stream)
	latency := time.Since(start)
	if err != nil {
		return latency, "", err
	}
	// HTTP 200 with no visible text (for example thinking burning the budget or a gateway dropping
	// content) fails in real conversations, so empty output must fail the connection check too.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return latency, "", fmt.Errorf("the model returned no content (the request went through but no text came back)")
	}
	return latency, reply, nil
}

func runConnectionCheck(ctx context.Context, provider llm.Provider, request llm.CompletionRequest, streaming bool) (string, error) {
	session := NewAgentSession(SessionConfig{
		AgentKey: "connection-test",
		Options: agentcore.Options{
			Provider:               provider,
			SystemPrompt:           request.System,
			Tools:                  []actool.CoreTool{},
			DisableBackgroundTasks: true,
			NonStreaming:           !streaming,
			MaxTokens:              request.MaxTokens,
		},
	})
	defer session.Close()

	var replyBuilder strings.Builder
	var resultText string
	for event, streamErr := range session.Prompt(ctx, "ping") {
		if streamErr != nil {
			return "", streamErr
		}
		switch event.Kind {
		case harness.KindText:
			replyBuilder.WriteString(event.Text)
		case harness.KindToolUse:
			name := ""
			if event.ToolUse != nil {
				name = event.ToolUse.Name
			}
			return "", fmt.Errorf("unexpected tool call %q during connection test", name)
		case harness.KindResult:
			if event.Terminal != nil {
				if event.Terminal.Err != nil {
					return "", event.Terminal.Err
				}
				resultText = event.Terminal.Text
			}
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if replyBuilder.Len() > 0 {
		return replyBuilder.String(), nil
	}
	return resultText, nil
}
