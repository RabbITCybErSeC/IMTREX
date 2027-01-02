package api

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// Domain sentinel errors translated into deterministic HTTP status codes.
var (
	ErrValidation    = errors.New("validation error")
	ErrUnauthorized  = errors.New("unauthorized")
	ErrForbidden     = errors.New("forbidden")
	ErrNotFound      = errors.New("not found")
	ErrConflict      = errors.New("conflict")
	ErrTooLarge      = errors.New("request too large")
	ErrUnprocessable = errors.New("unprocessable entity")
	ErrRateLimited   = errors.New("rate limited")
	ErrUnavailable   = errors.New("service unavailable")
	ErrUpstream      = errors.New("upstream error")
)

// ServiceError carries a domain sentinel kind, a client-safe message, an
// optional underlying cause for server logs, and optional retry hints.
type ServiceError struct {
	Kind              error
	Message           string
	Cause             error
	RetryAfterSeconds int
}

// Error returns the client-facing message, falling back to the sentinel or cause.
func (serviceErr *ServiceError) Error() string {
	if serviceErr == nil {
		return ""
	}
	if serviceErr.Message != "" {
		return serviceErr.Message
	}
	if serviceErr.Kind != nil {
		return serviceErr.Kind.Error()
	}
	if serviceErr.Cause != nil {
		return serviceErr.Cause.Error()
	}
	return "internal server error"
}

// Unwrap exposes both the domain sentinel kind and underlying cause to errors.Is/As.
func (serviceErr *ServiceError) Unwrap() []error {
	if serviceErr == nil {
		return nil
	}
	var unwrapped []error
	if serviceErr.Kind != nil {
		unwrapped = append(unwrapped, serviceErr.Kind)
	}
	if serviceErr.Cause != nil {
		unwrapped = append(unwrapped, serviceErr.Cause)
	}
	return unwrapped
}

// BindOption configures optional BindJSON decoding behavior.
type BindOption func(*bindConfig)

type bindConfig struct {
	allowEmpty     bool
	allowTrailing  bool
	rawError       bool
	invalidMessage string
}

// AllowEmptyBody treats an empty request body (io.EOF) as a valid zero value.
func AllowEmptyBody() BindOption {
	return func(cfg *bindConfig) { cfg.allowEmpty = true }
}

// AllowTrailing decodes only the first JSON value and ignores trailing data.
func AllowTrailing() BindOption {
	return func(cfg *bindConfig) { cfg.allowTrailing = true }
}

// RawDecodeError preserves the raw JSON decoder error without an "invalid JSON: " prefix.
func RawDecodeError() BindOption {
	return func(cfg *bindConfig) { cfg.rawError = true }
}

// InvalidMessage overrides the validation error message on malformed JSON.
func InvalidMessage(message string) BindOption {
	return func(cfg *bindConfig) { cfg.invalidMessage = message }
}

// WriteJSON serializes payload as JSON with the given HTTP status code.
func WriteJSON(ginCtx *gin.Context, status int, payload any) {
	ginCtx.JSON(status, payload)
}

func writeResult(ginCtx *gin.Context, status int, payload any, err error) {
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, status, payload)
}

func parsePathID(ginCtx *gin.Context, param, invalidMsg string) (string, bool) {
	id := strings.TrimSpace(ginCtx.Param(param))
	if id == "" {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: invalidMsg})
		return "", false
	}
	return id, true
}

func parsePositivePathInt64(ginCtx *gin.Context, param, invalidMsg string) (int64, bool) {
	id, err := strconv.ParseInt(ginCtx.Param(param), 10, 64)
	if err != nil || id <= 0 {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: invalidMsg})
		return 0, false
	}
	return id, true
}

func queryPositiveInt(ginCtx *gin.Context, key string, fallback int) int {
	raw := ginCtx.Query(key)
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

// WriteError maps err to a JSON {"error": "..."} response and logs 5xx failures.
func WriteError(ginCtx *gin.Context, err error) {
	if err == nil {
		return
	}

	status := statusCodeForError(err)
	var serviceErr *ServiceError
	hasServiceErr := errors.As(err, &serviceErr)

	if status == http.StatusTooManyRequests && hasServiceErr && serviceErr.RetryAfterSeconds > 0 {
		ginCtx.Header("Retry-After", strconv.Itoa(serviceErr.RetryAfterSeconds))
	}

	var message string
	if status >= http.StatusInternalServerError {
		method, path := "", ""
		if ginCtx.Request != nil {
			method = ginCtx.Request.Method
			path = ginCtx.Request.URL.Path
		}
		log.Printf("[api] %s %s status=%d err=%v", method, path, status, err)
		if hasServiceErr && serviceErr.Message != "" {
			// Only expose messages explicitly marked safe via ServiceError.Message.
			message = serviceErr.Message
		} else {
			message = redactedServerMessage(status)
		}
	} else if hasServiceErr && serviceErr.Message != "" {
		message = serviceErr.Message
	} else {
		message = err.Error()
	}

	WriteJSON(ginCtx, status, map[string]string{"error": message})
}

// BindJSON reads and decodes a JSON value from the request body with an
// optional byte cap and decoding options, preserving MaxBytesError semantics.
func BindJSON(ginCtx *gin.Context, maxBytes int64, dst any, opts ...BindOption) error {
	var cfg bindConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if ginCtx.Request == nil || ginCtx.Request.Body == nil {
		if cfg.allowEmpty {
			return nil
		}
		return &ServiceError{Kind: ErrValidation, Message: "request body is required"}
	}
	if maxBytes > 0 {
		ginCtx.Request.Body = http.MaxBytesReader(ginCtx.Writer, ginCtx.Request.Body, maxBytes)
	}

	decoder := json.NewDecoder(ginCtx.Request.Body)
	if err := decoder.Decode(dst); err != nil {
		if cfg.allowEmpty && errors.Is(err, io.EOF) {
			return nil
		}
		return classifyJSONError(err, cfg)
	}

	if cfg.allowTrailing {
		return nil
	}

	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			msg := "invalid JSON: multiple values"
			if cfg.invalidMessage != "" {
				msg = cfg.invalidMessage
			}
			return &ServiceError{Kind: ErrValidation, Message: msg}
		}
		return classifyJSONError(err, cfg)
	}
	return nil
}

func classifyJSONError(err error, cfg bindConfig) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return &ServiceError{
			Kind:    ErrTooLarge,
			Message: "the request body is too large",
			Cause:   err,
		}
	}
	message := "invalid JSON: " + err.Error()
	if cfg.invalidMessage != "" {
		message = cfg.invalidMessage
	} else if cfg.rawError {
		message = err.Error()
	}
	return &ServiceError{
		Kind:    ErrValidation,
		Message: message,
		Cause:   err,
	}
}

func statusCodeForError(err error) int {
	switch {
	case errors.Is(err, ErrValidation):
		return http.StatusBadRequest
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, ErrTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrUnprocessable):
		return http.StatusUnprocessableEntity
	case errors.Is(err, ErrRateLimited):
		return http.StatusTooManyRequests
	case errors.Is(err, ErrUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrUpstream):
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

func redactedServerMessage(status int) string {
	switch status {
	case http.StatusServiceUnavailable:
		return "service unavailable"
	case http.StatusBadGateway:
		return "upstream service error"
	default:
		return "internal server error"
	}
}
