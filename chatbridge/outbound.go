package chatbridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Approval callback data carries the raw nonce; only its SHA-256 is stored so
// a database leak cannot be used to replay queued approval buttons.
const approvalCallbackPrefix = "ab:"

var (
	bearerPattern           = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{6,}`)
	basicAuthPattern        = regexp.MustCompile(`(?i)\b(basic)\s+[A-Za-z0-9+/=]{8,}`)
	assignmentSecretPattern = regexp.MustCompile(`(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret)\s*([:=])\s*["']?[A-Za-z0-9._~+/=-]{6,}["']?`)
	curlUserPattern         = regexp.MustCompile(`(?i)((?:^|[\s"'])curl\b[^\n]*?)\s(-u|--user)(?:=|\s+)\s*(?:"[^"]*"|'[^']*'|[^\s]+)`)
	urlCredentialPattern    = regexp.MustCompile(`(https?://)[^/\s:@]+:[^/\s@]+@`)
	apiKeyPatterns          = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:sk|rk)-[A-Za-z0-9_-]{10,}\b`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`),
	}
)

// SafeText removes common credential shapes and drops fenced code blocks so
// captured output is never forwarded to chat by default.
func SafeText(text string) string {
	return OutboundText(BridgeConfig{ShareText: false}, text)
}

// OutboundText scrubs secrets unconditionally. When share_text is explicitly
// enabled the fenced content is kept with only the fence lines removed;
// otherwise the whole fenced block is dropped.
func OutboundText(config BridgeConfig, text string) string {
	scrubbed := scrubSecrets(text)
	return processFencedLines(scrubbed, !config.ShareText)
}

func scrubSecrets(text string) string {
	text = bearerPattern.ReplaceAllString(text, "$1 [redacted]")
	text = basicAuthPattern.ReplaceAllString(text, "$1 [redacted]")
	for _, pattern := range apiKeyPatterns {
		text = pattern.ReplaceAllString(text, "[redacted]")
	}
	text = assignmentSecretPattern.ReplaceAllString(text, "$1$2[redacted]")
	text = curlUserPattern.ReplaceAllString(text, "$1 $2 [redacted]")
	text = urlCredentialPattern.ReplaceAllString(text, "${1}[redacted]@")
	return text
}

// processFencedLines implements CommonMark fenced code blocks closely enough
// for hygiene: matching fences need at least the opening run length and only
// trailing whitespace, so nested shorter fences stay inside the outer block.
// Container prefixes (blockquotes and list markers) are stripped for detection
// only, and an unclosed fence drops everything to the end of the message.
func processFencedLines(text string, dropContent bool) string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	output := make([]string, 0, len(lines))
	insideFence := false
	var fenceCharacter byte
	var fenceLength int
	for _, line := range lines {
		content := stripContainers(line)
		if !insideFence {
			character, length, ok := openingFence(content)
			if ok {
				insideFence = true
				fenceCharacter = character
				fenceLength = length
				continue
			}
			output = append(output, line)
			continue
		}
		if closingFence(content, fenceCharacter, fenceLength) {
			insideFence = false
			fenceCharacter = 0
			fenceLength = 0
			continue
		}
		if !dropContent {
			output = append(output, line)
		}
	}
	return tidyText(strings.Join(output, "\n"))
}

func stripContainers(line string) string {
	for {
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, ">") {
			line = strings.TrimPrefix(trimmed[1:], " ")
			continue
		}
		if rest, ok := stripListMarker(trimmed); ok {
			line = rest
			continue
		}
		return strings.TrimLeft(line, " \t")
	}
}

func stripListMarker(text string) (string, bool) {
	if len(text) >= 2 && (text[0] == '-' || text[0] == '*' || text[0] == '+') && (text[1] == ' ' || text[1] == '\t') {
		return text[2:], true
	}
	index := 0
	for index < len(text) && text[index] >= '0' && text[index] <= '9' {
		index++
	}
	if index > 0 && index+1 < len(text) && (text[index] == '.' || text[index] == ')') && (text[index+1] == ' ' || text[index+1] == '\t') {
		return text[index+2:], true
	}
	return "", false
}

func openingFence(content string) (byte, int, bool) {
	if len(content) < 3 || (content[0] != '`' && content[0] != '~') {
		return 0, 0, false
	}
	character := content[0]
	length := 0
	for length < len(content) && content[length] == character {
		length++
	}
	if length < 3 {
		return 0, 0, false
	}
	if character == '`' && strings.ContainsRune(content[length:], '`') {
		return 0, 0, false
	}
	return character, length, true
}

func closingFence(content string, character byte, minimumLength int) bool {
	if len(content) < minimumLength || content[0] != character {
		return false
	}
	length := 0
	for length < len(content) && content[length] == character {
		length++
	}
	return length >= minimumLength && strings.TrimSpace(content[length:]) == ""
}

func tidyText(text string) string {
	lines := strings.Split(text, "\n")
	output := make([]string, 0, len(lines))
	blankSkipped := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			if len(output) == 0 || blankSkipped {
				continue
			}
			blankSkipped = true
			output = append(output, "")
			continue
		}
		blankSkipped = false
		output = append(output, strings.TrimRight(line, " \t"))
	}
	for len(output) > 0 && output[len(output)-1] == "" {
		output = output[:len(output)-1]
	}
	return strings.Join(output, "\n")
}

// CreateApprovalButtons generates one random nonce, stores only its SHA-256
// hash, and returns Allow/Deny inline buttons sharing that one-time nonce.
func CreateApprovalButtons(ctx context.Context, store ApprovalStore, config BridgeConfig, approvalID string, expiresAt time.Time) ([]ApprovalButton, error) {
	if store == nil {
		return nil, errors.New("approval store is not configured")
	}
	nonce, err := newApprovalNonce()
	if err != nil {
		return nil, err
	}
	record := ApprovalRecord{
		BridgeID:      config.ID,
		ApprovalID:    approvalID,
		NonceSHA256:   HashNonce(nonce),
		ConfigVersion: config.ConfigVersion,
		ExpiresAt:     expiresAt,
	}
	if err := store.SaveApproval(ctx, record); err != nil {
		return nil, err
	}
	return []ApprovalButton{
		{Text: "Allow", CallbackData: approvalCallbackPrefix + nonce + ":allow"},
		{Text: "Deny", CallbackData: approvalCallbackPrefix + nonce + ":deny"},
	}, nil
}

func newApprovalNonce() (string, error) {
	buffer := make([]byte, 24)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate approval nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// HashNonce returns the lower-case hex SHA-256 digest stored for a nonce.
func HashNonce(nonce string) string {
	digest := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(digest[:])
}

func parseApprovalCallback(callbackData string) (nonce string, decision string, ok bool) {
	if !strings.HasPrefix(callbackData, approvalCallbackPrefix) {
		return "", "", false
	}
	payload := strings.TrimPrefix(callbackData, approvalCallbackPrefix)
	separator := strings.LastIndex(payload, ":")
	if separator <= 0 {
		return "", "", false
	}
	nonce = payload[:separator]
	decision = payload[separator+1:]
	if nonce == "" || (decision != "allow" && decision != "deny") {
		return "", "", false
	}
	return nonce, decision, true
}

// ConsumeApproval hashes the callback nonce and atomically settles the stored
// approval row. A false consumed result means replay, expiry, bridge mismatch,
// or a config_version change that revoked the button.
func ConsumeApproval(ctx context.Context, store ApprovalStore, bridgeID string, configVersion int64, callbackData string) (approvalID string, decision string, consumed bool, err error) {
	nonce, decision, ok := parseApprovalCallback(callbackData)
	if !ok {
		return "", "", false, nil
	}
	if store == nil {
		return "", "", false, errors.New("approval store is not configured")
	}
	approvalID, consumed, err = store.ConsumeApproval(ctx, bridgeID, HashNonce(nonce), configVersion)
	if err != nil || !consumed {
		return "", "", false, err
	}
	return approvalID, decision, true, nil
}
