package chatbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTelegramBaseURL            = "https://api.telegram.org"
	defaultTelegramPollTimeoutSeconds = 25
	telegramResponseLimit             = 1 << 20
)

// TelegramTransport is a small Bot API client using only net/http and
// encoding/json; no external bot SDK is required.
type TelegramTransport struct {
	BaseURL            string
	Client             *http.Client
	PollTimeoutSeconds int
}

type telegramResponse struct {
	OK          bool            `json:"ok"`
	ErrorCode   int             `json:"error_code"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
}

type telegramUpdate struct {
	UpdateID      int64                  `json:"update_id"`
	Message       *telegramMessage       `json:"message"`
	CallbackQuery *telegramCallbackQuery `json:"callback_query"`
}

type telegramMessage struct {
	MessageID int64         `json:"message_id"`
	From      *telegramUser `json:"from"`
	Chat      *telegramChat `json:"chat"`
	Text      string        `json:"text"`
}

type telegramUser struct {
	ID int64 `json:"id"`
}

type telegramChat struct {
	ID int64 `json:"id"`
}

type telegramCallbackQuery struct {
	ID      string           `json:"id"`
	From    *telegramUser    `json:"from"`
	Message *telegramMessage `json:"message"`
	Data    string           `json:"data"`
}

func NewTelegramTransport() *TelegramTransport {
	return &TelegramTransport{
		BaseURL:            defaultTelegramBaseURL,
		Client:             &http.Client{Timeout: 60 * time.Second},
		PollTimeoutSeconds: defaultTelegramPollTimeoutSeconds,
	}
}

func (transport *TelegramTransport) PollUpdates(ctx context.Context, config BridgeConfig, offset int64) ([]InboundMessage, int64, error) {
	timeout := transport.PollTimeoutSeconds
	if timeout <= 0 {
		timeout = defaultTelegramPollTimeoutSeconds
	}
	payload := map[string]any{
		"offset":          offset,
		"timeout":         timeout,
		"allowed_updates": []string{"message", "callback_query"},
	}
	var updates []telegramUpdate
	if err := transport.call(ctx, config, "getUpdates", payload, &updates); err != nil {
		return nil, offset, err
	}
	messages := make([]InboundMessage, 0, len(updates))
	nextOffset := offset
	for _, update := range updates {
		if update.UpdateID >= nextOffset {
			nextOffset = update.UpdateID + 1
		}
		if update.Message != nil {
			messages = append(messages, inboundFromMessage(update, update.Message))
			continue
		}
		if update.CallbackQuery != nil {
			messages = append(messages, inboundFromCallback(update, update.CallbackQuery))
		}
	}
	return messages, nextOffset, nil
}

func inboundFromMessage(update telegramUpdate, message *telegramMessage) InboundMessage {
	inbound := InboundMessage{UpdateID: update.UpdateID, Text: message.Text}
	if message.Chat != nil {
		inbound.ChatID = strconv.FormatInt(message.Chat.ID, 10)
	}
	if message.From != nil {
		inbound.UserID = strconv.FormatInt(message.From.ID, 10)
	}
	return inbound
}

func inboundFromCallback(update telegramUpdate, callback *telegramCallbackQuery) InboundMessage {
	inbound := InboundMessage{
		UpdateID:        update.UpdateID,
		IsCallback:      true,
		CallbackQueryID: callback.ID,
		CallbackData:    callback.Data,
	}
	if callback.From != nil {
		inbound.UserID = strconv.FormatInt(callback.From.ID, 10)
	}
	if callback.Message != nil && callback.Message.Chat != nil {
		inbound.ChatID = strconv.FormatInt(callback.Message.Chat.ID, 10)
	}
	return inbound
}

func (transport *TelegramTransport) SendText(ctx context.Context, config BridgeConfig, chatID string, text string, buttons []ApprovalButton) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if len(buttons) > 0 {
		row := make([]map[string]string, 0, len(buttons))
		for _, button := range buttons {
			row = append(row, map[string]string{"text": button.Text, "callback_data": button.CallbackData})
		}
		payload["reply_markup"] = map[string]any{"inline_keyboard": [][]map[string]string{row}}
	}
	return transport.call(ctx, config, "sendMessage", payload, nil)
}

func (transport *TelegramTransport) AnswerCallback(ctx context.Context, config BridgeConfig, callbackQueryID string, text string) error {
	payload := map[string]any{
		"callback_query_id": callbackQueryID,
		"text":              text,
	}
	return transport.call(ctx, config, "answerCallbackQuery", payload, nil)
}

func (transport *TelegramTransport) call(ctx context.Context, config BridgeConfig, method string, payload any, output any) error {
	if strings.TrimSpace(config.BotToken) == "" {
		return fmt.Errorf("telegram %s: bot token is not configured", method)
	}
	base := strings.TrimRight(transport.BaseURL, "/")
	if base == "" {
		base = defaultTelegramBaseURL
	}
	endpoint := base + "/bot" + config.BotToken + "/" + method
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("telegram %s: encode request: %w", method, err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawPayload))
	if err != nil {
		return fmt.Errorf("telegram %s: build request: %s", method, redactTelegramToken(err.Error(), config.BotToken))
	}
	request.Header.Set("Content-Type", "application/json")
	client := transport.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("telegram %s: %s", method, redactTelegramToken(err.Error(), config.BotToken))
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, telegramResponseLimit))
	if err != nil {
		return fmt.Errorf("telegram %s: read response: %w", method, err)
	}
	var envelope telegramResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("telegram %s: invalid response (HTTP %d)", method, response.StatusCode)
	}
	if !envelope.OK {
		description := strings.TrimSpace(envelope.Description)
		if description == "" {
			description = "request rejected"
		}
		return fmt.Errorf("telegram %s: %d %s", method, envelope.ErrorCode, redactTelegramToken(description, config.BotToken))
	}
	if output != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, output); err != nil {
			return fmt.Errorf("telegram %s: decode result: %w", method, err)
		}
	}
	return nil
}

func redactTelegramToken(text string, token string) string {
	if token == "" {
		return text
	}
	return strings.ReplaceAll(text, token, "[redacted]")
}
