package chatbridge

import (
	"context"
	"time"
)

type BridgeConfig struct {
	ID             string
	Kind           string
	Name           string
	Enabled        bool
	BotToken       string
	AllowedChatIDs []string
	AllowedUserIDs []string
	ShareText      bool
	ConfigVersion  int64
}

type InboundMessage struct {
	UpdateID        int64
	ChatID          string
	UserID          string
	Text            string
	IsCallback      bool
	CallbackQueryID string
	CallbackData    string
}

type ApprovalButton struct {
	Text         string
	CallbackData string
}

type Transport interface {
	PollUpdates(ctx context.Context, config BridgeConfig, offset int64) (updates []InboundMessage, nextOffset int64, err error)
	SendText(ctx context.Context, config BridgeConfig, chatID string, text string, buttons []ApprovalButton) error
	AnswerCallback(ctx context.Context, config BridgeConfig, callbackQueryID string, text string) error
}

type ApprovalRecord struct {
	BridgeID      string
	ApprovalID    string
	NonceSHA256   string
	ConfigVersion int64
	ExpiresAt     time.Time
}

type ApprovalStore interface {
	SaveApproval(ctx context.Context, record ApprovalRecord) error
	ConsumeApproval(ctx context.Context, bridgeID string, nonceSHA256 string, configVersion int64) (approvalID string, consumed bool, err error)
}

type BridgeLoader interface {
	LoadBridgeConfig(ctx context.Context, bridgeID string) (*BridgeConfig, error)
}

type CommandExecutor interface {
	ListTasks(ctx context.Context) (string, error)
	TaskDetail(ctx context.Context, taskID string) (string, error)
	PauseTask(ctx context.Context, taskID string) (string, error)
	ResumeTask(ctx context.Context, taskID string) (string, error)
	ListFindings(ctx context.Context) (string, error)
	ChatWithMainAgent(ctx context.Context, message string) (string, error)
	DecideApproval(ctx context.Context, approvalID string, allowed bool) (string, error)
}
