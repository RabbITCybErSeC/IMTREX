package chatbridge

import (
	"context"
	"fmt"
	"strings"
	"unicode"
)

type Router struct {
	Transport Transport
	Commands  CommandExecutor
	Approvals ApprovalStore
	Bridges   BridgeLoader
}

func (router *Router) Handle(ctx context.Context, bridgeID string, message InboundMessage) error {
	if router.Bridges == nil {
		return fmt.Errorf("chat bridge loader is not configured")
	}
	config, err := router.Bridges.LoadBridgeConfig(ctx, bridgeID)
	if err != nil {
		return err
	}
	if config == nil || !allowsMessage(*config, message) {
		return nil
	}
	if message.IsCallback || message.CallbackQueryID != "" {
		return router.handleCallback(ctx, *config, message)
	}
	return router.handleMessage(ctx, *config, message)
}

func allowsMessage(config BridgeConfig, message InboundMessage) bool {
	if !config.Enabled {
		return false
	}
	if !containsString(config.AllowedChatIDs, message.ChatID) {
		return false
	}
	return containsString(config.AllowedUserIDs, message.UserID)
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func (router *Router) handleCallback(ctx context.Context, config BridgeConfig, message InboundMessage) error {
	if router.Transport == nil || router.Commands == nil || router.Approvals == nil {
		return fmt.Errorf("chat bridge router is not configured")
	}
	approvalID, decision, consumed, err := ConsumeApproval(ctx, router.Approvals, config.ID, config.ConfigVersion, message.CallbackData)
	if err != nil {
		_ = router.Transport.AnswerCallback(ctx, config, message.CallbackQueryID, "Approval lookup failed")
		return err
	}
	if !consumed {
		_ = router.Transport.AnswerCallback(ctx, config, message.CallbackQueryID, "This approval is no longer valid")
		return nil
	}
	allowed := decision == "allow"
	reply, err := router.Commands.DecideApproval(ctx, approvalID, allowed)
	if err != nil {
		_ = router.Transport.AnswerCallback(ctx, config, message.CallbackQueryID, "Decision failed")
		return err
	}
	verdict := "Denied"
	if allowed {
		verdict = "Approved"
	}
	_ = router.Transport.AnswerCallback(ctx, config, message.CallbackQueryID, verdict)
	return router.sendReply(ctx, config, message, reply)
}

func (router *Router) handleMessage(ctx context.Context, config BridgeConfig, message InboundMessage) error {
	if router.Transport == nil || router.Commands == nil {
		return fmt.Errorf("chat bridge router is not configured")
	}
	text := strings.TrimSpace(message.Text)
	if text == "" {
		return nil
	}
	command, arguments := parseCommand(text)
	var reply string
	var err error
	if command == "" {
		reply, err = router.Commands.ChatWithMainAgent(ctx, text)
	} else {
		reply, err = router.runCommand(ctx, command, arguments)
	}
	if err != nil {
		reply = "Error: " + err.Error()
	}
	return router.sendReply(ctx, config, message, reply)
}

func (router *Router) runCommand(ctx context.Context, command string, arguments string) (string, error) {
	switch command {
	case "/tasks":
		return router.Commands.ListTasks(ctx)
	case "/task":
		taskID, ok := firstArgument(arguments)
		if !ok {
			return "Usage: /task <task-id>", nil
		}
		return router.Commands.TaskDetail(ctx, taskID)
	case "/pause":
		taskID, ok := firstArgument(arguments)
		if !ok {
			return "Usage: /pause <task-id>", nil
		}
		return router.Commands.PauseTask(ctx, taskID)
	case "/resume":
		taskID, ok := firstArgument(arguments)
		if !ok {
			return "Usage: /resume <task-id>", nil
		}
		return router.Commands.ResumeTask(ctx, taskID)
	case "/findings":
		return router.Commands.ListFindings(ctx)
	default:
		return "Unknown command. Available commands: /tasks, /task <id>, /pause <id>, /resume <id>, /findings", nil
	}
}

func (router *Router) sendReply(ctx context.Context, config BridgeConfig, message InboundMessage, text string) error {
	if router.Transport == nil {
		return nil
	}
	cleaned := OutboundText(config, text)
	if strings.TrimSpace(cleaned) == "" {
		return nil
	}
	current, err := router.Bridges.LoadBridgeConfig(ctx, config.ID)
	if err != nil {
		return err
	}
	if current == nil || !allowsMessage(*current, message) {
		return nil
	}
	return router.Transport.SendText(ctx, *current, message.ChatID, cleaned, nil)
}

func parseCommand(text string) (command string, arguments string) {
	trimmed := strings.TrimLeftFunc(text, unicode.IsSpace)
	if !strings.HasPrefix(trimmed, "/") {
		return "", ""
	}
	index := strings.IndexFunc(trimmed, unicode.IsSpace)
	token := trimmed
	if index >= 0 {
		token = trimmed[:index]
		arguments = strings.TrimSpace(trimmed[index:])
	}
	if mentionIndex := strings.Index(token, "@"); mentionIndex >= 0 {
		token = token[:mentionIndex]
	}
	return strings.ToLower(token), arguments
}

func firstArgument(arguments string) (string, bool) {
	fields := strings.Fields(arguments)
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}
