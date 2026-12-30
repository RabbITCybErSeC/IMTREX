package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/chatbridge"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

const (
	chatBridgePollInterval  = 5 * time.Second
	chatBridgeApprovalTTL   = 30 * time.Minute
	chatBridgeMaxListItems  = 10
	chatBridgeMaxFieldRunes = 400
	chatBridgeMaxNameRunes  = 120
	chatBridgeMaxIDs        = 200
)

type chatBridgeViewDTO struct {
	ID             int64     `json:"id"`
	Kind           string    `json:"kind"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	BotToken       string    `json:"bot_token"`
	HasBotToken    bool      `json:"has_bot_token"`
	AllowedChatIDs []string  `json:"allowed_chat_ids"`
	AllowedUserIDs []string  `json:"allowed_user_ids"`
	ShareText      bool      `json:"share_text"`
	ConfigVersion  int64     `json:"config_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type chatBridgeService struct {
	server    *Server
	transport chatbridge.Transport
	router    *chatbridge.Router
	pollMu    sync.Mutex
	pollers   map[int64]context.CancelFunc
}

func newChatBridgeService(server *Server) *chatBridgeService {
	transport := chatbridge.NewTelegramTransport()
	service := &chatBridgeService{
		server:    server,
		transport: transport,
		pollers:   map[int64]context.CancelFunc{},
	}
	service.router = &chatbridge.Router{
		Transport: transport,
		Commands:  service,
		Approvals: service,
		Bridges:   service,
	}
	return service
}

func (service *chatBridgeService) ListBridges(ctx context.Context) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	records, err := pg.ListChatBridges(ctx)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	bridges := make([]chatBridgeViewDTO, 0, len(records))
	for _, record := range records {
		bridges = append(bridges, toChatBridgeView(record))
	}
	return bridges, nil
}

func (service *chatBridgeService) CreateBridge(ctx context.Context, req api.ChatBridgeRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "telegram"
	}
	if kind != "telegram" {
		return nil, chatBridgeValidationError("only the telegram bridge kind is supported")
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		return nil, chatBridgeValidationError("the bridge name is required")
	}
	if utf8.RuneCountInString(name) > chatBridgeMaxNameRunes {
		return nil, chatBridgeValidationError(fmt.Sprintf("the bridge name may be at most %d characters", chatBridgeMaxNameRunes))
	}
	token := ""
	if req.BotToken != nil {
		token = strings.TrimSpace(*req.BotToken)
	}
	if token == "" || notify.IsMasked(token) {
		return nil, chatBridgeValidationError("the Telegram bot token is required")
	}
	allowedChatIDs := []string{}
	if req.AllowedChatIDs != nil {
		allowedChatIDs, err = normalizeChatBridgeIDs(*req.AllowedChatIDs)
		if err != nil {
			return nil, chatBridgeValidationError(err.Error())
		}
	}
	allowedUserIDs := []string{}
	if req.AllowedUserIDs != nil {
		allowedUserIDs, err = normalizeChatBridgeIDs(*req.AllowedUserIDs)
		if err != nil {
			return nil, chatBridgeValidationError(err.Error())
		}
	}
	enabled := false
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	shareText := false
	if req.ShareText != nil {
		shareText = *req.ShareText
	}
	record, err := pg.CreateChatBridge(ctx, db.ChatBridge{
		Kind:           kind,
		Name:           name,
		Enabled:        enabled,
		BotToken:       token,
		AllowedChatIDs: allowedChatIDs,
		AllowedUserIDs: allowedUserIDs,
		ShareText:      shareText,
	})
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return toChatBridgeView(*record), nil
}

func (service *chatBridgeService) UpdateBridge(ctx context.Context, id int64, req api.ChatBridgeRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	current, err := pg.GetChatBridge(ctx, id)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if current == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "chat bridge not found"}
	}
	updated := *current
	if kind := strings.TrimSpace(req.Kind); kind != "" {
		if kind != "telegram" {
			return nil, chatBridgeValidationError("only the telegram bridge kind is supported")
		}
		updated.Kind = kind
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			return nil, chatBridgeValidationError("the bridge name must not be empty")
		}
		if utf8.RuneCountInString(name) > chatBridgeMaxNameRunes {
			return nil, chatBridgeValidationError(fmt.Sprintf("the bridge name may be at most %d characters", chatBridgeMaxNameRunes))
		}
		updated.Name = name
	}
	if req.Enabled != nil {
		updated.Enabled = *req.Enabled
	}
	if req.ShareText != nil {
		updated.ShareText = *req.ShareText
	}
	if req.BotToken != nil {
		token := strings.TrimSpace(*req.BotToken)
		if token != "" && !notify.IsMasked(token) {
			updated.BotToken = token
		}
	}
	if req.AllowedChatIDs != nil {
		allowedChatIDs, err := normalizeChatBridgeIDs(*req.AllowedChatIDs)
		if err != nil {
			return nil, chatBridgeValidationError(err.Error())
		}
		updated.AllowedChatIDs = allowedChatIDs
	}
	if req.AllowedUserIDs != nil {
		allowedUserIDs, err := normalizeChatBridgeIDs(*req.AllowedUserIDs)
		if err != nil {
			return nil, chatBridgeValidationError(err.Error())
		}
		updated.AllowedUserIDs = allowedUserIDs
	}
	record, err := pg.UpdateChatBridge(ctx, updated)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	if record == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "chat bridge not found"}
	}
	if !record.Enabled {
		service.stopPoller(record.ID)
	}
	return toChatBridgeView(*record), nil
}

func (service *chatBridgeService) DeleteBridge(ctx context.Context, id int64) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	deleted, err := pg.DeleteChatBridge(ctx, id)
	if err != nil {
		return &api.ServiceError{Cause: err}
	}
	if !deleted {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "chat bridge not found"}
	}
	service.stopPoller(id)
	return nil
}

// LoadBridgeConfig implements chatbridge.BridgeLoader for the router.
func (service *chatBridgeService) LoadBridgeConfig(ctx context.Context, bridgeID int64) (*chatbridge.BridgeConfig, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	record, err := pg.GetChatBridge(ctx, bridgeID)
	if err != nil || record == nil {
		return nil, err
	}
	config := chatBridgeConfig(*record)
	return &config, nil
}

// SaveApproval implements chatbridge.ApprovalStore.
func (service *chatBridgeService) SaveApproval(ctx context.Context, record chatbridge.ApprovalRecord) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	_, err = pg.CreateChatBridgeApproval(ctx, db.ChatBridgeApproval{
		BridgeID:      record.BridgeID,
		ApprovalID:    record.ApprovalID,
		NonceSHA256:   record.NonceSHA256,
		ConfigVersion: record.ConfigVersion,
		ExpiresAt:     record.ExpiresAt,
	})
	return err
}

// ConsumeApproval implements chatbridge.ApprovalStore.
func (service *chatBridgeService) ConsumeApproval(ctx context.Context, bridgeID int64, nonceSHA256 string, configVersion int64) (int64, bool, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return 0, false, err
	}
	return pg.ConsumeChatBridgeApproval(ctx, bridgeID, nonceSHA256, configVersion)
}

func (service *chatBridgeService) ListTasks(ctx context.Context) (string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return "", err
	}
	tasks, err := pg.ListTasks()
	if err != nil {
		return "", err
	}
	if len(tasks) == 0 {
		return "No tasks found.", nil
	}
	var builder strings.Builder
	builder.WriteString("Tasks:\n")
	for index, task := range tasks {
		if index >= chatBridgeMaxListItems {
			builder.WriteString(fmt.Sprintf("... and %d more tasks.\n", len(tasks)-chatBridgeMaxListItems))
			break
		}
		title := task.Name
		if strings.TrimSpace(title) == "" {
			title = task.Description
		}
		builder.WriteString(fmt.Sprintf("#%d [%s] %s\n", task.ID, chatBridgeTaskStatus(task), truncateOneLine(title, 80)))
	}
	return strings.TrimRight(builder.String(), "\n"), nil
}

func (service *chatBridgeService) TaskDetail(ctx context.Context, rawID string) (string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return "", err
	}
	id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
	if err != nil || id <= 0 {
		return "", fmt.Errorf("task id must be a positive number")
	}
	task, err := pg.GetTask(id)
	if err != nil {
		return "", err
	}
	if task == nil {
		return "", fmt.Errorf("task #%d was not found", id)
	}
	title := task.Name
	if title == "" {
		title = "unnamed task"
	}
	lines := []string{
		fmt.Sprintf("Task #%d: %s", task.ID, truncateOneLine(title, chatBridgeMaxNameRunes)),
		"Status: " + chatBridgeTaskStatus(task),
	}
	if goal := strings.TrimSpace(task.Goal); goal != "" {
		lines = append(lines, "Goal: "+truncateOneLine(goal, chatBridgeMaxFieldRunes))
	}
	if description := strings.TrimSpace(task.Description); description != "" {
		lines = append(lines, "Description: "+truncateOneLine(description, chatBridgeMaxFieldRunes))
	}
	return strings.Join(lines, "\n"), nil
}

func (service *chatBridgeService) PauseTask(ctx context.Context, taskID string) (string, error) {
	return service.controlTask(taskID, "pause")
}

func (service *chatBridgeService) ResumeTask(ctx context.Context, taskID string) (string, error) {
	return service.controlTask(taskID, "resume")
}

func (service *chatBridgeService) ListFindings(ctx context.Context) (string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return "", err
	}
	items, total, err := pg.ListFindingsPage(db.FindingFilter{Sort: "severity"}, 1, chatBridgeMaxListItems)
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		return "No findings found.", nil
	}
	var builder strings.Builder
	builder.WriteString(fmt.Sprintf("Findings (%d total, showing %d):\n", total, len(items)))
	for _, finding := range items {
		title := finding.Name
		if strings.TrimSpace(title) == "" {
			title = finding.VulnClass
		}
		taskLabel := "unassigned"
		if finding.TaskID != nil {
			taskLabel = fmt.Sprintf("#%d", *finding.TaskID)
		}
		builder.WriteString(fmt.Sprintf("#%d [%s] %s - %s (%s)\n",
			finding.ID, finding.Severity, finding.Status, truncateOneLine(title, 100), taskLabel))
	}
	return strings.TrimRight(builder.String(), "\n"), nil
}

func (service *chatBridgeService) ChatWithMainAgent(ctx context.Context, message string) (string, error) {
	if service.server.m == nil {
		return "", fmt.Errorf("the server is not initialized")
	}
	task := service.server.m.ResolveTask("active")
	if task == nil {
		return "No active task. Use /tasks to list tasks.", nil
	}
	result, err := newConversationService(service.server).SendTaskChat(task.ID, api.TaskChatRequest{Message: message})
	if err != nil {
		return "", err
	}
	if result.Accepted {
		return fmt.Sprintf("Message delivered to the main agent for task #%s.", task.ID), nil
	}
	return result.Reply, nil
}

func (service *chatBridgeService) DecideApproval(ctx context.Context, approvalID int64, allowed bool) (string, error) {
	decision := "denied"
	if allowed {
		decision = "allowed"
	}
	if err := newInterceptService(service.server).DecidePending(approvalID, decision); err != nil {
		return "", err
	}
	return fmt.Sprintf("Approval #%d %s.", approvalID, decision), nil
}

func (service *chatBridgeService) controlTask(taskID string, action string) (string, error) {
	if _, err := newTaskService(service.server).ControlTask(taskID, action); err != nil {
		return "", err
	}
	return fmt.Sprintf("Task #%s %s.", taskID, actionDoneWord(action)), nil
}

func actionDoneWord(action string) string {
	if action == "pause" {
		return "paused"
	}
	return "resumed"
}

// Run polls Telegram updates and dispatches pending approval buttons. It is
// safe to call when no database is configured; it simply does not poll.
func (service *chatBridgeService) Run(ctx context.Context) {
	ticker := time.NewTicker(chatBridgePollInterval)
	defer ticker.Stop()
	service.reconcilePollers(ctx)
	service.dispatchPendingApprovals(ctx)
	for {
		select {
		case <-ctx.Done():
			service.stopPollers()
			return
		case <-ticker.C:
			service.reconcilePollers(ctx)
			service.dispatchPendingApprovals(ctx)
		}
	}
}

func (service *chatBridgeService) reconcilePollers(ctx context.Context) {
	pg, err := service.server.requirePG()
	if err != nil {
		return
	}
	bridges, err := pg.ListChatBridges(ctx)
	if err != nil {
		log.Printf("[chatbridge] list bridges failed: %v", err)
		return
	}
	enabled := map[int64]bool{}
	for _, bridge := range bridges {
		if bridge.Enabled && bridge.BotToken != "" {
			enabled[bridge.ID] = true
		}
	}
	service.pollMu.Lock()
	defer service.pollMu.Unlock()
	for id, cancel := range service.pollers {
		if !enabled[id] {
			cancel()
			delete(service.pollers, id)
		}
	}
	for id := range enabled {
		if _, exists := service.pollers[id]; exists {
			continue
		}
		pollContext, cancel := context.WithCancel(ctx)
		service.pollers[id] = cancel
		go service.pollBridge(pollContext, id)
	}
}

func (service *chatBridgeService) stopPollers() {
	service.pollMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(service.pollers))
	for _, cancel := range service.pollers {
		cancels = append(cancels, cancel)
	}
	service.pollers = map[int64]context.CancelFunc{}
	service.pollMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (service *chatBridgeService) stopPoller(id int64) {
	service.pollMu.Lock()
	cancel := service.pollers[id]
	delete(service.pollers, id)
	service.pollMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (service *chatBridgeService) pollBridge(ctx context.Context, bridgeID int64) {
	offset := int64(0)
	for {
		if ctx.Err() != nil {
			return
		}
		config, err := service.LoadBridgeConfig(ctx, bridgeID)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[chatbridge] load bridge %d failed: %v", bridgeID, err)
			if !sleepContext(ctx, 3*time.Second) {
				return
			}
			continue
		}
		if config == nil || !config.Enabled || config.BotToken == "" {
			return
		}
		updates, nextOffset, err := service.transport.PollUpdates(ctx, *config, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[chatbridge] poll bridge %d failed: %v", bridgeID, err)
			if !sleepContext(ctx, 3*time.Second) {
				return
			}
			continue
		}
		offset = nextOffset
		for _, message := range updates {
			if err := service.router.Handle(ctx, bridgeID, message); err != nil && ctx.Err() == nil {
				log.Printf("[chatbridge] handle bridge %d update failed: %v", bridgeID, err)
			}
		}
	}
}

func (service *chatBridgeService) dispatchPendingApprovals(ctx context.Context) {
	pg, err := service.server.requirePG()
	if err != nil {
		return
	}
	bridges, err := pg.ListChatBridges(ctx)
	if err != nil {
		log.Printf("[chatbridge] list bridges failed: %v", err)
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		log.Printf("[chatbridge] list pending approvals failed: %v", err)
		return
	}
	if len(pending) == 0 {
		return
	}
	for _, bridge := range bridges {
		if !bridge.Enabled || bridge.BotToken == "" || len(bridge.AllowedChatIDs) == 0 {
			continue
		}
		config := chatBridgeConfig(bridge)
		for _, item := range pending {
			exists, err := pg.HasChatBridgeApproval(ctx, bridge.ID, item.ID)
			if err != nil {
				log.Printf("[chatbridge] check approval %d failed: %v", item.ID, err)
				continue
			}
			if exists {
				continue
			}
			expiresAt := time.Now().Add(chatBridgeApprovalTTL)
			buttons, err := chatbridge.CreateApprovalButtons(ctx, service, config, item.ID, expiresAt)
			if err != nil {
				log.Printf("[chatbridge] create approval %d failed: %v", item.ID, err)
				continue
			}
			text := approvalRequestText(config, item, expiresAt)
			for _, chatID := range bridge.AllowedChatIDs {
				if err := service.transport.SendText(ctx, config, chatID, text, buttons); err != nil {
					log.Printf("[chatbridge] send approval %d to bridge %d failed: %v", item.ID, bridge.ID, err)
				}
			}
		}
	}
}

func approvalRequestText(config chatbridge.BridgeConfig, pending db.InterceptPending, expiresAt time.Time) string {
	taskLabel := "none"
	if pending.TaskID != nil && *pending.TaskID != "" {
		taskLabel = "#" + *pending.TaskID
	}
	lines := []string{
		fmt.Sprintf("Approval #%d requested", pending.ID),
		"Task: " + taskLabel,
		"Tool: " + pending.ToolName,
	}
	if reason := strings.TrimSpace(pending.Reason); reason != "" {
		lines = append(lines, "Reason: "+truncateOneLine(reason, chatBridgeMaxFieldRunes))
	}
	if config.ShareText && len(pending.ToolInput) > 0 {
		lines = append(lines, "Input: "+truncateOneLine(string(pending.ToolInput), chatBridgeMaxFieldRunes))
	}
	lines = append(lines, "Expires: "+expiresAt.UTC().Format(time.RFC3339))
	return chatbridge.SafeText(strings.Join(lines, "\n")) + "\nUse the buttons on this message to approve or deny."
}

func chatBridgeConfig(record db.ChatBridge) chatbridge.BridgeConfig {
	return chatbridge.BridgeConfig{
		ID:             record.ID,
		Kind:           record.Kind,
		Name:           record.Name,
		Enabled:        record.Enabled,
		BotToken:       record.BotToken,
		AllowedChatIDs: record.AllowedChatIDs,
		AllowedUserIDs: record.AllowedUserIDs,
		ShareText:      record.ShareText,
		ConfigVersion:  record.ConfigVersion,
	}
}

func toChatBridgeView(record db.ChatBridge) chatBridgeViewDTO {
	allowedChatIDs := record.AllowedChatIDs
	if allowedChatIDs == nil {
		allowedChatIDs = []string{}
	}
	allowedUserIDs := record.AllowedUserIDs
	if allowedUserIDs == nil {
		allowedUserIDs = []string{}
	}
	return chatBridgeViewDTO{
		ID:             record.ID,
		Kind:           record.Kind,
		Name:           record.Name,
		Enabled:        record.Enabled,
		BotToken:       notify.MaskedValue(record.BotToken),
		HasBotToken:    record.BotToken != "",
		AllowedChatIDs: allowedChatIDs,
		AllowedUserIDs: allowedUserIDs,
		ShareText:      record.ShareText,
		ConfigVersion:  record.ConfigVersion,
		CreatedAt:      record.CreatedAt,
		UpdatedAt:      record.UpdatedAt,
	}
}

func normalizeChatBridgeIDs(values []string) ([]string, error) {
	seen := map[string]bool{}
	ids := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if utf8.RuneCountInString(trimmed) > 64 {
			return nil, fmt.Errorf("an ID may be at most 64 characters")
		}
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		ids = append(ids, trimmed)
	}
	if len(ids) > chatBridgeMaxIDs {
		return nil, fmt.Errorf("at most %d IDs are allowed", chatBridgeMaxIDs)
	}
	return ids, nil
}

func chatBridgeValidationError(message string) error {
	return &api.ServiceError{Kind: api.ErrValidation, Message: message}
}

func chatBridgeTaskStatus(task *db.Task) string {
	if task.Paused {
		return "paused"
	}
	if task.Status == "" {
		return "active"
	}
	return task.Status
}

func truncateOneLine(text string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(text), " ")
	if maxRunes <= 0 || utf8.RuneCountInString(collapsed) <= maxRunes {
		return collapsed
	}
	runes := []rune(collapsed)
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}

func sleepContext(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
