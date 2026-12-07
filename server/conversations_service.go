package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/intercept"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/RabbITCybErSeC/IMTREX/sidequestion"
)

type conversationService struct {
	server *Server
}

type sideQuestionService struct {
	server *Server
}

func newConversationService(server *Server) *conversationService {
	return &conversationService{server: server}
}

func newSideQuestionService(server *Server) *sideQuestionService {
	return &sideQuestionService{server: server}
}

func (service *conversationService) CheckReady() error {
	_, err := service.server.requirePG()
	return err
}

func (service *conversationService) CheckTaskChatReady(taskID string) error {
	server := service.server
	task := server.m.ResolveTask(taskID)
	if task == nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "no active task"}
	}
	if server.engine.IsDeleting(task.ID) {
		return &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a new message cannot be sent"}
	}
	return nil
}

func (service *conversationService) CheckConversationExists(id string) error {
	_, _, err := service.conversationByID(id)
	return err
}

func (service *sideQuestionService) CheckSideQuestionParent(ref api.SideQuestionParent) error {
	_, err := service.resolveParent(ref)
	return err
}

func (service *conversationService) SearchMentions(ctx context.Context, kind, query, cursor string) (any, error) {
	query = strings.TrimSpace(query)
	if (kind != "" && !db.ValidChatMentionKind(kind)) || utf8.RuneCountInString(query) > 200 {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the reference type is invalid, or the search keyword exceeds 200 characters"}
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	page, err := pg.SearchChatMentionsPage(ctx, kind, query, cursor)
	if errors.Is(err, db.ErrInvalidChatMentionCursor) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	return page, chatStorageError(err)
}

func (service *conversationService) SendTaskChat(taskID string, request api.TaskChatRequest) (api.TaskChatResult, error) {
	server := service.server
	task := server.m.ResolveTask(taskID)
	if task == nil {
		return api.TaskChatResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "no active task"}
	}
	deleting := &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being deleted, so a new message cannot be sent"}
	if server.engine.IsDeleting(task.ID) {
		return api.TaskChatResult{}, deleting
	}
	agentMessage, err := prepareChatMentionMessage(server.m.pg, request.Message)
	if err != nil {
		return api.TaskChatResult{}, err
	}
	attachments := conversationAttachments(request.Attachments)

	// Serialize admission with deletion before the first write, even in rule mode.
	server.chatMu.Lock()
	if server.engine.IsDeleting(task.ID) {
		server.chatMu.Unlock()
		return api.TaskChatResult{}, deleting
	}
	if server.chatBusy[task.ID] {
		server.chatMu.Unlock()
		return api.TaskChatResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: "the main agent is still handling the previous message, please wait"}
	}
	ctx, cancel := context.WithCancelCause(server.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: request.Message})
	server.chatBusy[task.ID] = true
	server.chatCancel[task.ID] = cancel
	server.chatMu.Unlock()

	mainSeg := 0
	if request.Seg != nil && *request.Seg >= 0 {
		mainSeg = *request.Seg
	} else {
		mainSeg, _ = task.Store.CurrentMainSeg()
	}
	humanTurn := userActivityWithAttachments("mainagent", request.Message, attachments)
	humanTurn.MainSeg = &mainSeg
	server.engine.emitActivity(task, humanTurn)

	var main *agent.MainAgent
	if server.taskRuntimeAvailable(task, "mainagent") {
		main = server.agentsForTask(task).main
	}
	if main == nil {
		reply := server.fallbackChat(task, request.Message)
		server.engine.emitActivity(task, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: &mainSeg})
		server.finishTaskChat(task.ID, cancel)
		return api.TaskChatResult{Reply: reply}, nil
	}

	// The turn outlives the HTTP request; activity is streamed separately.
	go func() {
		defer server.finishTaskChat(task.ID, cancel)
		emit := func(record db.Activity) {
			record.MainSeg = &mainSeg
			server.engine.emitActivity(task, record)
		}
		numericID, _ := strconv.ParseInt(task.ID, 10, 64)
		resume := func() { server.reviveTask(task) }
		taskDir := filepath.Join(server.m.dir, "tasks", task.ID)
		message := composeAgentMessage(agentMessage, attachments, taskDir)
		server.engine.BeginLLMCall(task.ID)
		_, err := main.Chat(ctx, numericID, mainSeg, server.m.Assets(), task.Store, task.Goal, message, emit, task.Notify, resume, task.NotifyGoal, task.NotifyHint)
		server.engine.EndLLMCall(task.ID)
		if err != nil && ctx.Err() == nil {
			server.engine.emitActivity(task, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(the main agent errored: " + err.Error() + ")", MainSeg: &mainSeg})
		}
	}()
	return api.TaskChatResult{Accepted: true}, nil
}

func (service *conversationService) TaskChatRunning(taskID string) (bool, error) {
	server := service.server
	task := server.m.ResolveTask(taskID)
	if task == nil {
		return false, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	return service.chatRunning(task.ID), nil
}

func (service *conversationService) StopTaskChat(taskID string) (string, error) {
	server := service.server
	task := server.m.ResolveTask(taskID)
	if task == nil {
		return "", &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	if !server.cancelTaskChat(task.ID, agent.AbortChatStoppedByUser) {
		return "idle", nil
	}
	return "stopping", nil
}

func (service *conversationService) ListConversations() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	conversations, err := pg.ListConversations()
	if err != nil {
		return nil, chatStorageError(err)
	}
	server := service.server
	items := make([]conversationListItem, 0, len(conversations))
	server.chatMu.Lock()
	for _, conversation := range conversations {
		items = append(items, conversationListItem{Conversation: conversation, Running: server.chatBusy[server.convBusyKey(conversation.ID)]})
	}
	server.chatMu.Unlock()
	return items, nil
}

func (service *conversationService) CreateConversation(request api.CreateConversationRequest) (*db.Conversation, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	key := strings.TrimSpace(request.AgentKey)
	if key == "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "agent_key must not be empty"}
	}
	if utf8.RuneCountInString(key) > maxConversationAgentKeyRunes {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("agent_key may be at most %d characters", maxConversationAgentKeyRunes)}
	}
	configuredAgent, err := pg.GetAgentByKey(key)
	if err != nil {
		return nil, chatStorageError(err)
	}
	if configuredAgent == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "the agent does not exist"}
	}
	if err := service.validateProfile(request.LLMProfileID); err != nil {
		return nil, err
	}
	title := strings.TrimSpace(request.Title)
	if title == "" {
		title = "New conversation"
	}
	if err := validateConversationTitle(title); err != nil {
		return nil, err
	}
	conversation, err := pg.CreateConversation(key, title, request.LLMProfileID)
	return conversation, chatStorageError(err)
}

func (service *conversationService) UpdateConversationProfile(id string, request api.ConversationProfileRequest) error {
	pg, conversation, err := service.conversationByID(id)
	if err != nil {
		return err
	}
	if err := service.validateProfile(request.LLMProfileID); err != nil {
		return err
	}
	return chatStorageError(pg.UpdateConversationProfile(conversation.ID, request.LLMProfileID))
}

func (service *conversationService) RenameConversation(id string, request api.RenameConversationRequest) (*db.Conversation, error) {
	pg, conversation, err := service.conversationByID(id)
	if err != nil {
		return nil, err
	}
	if request.Title == nil && request.Pinned == nil {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "at least one of title or pinned must be provided"}
	}
	if request.Title != nil {
		title := strings.TrimSpace(*request.Title)
		if title == "" {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "the title must not be empty"}
		}
		if err := validateConversationTitle(title); err != nil {
			return nil, err
		}
		request.Title = &title
	}
	updated, err := pg.UpdateConversation(conversation.ID, db.ConversationPatch{Title: request.Title, Pinned: request.Pinned})
	if err != nil {
		return nil, chatStorageError(err)
	}
	if updated == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "conversation not found"}
	}
	return updated, nil
}

func (service *conversationService) DeleteConversation(id string) (int64, error) {
	pg, conversation, err := service.conversationByID(id)
	if err != nil {
		return 0, err
	}
	service.cancelConversationAndSide(conversation.ID)
	return conversation.ID, chatStorageError(pg.DeleteConversation(conversation.ID))
}

func (service *conversationService) DeleteConversations(request api.DeleteConversationsRequest) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(request.IDs))
	seen := make(map[int64]struct{}, len(request.IDs))
	for _, id := range request.IDs {
		if id <= 0 {
			return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid conversation id"}
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > maxConversationDeleteBatch {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("the number of ids must be between 1 and %d", maxConversationDeleteBatch)}
	}
	for _, id := range ids {
		service.cancelConversationAndSide(id)
	}
	deleted, err := pg.DeleteConversations(ids)
	if err != nil {
		return nil, chatStorageError(err)
	}
	deletedSet := make(map[int64]struct{}, len(deleted))
	for _, id := range deleted {
		deletedSet[id] = struct{}{}
	}
	items := make([]conversationDeleteItem, 0, len(ids))
	for _, id := range ids {
		_, ok := deletedSet[id]
		item := conversationDeleteItem{ID: id, OK: ok}
		if !ok {
			item.Error = "conversation not found"
		}
		items = append(items, item)
	}
	return items, nil
}

func (service *conversationService) ConversationMessages(id, rawLimit, rawSince, rawBefore string) (any, error) {
	pg, conversation, err := service.conversationByID(id)
	if err != nil {
		return nil, err
	}
	limit := atoiDefault(rawLimit, 200)
	running := service.chatRunning(service.server.convBusyKey(conversation.ID))
	if rawSince != "" {
		since, _ := strconv.ParseInt(rawSince, 10, 64)
		items, cursor, err := pg.ConvActivityList(conversation.ID, since, max(limit, 1000))
		if err != nil {
			return nil, chatStorageError(err)
		}
		return map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": false}, nil
	}
	before, _ := strconv.ParseInt(rawBefore, 10, 64)
	items, hasMore, err := pg.ConvActivityPage(conversation.ID, before, limit)
	if err != nil {
		return nil, chatStorageError(err)
	}
	cursor := before
	if len(items) > 0 {
		cursor = items[len(items)-1].ID
	}
	return map[string]any{"items": activityDTOs(items), "cursor": cursor, "running": running, "hasMore": hasMore}, nil
}

func (service *conversationService) ConversationMessageDetail(id, rawSeq string) (string, error) {
	pg, conversation, err := service.conversationByID(id)
	if err != nil {
		return "", err
	}
	seq, err := strconv.ParseInt(rawSeq, 10, 64)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "bad seq", Cause: err}
	}
	detail, err := pg.ConvActivityDetail(conversation.ID, seq)
	return detail, chatStorageError(err)
}

func (service *conversationService) StopConversation(id string) (string, error) {
	_, conversation, err := service.conversationByID(id)
	if err != nil {
		return "", err
	}
	server := service.server
	server.chatMu.Lock()
	cancel := server.chatCancel[server.convBusyKey(conversation.ID)]
	server.chatMu.Unlock()
	if cancel == nil {
		return "idle", nil
	}
	cancel(agent.AbortChatStoppedByUser)
	return "stopping", nil
}

func (service *conversationService) SendConversationMessage(id string, request api.ConversationMessageRequest) error {
	pg, conversation, err := service.conversationByID(id)
	if err != nil {
		return err
	}
	message := strings.TrimSpace(request.Message)
	if message == "" && len(request.Attachments) == 0 {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "the message must not be empty"}
	}
	server := service.server
	agentMessage, err := prepareChatMentionMessage(server.m.pg, message)
	if err != nil {
		return err
	}
	if server.resolveChatAgent(conversation) == nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: server.chatUnavailableReason()}
	}

	busyKey := server.convBusyKey(conversation.ID)
	server.chatMu.Lock()
	if server.chatBusy[busyKey] {
		server.chatMu.Unlock()
		return &api.ServiceError{Kind: api.ErrConflict, Message: "this session is still handling the previous message, please wait"}
	}
	server.chatBusy[busyKey] = true
	server.chatMu.Unlock()

	attachments := conversationAttachments(request.Attachments)
	humanTurn := userActivityWithAttachments(conversation.AgentKey, message, attachments)
	humanTurn.Summary = firstLine(message, 200)
	if humanTurn.Detail == "" {
		humanTurn.Detail = message
	}
	if _, err := pg.AppendConvActivity(conversation.ID, humanTurn); err != nil {
		log.Printf("[conv %d] append user msg failed: %v", conversation.ID, err)
	}
	if conversation.Title == "" || conversation.Title == "New conversation" {
		title := firstLine(message, 40)
		if title == "" {
			title = "Attachment message"
		}
		_ = pg.RenameConversation(conversation.ID, title)
	}
	_ = pg.TouchConversation(conversation.ID)
	baseDir := filepath.Join(server.m.dir, "sessions", busyKey)
	server.runConversation(conversation, composeAgentMessage(agentMessage, attachments, baseDir), busyKey, message)
	return nil
}

func (service *conversationService) conversationByID(rawID string) (*db.DB, *db.Conversation, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, nil, err
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrValidation, Message: "bad conversation id", Cause: err}
	}
	conversation, err := pg.GetConversation(id)
	if err != nil {
		return nil, nil, chatStorageError(err)
	}
	if conversation == nil {
		return nil, nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "conversation not found"}
	}
	return pg, conversation, nil
}

func (service *conversationService) chatRunning(key string) bool {
	server := service.server
	server.chatMu.Lock()
	defer server.chatMu.Unlock()
	return server.chatBusy[key]
}

func (service *conversationService) validateProfile(id *int64) error {
	if id != nil {
		if _, ok := service.server.loadProfileConfig(*id); !ok {
			return &api.ServiceError{Kind: api.ErrValidation, Message: "the specified LLM configuration does not exist or has no API key set"}
		}
	}
	return nil
}

func (service *conversationService) cancelConversationAndSide(id int64) {
	service.server.cancelConversation(id)
	service.server.cancelSideWhere(func(parent sidequestion.Parent) bool { return parent.ConversationID == id })
}

func validateConversationTitle(title string) error {
	if utf8.RuneCountInString(title) > maxConversationTitleRunes {
		return &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("the title may be at most %d characters", maxConversationTitleRunes)}
	}
	return nil
}

func conversationAttachments(items []api.ChatAttachment) []chatAttachment {
	if items == nil {
		return nil
	}
	attachments := make([]chatAttachment, len(items))
	for index, item := range items {
		attachments[index] = chatAttachment(item)
	}
	return attachments
}

func chatStorageError(err error) error {
	if err == nil {
		return nil
	}
	return &api.ServiceError{Message: err.Error(), Cause: err}
}

func (service *sideQuestionService) ClearSideQuestions(ctx context.Context, ref api.SideQuestionParent) error {
	parent, err := service.resolveParent(ref)
	if err != nil {
		return err
	}
	server := service.server
	server.side.commands.Lock()
	defer server.side.commands.Unlock()
	key := parent.Key()
	server.side.mu.Lock()
	for _, run := range server.side.runs {
		if run.key == key {
			run.cancel()
		}
	}
	server.side.mu.Unlock()
	return chatStorageError(server.m.pg.ClearSideHistory(ctx, key))
}

func (service *sideQuestionService) ListSideQuestions(ctx context.Context, ref api.SideQuestionParent, rawBefore string) (any, error) {
	parent, err := service.resolveParent(ref)
	if err != nil {
		return nil, err
	}
	server := service.server
	snapshot, err := server.sideSnapshot(ctx, parent)
	if err != nil {
		return nil, chatStorageError(err)
	}
	key := parent.Key()
	before, _ := strconv.ParseInt(rawBefore, 10, 64)
	items, err := server.m.pg.SideHistory(ctx, key, before, 21)
	if err != nil {
		return nil, chatStorageError(err)
	}
	var next int64
	if len(items) > 20 {
		items = items[:20]
		next = items[len(items)-1].Ordinal
	}
	current, err := server.m.pg.CurrentSideRequest(ctx, key)
	if err != nil {
		return nil, chatStorageError(err)
	}
	var metadata any
	if snapshot != nil {
		_, modelErr := server.sideProvider(snapshot.Model)
		reason := ""
		if modelErr != nil {
			reason = modelErr.Error()
		}
		metadata = map[string]any{"captured_at": snapshot.CapturedAt, "model": snapshot.Model, "available": modelErr == nil, "reason": reason}
	}
	return map[string]any{"items": items, "current": current, "next_cursor": next, "snapshot": metadata}, nil
}

func (service *sideQuestionService) AskSideQuestion(ctx context.Context, ref api.SideQuestionParent, request api.SideQuestionRequest) (api.SideQuestionResult, error) {
	parent, err := service.resolveParent(ref)
	if err != nil {
		return api.SideQuestionResult{}, err
	}
	server := service.server
	snapshot, err := server.sideSnapshot(ctx, parent)
	if err != nil {
		return api.SideQuestionResult{}, chatStorageError(err)
	}
	question := strings.TrimSpace(request.Question)
	if question == "" || utf8.RuneCountInString(question) > 4000 || !validWorkerMessageRequestID(request.ClientID) {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "the question must be 1-4000 characters and a valid request ID must be provided"}
	}
	server.side.commands.Lock()
	defer server.side.commands.Unlock()
	if parent.TaskID > 0 && server.engine.IsDeleting(strconv.FormatInt(parent.TaskID, 10)) {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is being archived or deleted"}
	}
	key := parent.Key()
	existing, err := server.m.pg.ExistingSideRequest(ctx, key, request.ClientID)
	if err != nil {
		return api.SideQuestionResult{}, chatStorageError(err)
	}
	if existing != nil {
		if existing.Question != question {
			return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: "the same request ID cannot be used for different questions"}
		}
		return api.SideQuestionResult{Exchange: existing}, nil
	}
	if snapshot == nil {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: "there is no context snapshot yet; run the main agent first"}
	}
	provider, err := server.sideProvider(snapshot.Model)
	if err != nil {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}
	server.side.mu.Lock()
	full := len(server.side.runs) >= 4
	busy := false
	for _, run := range server.side.runs {
		if run.key == key {
			busy = true
		}
	}
	server.side.mu.Unlock()
	if busy {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: db.ErrSideBusy.Error(), Cause: db.ErrSideBusy}
	}
	if full {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrRateLimited, Message: "side questions have reached the concurrency limit, please retry shortly"}
	}
	agentQuestion, err := prepareChatMentionMessage(server.m.pg, question)
	if err != nil {
		return api.SideQuestionResult{}, err
	}
	if err := server.m.pg.SaveSideSnapshot(ctx, *snapshot); err != nil {
		return api.SideQuestionResult{}, chatStorageError(err)
	}
	exchange, created, err := server.m.pg.StartSideRequest(ctx, *snapshot, request.ClientID, question)
	if err != nil {
		return api.SideQuestionResult{}, &api.ServiceError{Kind: api.ErrConflict, Message: err.Error(), Cause: err}
	}
	if created {
		runCtx, cancel := context.WithTimeout(server.ctx, 120*time.Second)
		server.side.mu.Lock()
		server.side.runs[exchange.ID] = sideRun{key: key, parent: parent, cancel: cancel, done: make(chan struct{})}
		server.side.mu.Unlock()
		go server.runSide(runCtx, cancel, *exchange, parent, provider, *snapshot, agentQuestion)
	}
	return api.SideQuestionResult{Exchange: exchange, Accepted: true}, nil
}

func (service *sideQuestionService) CancelSideQuestion(ctx context.Context, requestID string) error {
	exchange, err := service.loadSideRequest(ctx, requestID)
	if err != nil {
		return err
	}
	if exchange == nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "side question not found"}
	}
	state := service.server.side
	state.mu.Lock()
	defer state.mu.Unlock()
	if run, ok := state.runs[exchange.ID]; ok {
		run.cancel()
	}
	return nil
}

func (service *sideQuestionService) OpenSideEvents(ctx context.Context, requestID string) (api.SideEventStream, error) {
	poll := func(ctx context.Context) (*api.SideEvent, error) {
		exchange, err := service.loadSideRequest(ctx, requestID)
		if err != nil || exchange == nil {
			return nil, err
		}
		return &api.SideEvent{Sequence: exchange.Sequence, Running: exchange.Running(), Exchange: exchange}, nil
	}
	first, err := poll(ctx)
	if err != nil {
		return api.SideEventStream{}, err
	}
	if first == nil {
		return api.SideEventStream{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "side question not found"}
	}
	return api.SideEventStream{First: first, Poll: poll, Done: service.server.ctx.Done()}, nil
}

func (service *sideQuestionService) loadSideRequest(ctx context.Context, requestID string) (*sidequestion.Exchange, error) {
	pg := service.server.m.pg
	if pg == nil {
		// The legacy cancel/events routes hit recovery on a missing PG handle.
		return nil, &api.ServiceError{Message: "internal server error"}
	}
	exchange, err := pg.SideRequest(ctx, requestID)
	return exchange, chatStorageError(err)
}

func (service *sideQuestionService) resolveParent(ref api.SideQuestionParent) (sidequestion.Parent, error) {
	server := service.server
	parent := sidequestion.Parent{}
	if server.side == nil || server.m.pg == nil {
		return parent, &api.ServiceError{Kind: api.ErrUnavailable, Message: "the side-question service is unavailable"}
	}
	id, err := strconv.ParseInt(ref.ID, 10, 64)
	if err != nil || id <= 0 {
		return parent, &api.ServiceError{Kind: api.ErrValidation, Message: "bad id", Cause: err}
	}
	if ref.Kind == "conversation" {
		conversation, err := server.m.pg.GetConversation(id)
		if err != nil {
			return parent, chatStorageError(err)
		}
		if conversation == nil {
			return parent, &api.ServiceError{Kind: api.ErrNotFound, Message: "conversation not found"}
		}
		return sidequestion.Parent{ConversationID: id}, nil
	}
	task, ok := server.m.Task(ref.ID)
	if !ok {
		return parent, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
	}
	persisted, err := server.m.pg.GetTask(id)
	if err != nil {
		return parent, chatStorageError(err)
	}
	if persisted == nil || server.engine.IsDeleting(task.ID) {
		return parent, &api.ServiceError{Kind: api.ErrConflict, Message: "the task is archived or being deleted"}
	}
	parent.TaskID, parent.ExplorationID = id, task.ExpID
	if ref.Kind == "worker" {
		intentID, err := strconv.ParseInt(ref.IntentID, 10, 64)
		if err != nil || intentID <= 0 {
			return parent, &api.ServiceError{Kind: api.ErrValidation, Message: "bad intent id", Cause: err}
		}
		node, err := task.Store.GetNode(intentID)
		if err != nil {
			return parent, chatStorageError(err)
		}
		if node == nil || node.Kind != db.KindIntent {
			return parent, &api.ServiceError{Kind: api.ErrNotFound, Message: "intent not found"}
		}
		if node.State == "stopped" {
			return parent, &api.ServiceError{Kind: api.ErrConflict, Message: "the worker has been deleted"}
		}
		parent.IntentID = intentID
	}
	return parent, nil
}
