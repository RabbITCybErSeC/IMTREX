package chatbridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type sentMessage struct {
	ChatID  string
	Text    string
	Buttons []ApprovalButton
}

type answeredCallback struct {
	CallbackQueryID string
	Text            string
}

type recordingTransport struct {
	mu      sync.Mutex
	sent    []sentMessage
	answers []answeredCallback
}

func (transport *recordingTransport) PollUpdates(context.Context, BridgeConfig, int64) ([]InboundMessage, int64, error) {
	return nil, 0, nil
}

func (transport *recordingTransport) SendText(_ context.Context, _ BridgeConfig, chatID string, text string, buttons []ApprovalButton) error {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.sent = append(transport.sent, sentMessage{ChatID: chatID, Text: text, Buttons: buttons})
	return nil
}

func (transport *recordingTransport) AnswerCallback(_ context.Context, _ BridgeConfig, callbackQueryID string, text string) error {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.answers = append(transport.answers, answeredCallback{CallbackQueryID: callbackQueryID, Text: text})
	return nil
}

func (transport *recordingTransport) sentMessages() []sentMessage {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return append([]sentMessage(nil), transport.sent...)
}

func (transport *recordingTransport) answeredCallbacks() []answeredCallback {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return append([]answeredCallback(nil), transport.answers...)
}

type fakeBridgeLoader struct {
	mu        sync.Mutex
	configs   map[string]BridgeConfig
	loadCount int
}

func newFakeBridgeLoader(configs ...BridgeConfig) *fakeBridgeLoader {
	loader := &fakeBridgeLoader{configs: map[string]BridgeConfig{}}
	for _, config := range configs {
		loader.configs[config.ID] = config
	}
	return loader
}

func (loader *fakeBridgeLoader) LoadBridgeConfig(_ context.Context, bridgeID string) (*BridgeConfig, error) {
	loader.mu.Lock()
	defer loader.mu.Unlock()
	loader.loadCount++
	config, ok := loader.configs[bridgeID]
	if !ok {
		return nil, nil
	}
	copied := config
	return &copied, nil
}

func (loader *fakeBridgeLoader) set(config BridgeConfig) {
	loader.mu.Lock()
	defer loader.mu.Unlock()
	loader.configs[config.ID] = config
}

type executorCall struct {
	name     string
	argument string
}

type fakeCommandExecutor struct {
	mu           sync.Mutex
	calls        []executorCall
	decideCalls  []executorCall
	onDecide     func()
	decideResult string
}

func (executor *fakeCommandExecutor) record(name string, argument string) {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	executor.calls = append(executor.calls, executorCall{name: name, argument: argument})
}

func (executor *fakeCommandExecutor) ListTasks(context.Context) (string, error) {
	executor.record("ListTasks", "")
	return "task list", nil
}

func (executor *fakeCommandExecutor) TaskDetail(_ context.Context, taskID string) (string, error) {
	executor.record("TaskDetail", taskID)
	return "task detail " + taskID, nil
}

func (executor *fakeCommandExecutor) PauseTask(_ context.Context, taskID string) (string, error) {
	executor.record("PauseTask", taskID)
	return "paused " + taskID, nil
}

func (executor *fakeCommandExecutor) ResumeTask(_ context.Context, taskID string) (string, error) {
	executor.record("ResumeTask", taskID)
	return "resumed " + taskID, nil
}

func (executor *fakeCommandExecutor) ListFindings(context.Context) (string, error) {
	executor.record("ListFindings", "")
	return "findings list", nil
}

func (executor *fakeCommandExecutor) ChatWithMainAgent(_ context.Context, message string) (string, error) {
	executor.record("ChatWithMainAgent", message)
	return "chat reply: " + message, nil
}

func (executor *fakeCommandExecutor) DecideApproval(_ context.Context, approvalID string, allowed bool) (string, error) {
	verdict := "denied"
	if allowed {
		verdict = "allowed"
	}
	result := fmt.Sprintf("approval %s %s", approvalID, verdict)
	if executor.decideResult != "" {
		result = executor.decideResult
	}
	executor.mu.Lock()
	executor.decideCalls = append(executor.decideCalls, executorCall{name: "DecideApproval", argument: approvalID})
	hook := executor.onDecide
	executor.mu.Unlock()
	if hook != nil {
		hook()
	}
	return result, nil
}

func (executor *fakeCommandExecutor) recordedCalls() []executorCall {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	return append([]executorCall(nil), executor.calls...)
}

func (executor *fakeCommandExecutor) recordedDecisions() []executorCall {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	return append([]executorCall(nil), executor.decideCalls...)
}

type fakeApprovalStore struct {
	mu       sync.Mutex
	records  map[string]ApprovalRecord
	consumed map[string]bool
}

func newFakeApprovalStore() *fakeApprovalStore {
	return &fakeApprovalStore{
		records:  map[string]ApprovalRecord{},
		consumed: map[string]bool{},
	}
}

func (store *fakeApprovalStore) SaveApproval(_ context.Context, record ApprovalRecord) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, exists := store.records[record.NonceSHA256]; exists {
		return errors.New("duplicate nonce")
	}
	store.records[record.NonceSHA256] = record
	return nil
}

func (store *fakeApprovalStore) ConsumeApproval(_ context.Context, bridgeID string, nonceSHA256 string, configVersion int64) (string, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[nonceSHA256]
	if !exists || store.consumed[nonceSHA256] {
		return "", false, nil
	}
	if record.BridgeID != bridgeID || record.ConfigVersion != configVersion {
		return "", false, nil
	}
	if !time.Now().Before(record.ExpiresAt) {
		return "", false, nil
	}
	store.consumed[nonceSHA256] = true
	return record.ApprovalID, true, nil
}

func (store *fakeApprovalStore) recordCount() int {
	store.mu.Lock()
	defer store.mu.Unlock()
	return len(store.records)
}

func testBridgeConfig() BridgeConfig {
	return BridgeConfig{
		ID:             "1",
		Kind:           "telegram",
		Name:           "Ops",
		Enabled:        true,
		BotToken:       "123456:telegram-token",
		AllowedChatIDs: []string{"100"},
		AllowedUserIDs: []string{"7"},
		ConfigVersion:  1,
	}
}

func newTestRouter(config BridgeConfig) (*Router, *fakeBridgeLoader, *recordingTransport, *fakeCommandExecutor, *fakeApprovalStore) {
	loader := newFakeBridgeLoader(config)
	transport := &recordingTransport{}
	executor := &fakeCommandExecutor{}
	store := newFakeApprovalStore()
	router := &Router{Transport: transport, Commands: executor, Approvals: store, Bridges: loader}
	return router, loader, transport, executor, store
}

func TestSafeTextScrubsSecretsAndDropsFences(t *testing.T) {
	fenceCases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "nested four backtick fence",
			input: "keep this\n````markdown\n```\ncurl -u \"admin:secret\" https://example.com\n```\n````\nafter",
			want:  "keep this\nafter",
		},
		{
			name:  "tilde fence",
			input: "before\n~~~sh\necho hidden\n~~~\nafter",
			want:  "before\nafter",
		},
		{
			name:  "list item fence",
			input: "list:\n- ```bash\n  curl -u \"user:pass\" http://example.com\n  ```\nafter",
			want:  "list:\nafter",
		},
		{
			name:  "blockquote fence",
			input: "> quote\n> ```text\n> hidden\n> ```\nvisible\n",
			want:  "> quote\nvisible",
		},
		{
			name:  "unclosed fence drops the rest",
			input: "keep\n```bash\nsecret\nmore",
			want:  "keep",
		},
	}
	for _, testCase := range fenceCases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := SafeText(testCase.input); got != testCase.want {
				t.Fatalf("SafeText() = %q, want %q", got, testCase.want)
			}
		})
	}

	secretInput := strings.Join([]string{
		"Authorization: Bearer abcdef1234567890",
		"api_key=sk-abcdefghijklmnop1234",
		"export GITHUB=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"curl -u \"admin:hunter2\" https://example.com",
		"curl --user 'ops:topsecret' https://example.com",
		"bash -c 'curl -u \"deploy:quoted\" https://example.com'",
		"https://user:password@example.com/path",
	}, "\n")
	cleaned := SafeText(secretInput)
	for _, secret := range []string{
		"abcdef1234567890",
		"sk-abcdefghijklmnop1234",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"admin:hunter2",
		"ops:topsecret",
		"deploy:quoted",
		"user:password",
	} {
		if strings.Contains(cleaned, secret) {
			t.Fatalf("SafeText leaked secret %q in %q", secret, cleaned)
		}
	}
	for _, expected := range []string{
		"Bearer [redacted]",
		"api_key=[redacted]",
		"curl -u [redacted] https://example.com",
		"curl --user [redacted] https://example.com",
		"https://[redacted]@example.com/path",
	} {
		if !strings.Contains(cleaned, expected) {
			t.Fatalf("SafeText() = %q, want it to contain %q", cleaned, expected)
		}
	}
}

func TestChatBridgeShareTextControlsFenceExcerpts(t *testing.T) {
	defaultConfig := BridgeConfig{}
	if defaultConfig.ShareText {
		t.Fatal("share_text must default to false")
	}
	input := "```sh\ncurl -u \"admin:hunter2\" https://example.com\n```"
	if got := OutboundText(defaultConfig, input); got != "" {
		t.Fatalf("share_text=false should drop the fenced excerpt, got %q", got)
	}
	shared := OutboundText(BridgeConfig{ShareText: true}, input)
	if strings.Contains(shared, "hunter2") || strings.Contains(shared, "```") {
		t.Fatalf("share_text=true must still scrub secrets and strip fence markers: %q", shared)
	}
	if !strings.Contains(shared, "curl -u [redacted]") {
		t.Fatalf("share_text=true content = %q, want the scrubbed command", shared)
	}
}

func TestChatBridgeCommandsAndRouting(t *testing.T) {
	cases := []struct {
		name         string
		text         string
		wantCall     string
		wantArgument string
		wantReply    string
	}{
		{name: "task with newline", text: "/task\n42", wantCall: "TaskDetail", wantArgument: "42", wantReply: "task detail 42"},
		{name: "task with bot mention", text: "/task@imtrex_bot 42", wantCall: "TaskDetail", wantArgument: "42", wantReply: "task detail 42"},
		{name: "task with tab", text: "/task\t42", wantCall: "TaskDetail", wantArgument: "42", wantReply: "task detail 42"},
		{name: "tasks", text: "/tasks", wantCall: "ListTasks", wantReply: "task list"},
		{name: "pause", text: "/pause 9", wantCall: "PauseTask", wantArgument: "9", wantReply: "paused 9"},
		{name: "resume", text: "/resume 9", wantCall: "ResumeTask", wantArgument: "9", wantReply: "resumed 9"},
		{name: "findings", text: "/findings", wantCall: "ListFindings", wantReply: "findings list"},
		{name: "freeform", text: "summarize the active task", wantCall: "ChatWithMainAgent", wantArgument: "summarize the active task", wantReply: "chat reply: summarize the active task"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router, _, transport, executor, _ := newTestRouter(testBridgeConfig())
			message := InboundMessage{ChatID: "100", UserID: "7", Text: testCase.text}
			if err := router.Handle(context.Background(), "1", message); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			calls := executor.recordedCalls()
			if len(calls) != 1 || calls[0].name != testCase.wantCall || calls[0].argument != testCase.wantArgument {
				t.Fatalf("executor calls = %+v, want %s(%q)", calls, testCase.wantCall, testCase.wantArgument)
			}
			sent := transport.sentMessages()
			if len(sent) != 1 || sent[0].ChatID != "100" || sent[0].Text != testCase.wantReply {
				t.Fatalf("sent messages = %+v, want one reply %q", sent, testCase.wantReply)
			}
		})
	}

	t.Run("missing task id", func(t *testing.T) {
		router, _, transport, executor, _ := newTestRouter(testBridgeConfig())
		if err := router.Handle(context.Background(), "1", InboundMessage{ChatID: "100", UserID: "7", Text: "/task"}); err != nil {
			t.Fatal(err)
		}
		if calls := executor.recordedCalls(); len(calls) != 0 {
			t.Fatalf("missing task id should not call executor: %+v", calls)
		}
		sent := transport.sentMessages()
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "Usage: /task <task-id>") {
			t.Fatalf("sent messages = %+v", sent)
		}
	})

	t.Run("unknown command", func(t *testing.T) {
		router, _, transport, executor, _ := newTestRouter(testBridgeConfig())
		if err := router.Handle(context.Background(), "1", InboundMessage{ChatID: "100", UserID: "7", Text: "/nope"}); err != nil {
			t.Fatal(err)
		}
		if calls := executor.recordedCalls(); len(calls) != 0 {
			t.Fatalf("unknown command should not call executor: %+v", calls)
		}
		sent := transport.sentMessages()
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "Unknown command") {
			t.Fatalf("sent messages = %+v", sent)
		}
	})
}

func TestChatBridgeAccessControl(t *testing.T) {
	base := testBridgeConfig()
	cases := []struct {
		name    string
		config  BridgeConfig
		message InboundMessage
	}{
		{
			name:    "disabled bridge",
			config:  func() BridgeConfig { config := base; config.Enabled = false; return config }(),
			message: InboundMessage{ChatID: "100", UserID: "7", Text: "/tasks"},
		},
		{
			name:    "chat not allowed",
			config:  base,
			message: InboundMessage{ChatID: "999", UserID: "7", Text: "/tasks"},
		},
		{
			name:    "user not allowed",
			config:  base,
			message: InboundMessage{ChatID: "100", UserID: "999", Text: "/tasks"},
		},
		{
			name:    "empty allowlists deny",
			config:  BridgeConfig{ID: "1", Enabled: true, ConfigVersion: 1},
			message: InboundMessage{ChatID: "100", UserID: "7", Text: "/tasks"},
		},
		{
			name:    "denied callback is ignored",
			config:  base,
			message: InboundMessage{ChatID: "100", UserID: "999", IsCallback: true, CallbackQueryID: "cb", CallbackData: "ab:x:allow"},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			router, _, transport, executor, _ := newTestRouter(testCase.config)
			if err := router.Handle(context.Background(), "1", testCase.message); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			if calls := executor.recordedCalls(); len(calls) != 0 {
				t.Fatalf("unauthorized message called executor: %+v", calls)
			}
			if decisions := executor.recordedDecisions(); len(decisions) != 0 {
				t.Fatalf("unauthorized callback decided approval: %+v", decisions)
			}
			if sent := transport.sentMessages(); len(sent) != 0 {
				t.Fatalf("unauthorized message sent reply: %+v", sent)
			}
			if answers := transport.answeredCallbacks(); len(answers) != 0 {
				t.Fatalf("unauthorized callback was answered: %+v", answers)
			}
		})
	}
}

func TestChatBridgeApprovalButtonsAreOneTime(t *testing.T) {
	store := newFakeApprovalStore()
	config := testBridgeConfig()
	config.ConfigVersion = 5
	buttons, err := CreateApprovalButtons(context.Background(), store, config, "42", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("CreateApprovalButtons: %v", err)
	}
	if len(buttons) != 2 || buttons[0].Text != "Allow" || buttons[1].Text != "Deny" {
		t.Fatalf("buttons = %+v", buttons)
	}
	for _, button := range buttons {
		if len(button.CallbackData) > 64 {
			t.Fatalf("callback data exceeds the Telegram 64-byte limit: %d", len(button.CallbackData))
		}
	}
	if store.recordCount() != 1 {
		t.Fatalf("stored approvals = %d, want 1", store.recordCount())
	}
	nonce, decision, ok := parseApprovalCallback(buttons[0].CallbackData)
	if !ok || decision != "allow" {
		t.Fatalf("parseApprovalCallback = %q, %q, %v", nonce, decision, ok)
	}
	store.mu.Lock()
	record, exists := store.records[HashNonce(nonce)]
	store.mu.Unlock()
	if !exists {
		t.Fatal("stored approval is not keyed by SHA-256(nonce)")
	}
	if record.NonceSHA256 == nonce || strings.Contains(record.NonceSHA256, nonce) {
		t.Fatal("the raw nonce must not be stored")
	}
	if len(record.NonceSHA256) != 64 || record.BridgeID != config.ID || record.ConfigVersion != 5 || record.ApprovalID != "42" {
		t.Fatalf("stored record = %+v", record)
	}

	approvalID, decision, consumed, err := ConsumeApproval(context.Background(), store, config.ID, 5, buttons[0].CallbackData)
	if err != nil || !consumed || approvalID != "42" || decision != "allow" {
		t.Fatalf("first consume = %s, %q, %v, %v", approvalID, decision, consumed, err)
	}
	if _, _, consumed, err := ConsumeApproval(context.Background(), store, config.ID, 5, buttons[1].CallbackData); err != nil || consumed {
		t.Fatalf("second consume with the same nonce = consumed=%v err=%v", consumed, err)
	}

	versionButtons, err := CreateApprovalButtons(context.Background(), store, config, "43", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, consumed, _ := ConsumeApproval(context.Background(), store, config.ID, 6, versionButtons[0].CallbackData); consumed {
		t.Fatal("config_version mismatch consumed an approval")
	}
	if _, _, consumed, _ := ConsumeApproval(context.Background(), store, config.ID+"x", 5, versionButtons[0].CallbackData); consumed {
		t.Fatal("wrong bridge consumed an approval")
	}
	if _, _, consumed, _ := ConsumeApproval(context.Background(), store, config.ID, 5, "ab:not-a-valid-callback"); consumed {
		t.Fatal("invalid callback data consumed an approval")
	}

	expiredButtons, err := CreateApprovalButtons(context.Background(), store, config, "44", time.Now().Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, consumed, _ := ConsumeApproval(context.Background(), store, config.ID, 5, expiredButtons[0].CallbackData); consumed {
		t.Fatal("expired approval was consumed")
	}

	raceButtons, err := CreateApprovalButtons(context.Background(), store, config, "45", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	const contenders = 12
	results := make(chan bool, contenders)
	var waitGroup sync.WaitGroup
	for index := 0; index < contenders; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			_, _, consumed, err := ConsumeApproval(context.Background(), store, config.ID, 5, raceButtons[0].CallbackData)
			if err != nil {
				t.Errorf("concurrent ConsumeApproval: %v", err)
			}
			results <- consumed
		}()
	}
	waitGroup.Wait()
	close(results)
	successes := 0
	for consumed := range results {
		if consumed {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent consumes succeeded %d times, want 1", successes)
	}
}

func TestChatBridgeCallbackFlowAndRevocation(t *testing.T) {
	config := testBridgeConfig()
	config.ConfigVersion = 5
	router, loader, transport, executor, store := newTestRouter(config)
	buttons, err := CreateApprovalButtons(context.Background(), store, config, "42", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	callback := InboundMessage{
		IsCallback:      true,
		CallbackQueryID: "cb-1",
		ChatID:          "100",
		UserID:          "7",
		CallbackData:    buttons[0].CallbackData,
	}
	if err := router.Handle(context.Background(), "1", callback); err != nil {
		t.Fatalf("Handle callback: %v", err)
	}
	decisions := executor.recordedDecisions()
	if len(decisions) != 1 || decisions[0].argument != "42" {
		t.Fatalf("decisions = %+v, want one for approval 42", decisions)
	}
	answers := transport.answeredCallbacks()
	if len(answers) != 1 || answers[0].CallbackQueryID != "cb-1" || answers[0].Text != "Approved" {
		t.Fatalf("answers = %+v", answers)
	}
	sent := transport.sentMessages()
	if len(sent) != 1 || !strings.Contains(sent[0].Text, "approval 42 allowed") {
		t.Fatalf("sent = %+v", sent)
	}

	if err := router.Handle(context.Background(), "1", callback); err != nil {
		t.Fatalf("replay callback: %v", err)
	}
	if decisions := executor.recordedDecisions(); len(decisions) != 1 {
		t.Fatalf("replayed callback decided again: %+v", decisions)
	}
	answers = transport.answeredCallbacks()
	if len(answers) != 2 || !strings.Contains(answers[1].Text, "no longer valid") {
		t.Fatalf("replay answer = %+v", answers)
	}

	queuedButtons, err := CreateApprovalButtons(context.Background(), store, config, "43", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	queuedCallback := InboundMessage{
		IsCallback:      true,
		CallbackQueryID: "cb-2",
		ChatID:          "100",
		UserID:          "7",
		CallbackData:    queuedButtons[0].CallbackData,
	}
	disabled := config
	disabled.Enabled = false
	disabled.ConfigVersion = 6
	loader.set(disabled)
	if err := router.Handle(context.Background(), "1", queuedCallback); err != nil {
		t.Fatalf("disabled callback: %v", err)
	}
	if decisions := executor.recordedDecisions(); len(decisions) != 1 {
		t.Fatalf("disabled bridge decided approval: %+v", decisions)
	}

	removedUser := disabled
	removedUser.Enabled = true
	removedUser.AllowedUserIDs = []string{"999"}
	loader.set(removedUser)
	if err := router.Handle(context.Background(), "1", queuedCallback); err != nil {
		t.Fatalf("removed user callback: %v", err)
	}
	if decisions := executor.recordedDecisions(); len(decisions) != 1 {
		t.Fatalf("removed user decided approval: %+v", decisions)
	}

	bumpedVersion := config
	bumpedVersion.ConfigVersion = 6
	loader.set(bumpedVersion)
	if err := router.Handle(context.Background(), "1", queuedCallback); err != nil {
		t.Fatalf("stale config_version callback: %v", err)
	}
	if decisions := executor.recordedDecisions(); len(decisions) != 1 {
		t.Fatalf("stale config_version decided approval: %+v", decisions)
	}
	answers = transport.answeredCallbacks()
	if len(answers) == 0 || !strings.Contains(answers[len(answers)-1].Text, "no longer valid") {
		t.Fatalf("stale callback answers = %+v", answers)
	}

	loader.set(config)
	replyButtons, err := CreateApprovalButtons(context.Background(), store, config, "44", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	executor.onDecide = func() {
		revoked := config
		revoked.Enabled = false
		loader.set(revoked)
	}
	sentBefore := len(transport.sentMessages())
	replyCallback := InboundMessage{
		IsCallback:      true,
		CallbackQueryID: "cb-3",
		ChatID:          "100",
		UserID:          "7",
		CallbackData:    replyButtons[0].CallbackData,
	}
	if err := router.Handle(context.Background(), "1", replyCallback); err != nil {
		t.Fatalf("reply revocation callback: %v", err)
	}
	if got := len(transport.sentMessages()); got != sentBefore {
		t.Fatalf("outbound reply was sent after membership revocation: %+v", transport.sentMessages())
	}
}

func TestTelegramTransport(t *testing.T) {
	var (
		mu        sync.Mutex
		requests  = map[string]map[string]any{}
		failCalls bool
	)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		mu.Lock()
		requests[request.URL.Path] = payload
		shouldFail := failCalls
		mu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		if shouldFail {
			_, _ = writer.Write([]byte(`{"ok":false,"error_code":401,"description":"Unauthorized"}`))
			return
		}
		switch {
		case strings.HasSuffix(request.URL.Path, "/getUpdates"):
			_, _ = writer.Write([]byte(`{"ok":true,"result":[
				{"update_id":10,"message":{"message_id":1,"from":{"id":7},"chat":{"id":100},"text":"/tasks"}},
				{"update_id":11,"callback_query":{"id":"cb-9","from":{"id":7},"message":{"message_id":2,"chat":{"id":100}},"data":"ab:nonce:allow"}}
			]}`))
		case strings.HasSuffix(request.URL.Path, "/sendMessage"):
			_, _ = writer.Write([]byte(`{"ok":true,"result":{"message_id":3}}`))
		case strings.HasSuffix(request.URL.Path, "/answerCallbackQuery"):
			_, _ = writer.Write([]byte(`{"ok":true,"result":true}`))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	transport := &TelegramTransport{BaseURL: server.URL, Client: server.Client(), PollTimeoutSeconds: 5}
	config := testBridgeConfig()
	config.BotToken = "TEST_TOKEN"
	ctx := context.Background()

	updates, nextOffset, err := transport.PollUpdates(ctx, config, 0)
	if err != nil {
		t.Fatalf("PollUpdates: %v", err)
	}
	if nextOffset != 12 || len(updates) != 2 {
		t.Fatalf("PollUpdates = %+v, offset %d", updates, nextOffset)
	}
	if updates[0].ChatID != "100" || updates[0].UserID != "7" || updates[0].Text != "/tasks" || updates[0].IsCallback {
		t.Fatalf("message update = %+v", updates[0])
	}
	if !updates[1].IsCallback || updates[1].CallbackQueryID != "cb-9" || updates[1].CallbackData != "ab:nonce:allow" || updates[1].ChatID != "100" || updates[1].UserID != "7" {
		t.Fatalf("callback update = %+v", updates[1])
	}

	buttons := []ApprovalButton{{Text: "Allow", CallbackData: "ab:nonce:allow"}, {Text: "Deny", CallbackData: "ab:nonce:deny"}}
	if err := transport.SendText(ctx, config, "100", "approval needed", buttons); err != nil {
		t.Fatalf("SendText: %v", err)
	}
	if err := transport.AnswerCallback(ctx, config, "cb-9", "Approved"); err != nil {
		t.Fatalf("AnswerCallback: %v", err)
	}

	mu.Lock()
	pollPayload := requests["/botTEST_TOKEN/getUpdates"]
	sendPayload := requests["/botTEST_TOKEN/sendMessage"]
	answerPayload := requests["/botTEST_TOKEN/answerCallbackQuery"]
	mu.Unlock()
	if pollPayload["offset"] != float64(0) || pollPayload["timeout"] != float64(5) {
		t.Fatalf("getUpdates payload = %+v", pollPayload)
	}
	if sendPayload["chat_id"] != "100" || sendPayload["text"] != "approval needed" {
		t.Fatalf("sendMessage payload = %+v", sendPayload)
	}
	markup, ok := sendPayload["reply_markup"].(map[string]any)
	if !ok {
		t.Fatalf("sendMessage reply_markup = %+v", sendPayload["reply_markup"])
	}
	keyboardRows, ok := markup["inline_keyboard"].([]any)
	if !ok || len(keyboardRows) != 1 {
		t.Fatalf("inline_keyboard = %+v", markup["inline_keyboard"])
	}
	row, ok := keyboardRows[0].([]any)
	if !ok || len(row) != 2 {
		t.Fatalf("inline keyboard row = %+v", keyboardRows[0])
	}
	if answerPayload["callback_query_id"] != "cb-9" || answerPayload["text"] != "Approved" {
		t.Fatalf("answerCallbackQuery payload = %+v", answerPayload)
	}

	mu.Lock()
	failCalls = true
	mu.Unlock()
	if _, _, err := transport.PollUpdates(ctx, config, 0); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("PollUpdates error = %v, want a 401 error", err)
	}

	unreachable := &TelegramTransport{BaseURL: "http://127.0.0.1:1", Client: server.Client(), PollTimeoutSeconds: 1}
	if _, _, err := unreachable.PollUpdates(ctx, config, 0); err == nil {
		t.Fatal("PollUpdates against an unreachable base URL succeeded")
	} else if strings.Contains(err.Error(), "TEST_TOKEN") {
		t.Fatalf("transport error leaked the bot token: %v", err)
	}
}
