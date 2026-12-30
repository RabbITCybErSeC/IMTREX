package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

func TestTaskCredentialToolsSchemaAndEnvelope(t *testing.T) {
	toolSet := NewToolSet(nil, "worker")
	listTool := toolSet.ListTaskCredentialsTool()
	if listTool.Name() != "list_task_credentials" {
		t.Fatalf("list tool name = %q", listTool.Name())
	}
	if err := actool.ValidateInput(listTool.InputSchema(), []byte(`{}`)); err != nil {
		t.Fatalf("list_task_credentials schema rejects empty input: %v", err)
	}
	required, exists := listTool.InputSchema()["required"]
	if exists {
		requiredList, ok := required.([]string)
		if ok && len(requiredList) == 0 {
			t.Fatal("list_task_credentials schema has empty required list")
		}
	}
	saveTool := toolSet.SaveTaskCredentialTool()
	if err := actool.ValidateInput(saveTool.InputSchema(), []byte(`{"label":"Admin","username":"admin","password":"secret"}`)); err != nil {
		t.Fatalf("save_task_credential schema rejects valid input: %v", err)
	}

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping DB part", err)
	}
	repository, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping DB part", err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	task, err := repository.CreateTask("credential tools "+suffix, "verify agent credential tools", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = repository.DeleteTask(task.ID) })

	toolSet = NewToolSet(repository.Exploration(task.ExplorationID), "worker")
	toolSet.SetTaskID(task.ID)
	saveResult, err := saveTool.Call(context.Background(), json.RawMessage(`{"label":"Agent account","username":"tester","password":"agent-secret","role":"user","notes":"registered in test"}`), nil)
	if err != nil || saveResult.IsError {
		t.Fatalf("save_task_credential = %q, %v", saveResult.Flatten(), err)
	}
	var saved map[string]any
	if err := json.Unmarshal([]byte(saveResult.Flatten()), &saved); err != nil {
		t.Fatalf("decode save result: %v", err)
	}
	if saved["source"] != "agent" {
		t.Fatalf("saved source = %v, want agent", saved["source"])
	}
	var rawPassword string
	if err := repository.QueryRow(`SELECT password_enc FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&rawPassword); err != nil {
		t.Fatalf("read raw password_enc: %v", err)
	}
	if !strings.HasPrefix(rawPassword, "enc:v1:") || strings.Contains(rawPassword, "agent-secret") {
		t.Fatalf("saved password is not sealed: %q", rawPassword)
	}
	listTool = toolSet.ListTaskCredentialsTool()
	listResult, err := listTool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || listResult.IsError {
		t.Fatalf("list_task_credentials = %q, %v", listResult.Flatten(), err)
	}
	if !strings.Contains(listResult.Flatten(), "<IMTREX_DATA") || !strings.Contains(listResult.Flatten(), "Agent account") {
		t.Fatalf("agent-sourced credential was not framed in an untrusted-data envelope: %q", listResult.Flatten())
	}

	operatorTask, err := repository.CreateTask("operator credential tools "+suffix, "verify operator credential output", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask operator: %v", err)
	}
	t.Cleanup(func() { _ = repository.DeleteTask(operatorTask.ID) })
	if _, err := repository.CreateTaskCredential(operatorTask.ID, db.TaskCredentialInput{Label: "Operator account", Username: "op", Password: "op-secret", Source: "operator"}); err != nil {
		t.Fatalf("CreateTaskCredential operator: %v", err)
	}
	toolSet = NewToolSet(repository.Exploration(operatorTask.ExplorationID), "worker")
	toolSet.SetTaskID(operatorTask.ID)
	listResult, err = toolSet.ListTaskCredentialsTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || listResult.IsError {
		t.Fatalf("list_task_credentials operator = %q, %v", listResult.Flatten(), err)
	}
	if strings.Contains(listResult.Flatten(), "<IMTREX_DATA") || !strings.Contains(listResult.Flatten(), "Operator account") {
		t.Fatalf("operator credential output = %q", listResult.Flatten())
	}
}

func TestAskOperatorImageConfinementAndCap(t *testing.T) {
	baseDir := t.TempDir()
	runDir := filepath.Join(baseDir, "tasks", "7", "i9")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pngBytes := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, make([]byte, 64)...)
	if err := os.WriteFile(filepath.Join(runDir, "shot.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDir := filepath.Join(baseDir, "tasks", "7")
	if err := os.WriteFile(filepath.Join(outsideDir, "escape.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "note.txt"), []byte("not an image"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "fake.png"), []byte("not an image"), 0o644); err != nil {
		t.Fatal(err)
	}
	largePath := filepath.Join(runDir, "large.png")
	largeFile, err := os.Create(largePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := largeFile.Truncate(maxAskOperatorImageBytes + 1); err != nil {
		_ = largeFile.Close()
		t.Fatal(err)
	}
	if err := largeFile.Close(); err != nil {
		t.Fatal(err)
	}
	symlinkCreated := os.Symlink(filepath.Join(outsideDir, "escape.png"), filepath.Join(runDir, "link.png")) == nil

	toolSet := NewToolSet(nil, "worker")
	askTool := toolSet.AskOperatorTool()
	if err := actool.ValidateInput(askTool.InputSchema(), []byte(`{"question":"how do I continue?"}`)); err != nil {
		t.Fatalf("ask_operator schema rejects valid input: %v", err)
	}

	result, err := askTool.Call(context.Background(), json.RawMessage(`{"question":"Please check this screen","image_path":"shot.png"}`), &actool.ToolContext{WorkingDir: runDir})
	if err != nil || result.IsError {
		t.Fatalf("valid ask_operator image = %q, %v", result.Flatten(), err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &payload); err != nil {
		t.Fatalf("decode ask_operator result: %v", err)
	}
	uploadPath, _ := payload["image_upload_path"].(string)
	if !strings.HasPrefix(uploadPath, "uploads/") {
		t.Fatalf("image_upload_path = %q", uploadPath)
	}
	uploadedFile := filepath.Join(outsideDir, filepath.FromSlash(uploadPath))
	uploadedBytes, err := os.ReadFile(uploadedFile)
	if err != nil {
		t.Fatalf("read uploaded image: %v", err)
	}
	if string(uploadedBytes) != string(pngBytes) {
		t.Fatalf("uploaded image bytes differ: got %d want %d", len(uploadedBytes), len(pngBytes))
	}

	rejected := []string{
		`{"question":"escape","image_path":"../escape.png"}`,
		`{"question":"escape","image_path":"/etc/passwd"}`,
		`{"question":"non-image","image_path":"note.txt"}`,
		`{"question":"fake image","image_path":"fake.png"}`,
		`{"question":"large","image_path":"large.png"}`,
	}
	if symlinkCreated {
		rejected = append(rejected, `{"question":"symlink","image_path":"link.png"}`)
	}
	for _, input := range rejected {
		result, err := askTool.Call(context.Background(), json.RawMessage(input), &actool.ToolContext{WorkingDir: runDir})
		if err != nil {
			t.Fatalf("ask_operator returned transport error for %s: %v", input, err)
		}
		if !result.IsError {
			t.Fatalf("ask_operator accepted unsafe input %s: %q", input, result.Flatten())
		}
	}
}

func TestAskOperatorOutOfScopeTargetWarning(t *testing.T) {
	toolSet := NewToolSet(nil, "worker")
	result, err := toolSet.AskOperatorTool().Call(context.Background(), json.RawMessage(`{"question":"Please check https://unknown.example.net/"} `), nil)
	if err != nil || result.IsError {
		t.Fatalf("ask_operator without task = %q, %v", result.Flatten(), err)
	}
	var noTaskPayload map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &noTaskPayload); err != nil {
		t.Fatalf("decode no-task result: %v", err)
	}
	if noTaskPayload["contains_target_text"] != true {
		t.Fatalf("no-task out-of-scope flag = %v, want true", noTaskPayload["contains_target_text"])
	}

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	repository, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	task, err := repository.CreateTask("target warning "+suffix, "Test the web application at https://target.example.com thoroughly", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = repository.DeleteTask(task.ID) })
	toolSet = NewToolSet(repository.Exploration(task.ExplorationID), "worker")
	toolSet.SetTaskID(task.ID)
	var captured AskOperatorRequest
	toolSet.SetAskOperator(func(_ context.Context, request AskOperatorRequest) (string, error) {
		captured = request
		return "checked", nil
	})
	askTool := toolSet.AskOperatorTool()

	result, err = askTool.Call(context.Background(), json.RawMessage(`{"question":"Should I test https://other.example.net/login?"}`), &actool.ToolContext{})
	if err != nil || result.IsError {
		t.Fatalf("ask_operator out-of-scope = %q, %v", result.Flatten(), err)
	}
	if !captured.ContainsTargetText {
		t.Fatalf("out-of-scope request flag = false, want true")
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(result.Flatten()), &payload); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if payload["contains_target_text"] != true || payload["answer"] != "checked" {
		t.Fatalf("result payload = %v", payload)
	}

	captured = AskOperatorRequest{}
	result, err = askTool.Call(context.Background(), json.RawMessage(`{"question":"Should I check https://api.target.example.com/login?"}`), &actool.ToolContext{})
	if err != nil || result.IsError {
		t.Fatalf("ask_operator in-scope = %q, %v", result.Flatten(), err)
	}
	if captured.ContainsTargetText {
		t.Fatalf("in-scope request flag = true, want false")
	}
}
