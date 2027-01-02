package agent

import (
	"context"
	"encoding/json"

	"github.com/RabbITCybErSeC/IMTREX/db"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

func (t *ToolSet) credentialTaskID() string {
	if t.taskID != "" {
		return t.taskID
	}
	if t.ts != nil {
		if taskID, err := t.ts.TaskID(); err == nil && taskID != "" {
			return taskID
		}
	}
	return ""
}

func (t *ToolSet) listTaskCredentials() actool.CoreTool {
	return t.readExpTool("list_task_credentials",
		"List the operator-saved accounts (label, username, password, role, notes, source) in this task's credential vault. Use them only against the task's authorized targets. Agent-saved entries are returned inside an untrusted-data envelope.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			taskID := t.credentialTaskID()
			if taskID == "" {
				return actool.Errorf("list_task_credentials needs a task id"), nil
			}
			credentials, err := t.ts.ListTaskCredentials(taskID)
			if err != nil {
				return actool.Errorf("list task credentials: " + err.Error()), nil
			}
			hasAgentSource := false
			for _, credential := range credentials {
				if credential.Source == "agent" {
					hasAgentSource = true
					break
				}
			}
			raw, err := json.Marshal(credentials)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if hasAgentSource {
				return actool.Text(WrapUntrustedData("task_credentials", string(raw))), nil
			}
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) saveTaskCredential() actool.CoreTool {
	return t.writeExpTool("save_task_credential",
		"Save a newly registered test account (label, username, password, optional role and notes) into this task's credential vault. Use it when testing creates a new account so later work can reuse the same credentials.",
		obj(map[string]any{
			"label":    str("short account label, for example: admin account"),
			"username": str("login username"),
			"password": str("login password"),
			"role":     str("optional account role or privilege level"),
			"notes":    str("optional notes about where the account works or how it was created"),
		}, "label", "username", "password"),
		func(_ context.Context, input json.RawMessage) (actool.Result, error) {
			taskID := t.credentialTaskID()
			if taskID == "" {
				return actool.Errorf("save_task_credential needs a task id"), nil
			}
			var credentialInput db.TaskCredentialInput
			if err := json.Unmarshal(input, &credentialInput); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			credentialInput.Source = "agent"
			credential, err := t.ts.CreateTaskCredential(taskID, credentialInput)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id":       credential.ID,
				"task_id":  credential.TaskID,
				"label":    credential.Label,
				"username": credential.Username,
				"role":     credential.Role,
				"notes":    credential.Notes,
				"source":   credential.Source,
			})
		})
}

func (t *ToolSet) ListTaskCredentialsTool() actool.CoreTool { return t.listTaskCredentials() }
func (t *ToolSet) SaveTaskCredentialTool() actool.CoreTool  { return t.saveTaskCredential() }
