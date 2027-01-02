package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
)

var ErrInterceptTaskDeleted = errors.New("the task was deleted or archived")
var ErrInterceptSessionDeleted = errors.New("the corresponding session or execution record was deleted or does not exist")
var ErrInterceptExecutionUnavailable = errors.New("no uniquely matching original tool call was found; the record may have been deleted, or an older approval did not store the link ID")

func (store *Store) GetInterceptExecution(id string) (*InterceptExecution, error) {
	approval, err := store.GetInterceptDetail(id)
	if err != nil || approval == nil {
		return nil, err
	}
	audit := approval.Audit
	if audit == nil || audit.Correlation != "exact" || audit.ToolUseID == "" {
		return nil, ErrInterceptExecutionUnavailable
	}
	var query string
	var params dbx.Params
	if approval.ConversationID != nil {
		params = dbx.Params{"scope": *approval.ConversationID, "toolUse": audit.ToolUseID}
		query = `SELECT id, '', COALESCE(worker, ''), kind, COALESCE(tool, ''), COALESCE(tool_use_id, ''),
       is_error, COALESCE(summary, ''), COALESCE(created, ''), COALESCE(main_seg, 0)
FROM conversation_activities
WHERE conversation_id = {:scope} AND tool_use_id = {:toolUse} AND kind IN ('tool_use', 'tool_result')
ORDER BY rowid LIMIT 3`
	} else if approval.TaskID != nil {
		taskID := strings.TrimSpace(*approval.TaskID)
		var explorationID string
		err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(exploration_id, '') FROM tasks
WHERE id = {:task} AND COALESCE(archived_at, '') = '' AND COALESCE(deleted_at, '') = ''`).
			Bind(dbx.Params{"task": taskID}).Row(&explorationID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInterceptTaskDeleted
		}
		if err != nil {
			return nil, err
		}
		if explorationID == "" {
			return nil, ErrInterceptExecutionUnavailable
		}
		params = dbx.Params{"scope": explorationID, "toolUse": audit.ToolUseID}
		query = `SELECT id, COALESCE(node_id, ''), COALESCE(worker, ''), kind, COALESCE(tool, ''),
       COALESCE(tool_use_id, ''), is_error, COALESCE(summary, ''), COALESCE(created, ''),
       COALESCE(main_seg, 0)
FROM activity
WHERE exploration_id = {:scope} AND tool_use_id = {:toolUse} AND kind IN ('tool_use', 'tool_result')
ORDER BY rowid LIMIT 3`
	} else {
		return nil, ErrInterceptExecutionUnavailable
	}
	rows, err := store.NonconcurrentDB().NewQuery(query).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &InterceptExecution{ConversationID: approval.ConversationID, TaskID: approval.TaskID}
	for rows.Next() {
		activity := Activity{}
		var nodeID, createdAt string
		var isError, mainSeg int
		if err := rows.Scan(&activity.ID, &nodeID, &activity.Worker, &activity.Kind, &activity.Tool,
			&activity.ToolUseID, &isError, &activity.Summary, &createdAt, &mainSeg); err != nil {
			return nil, err
		}
		if nodeID != "" {
			activity.NodeID = &nodeID
		}
		activity.IsError = isError != 0
		activity.CreatedAt = parsePBTime(createdAt)
		activity.MainSeg = intPointerIfNonZero(mainSeg)
		out.Items = append(out.Items, activity)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Items) == 0 {
		return nil, ErrInterceptSessionDeleted
	}
	if len(out.Items) > 2 {
		return nil, ErrInterceptExecutionUnavailable
	}
	call := out.Items[0]
	if call.Kind != "tool_use" || call.Tool != approval.ToolName {
		return nil, ErrInterceptExecutionUnavailable
	}
	if len(out.Items) == 2 {
		result := out.Items[1]
		if result.Kind != "tool_result" || result.Worker != call.Worker ||
			(result.Tool != "" && result.Tool != call.Tool) ||
			!sameOptionalString(call.NodeID, result.NodeID) ||
			!sameMainSegment(call.MainSeg, result.MainSeg) {
			return nil, ErrInterceptExecutionUnavailable
		}
	}
	out.Seq = call.ID
	if approval.ConversationID == nil {
		switch {
		case call.Worker == "mainagent":
			segment := 0
			if call.MainSeg != nil {
				segment = *call.MainSeg
			}
			out.Session = fmt.Sprintf("main:%d", segment)
		case call.Worker == "planner":
			out.Session = "plan"
		case call.NodeID != nil:
			out.Session = "intent:" + *call.NodeID
		default:
			return nil, ErrInterceptExecutionUnavailable
		}
	}
	return out, nil
}

func sameOptionalString(left, right *string) bool {
	return (left == nil && right == nil) || (left != nil && right != nil && *left == *right)
}

func sameMainSegment(left, right *int) bool {
	leftValue, rightValue := 0, 0
	if left != nil {
		leftValue = *left
	}
	if right != nil {
		rightValue = *right
	}
	return leftValue == rightValue
}
