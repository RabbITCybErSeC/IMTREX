package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const conversationColumns = `id, COALESCE(agent_key, ''), COALESCE(title, ''), COALESCE(llm_profile_id, ''),
	COALESCE(pinned_at, ''), COALESCE(created, ''), COALESCE(updated, '')`

func scanConversation(row interface{ Scan(...any) error }) (Conversation, error) {
	conversation := Conversation{}
	var profileID, pinnedAt, created, updated string
	if err := row.Scan(&conversation.ID, &conversation.AgentKey, &conversation.Title, &profileID,
		&pinnedAt, &created, &updated); err != nil {
		return conversation, err
	}
	if profileID != "" {
		conversation.LLMProfileID = &profileID
	}
	if pinnedAt != "" {
		parsed := parsePBTime(pinnedAt)
		conversation.Pinned = true
		conversation.PinnedAt = &parsed
	}
	conversation.CreatedAt = parsePBTime(created)
	conversation.UpdatedAt = parsePBTime(updated)
	return conversation, nil
}

func (store *Store) ConversationTokenSummaries() ([]ConvTokenSummary, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(c.llm_profile_id, ''), COALESCE(c.created, ''),
       COALESCE(SUM(COALESCE(ca.input_tokens, 0)), 0), COALESCE(SUM(COALESCE(ca.output_tokens, 0)), 0),
       COALESCE(SUM(COALESCE(ca.cache_read_tokens, 0)), 0), COALESCE(SUM(COALESCE(ca.cache_write_tokens, 0)), 0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConvTokenSummary{}
	for rows.Next() {
		summary := ConvTokenSummary{}
		var profileID string
		if err := rows.Scan(&profileID, &summary.CreatedAt, &summary.InputTokens, &summary.OutputTokens,
			&summary.CacheReadTokens, &summary.CacheWriteTokens); err != nil {
			return nil, err
		}
		if profileID != "" {
			summary.LLMProfileID = &profileID
		}
		out = append(out, summary)
	}
	return out, rows.Err()
}

func (store *Store) CreateConversation(agentKey, title string, llmProfileID *string) (*Conversation, error) {
	var savedID string
	err := store.withTransaction("create conversation", func(txApp core.App) error {
		if llmProfileID != nil {
			if _, err := txApp.FindRecordById("llm_profiles", *llmProfileID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrLLMProfileNotFound
				}
				return err
			}
		}
		fields := map[string]any{"agent_key": agentKey, "title": title}
		if llmProfileID != nil {
			fields["llm_profile_id"] = *llmProfileID
		}
		record, err := createRecord(txApp, "conversations", fields)
		if err != nil {
			return err
		}
		savedID = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.GetConversation(savedID)
}

func (store *Store) UpdateConversationProfile(id string, llmProfileID *string) error {
	return store.withTransaction("update conversation profile", func(txApp core.App) error {
		record, err := txApp.FindRecordById("conversations", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		value := ""
		if llmProfileID != nil {
			if _, err := txApp.FindRecordById("llm_profiles", *llmProfileID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrLLMProfileNotFound
				}
				return err
			}
			value = *llmProfileID
		}
		record.Set("llm_profile_id", value)
		return txApp.Save(record)
	})
}

func (store *Store) ListConversations() ([]*Conversation, error) {
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + conversationColumns + ` FROM conversations
ORDER BY (COALESCE(pinned_at, '') != '') DESC, pinned_at DESC, updated DESC, rowid DESC`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Conversation{}
	for rows.Next() {
		conversation, err := scanConversation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &conversation)
	}
	return out, rows.Err()
}

func (store *Store) GetConversation(id string) (*Conversation, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + conversationColumns + ` FROM conversations WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, nil
	}
	conversation, err := scanConversation(rows)
	if err != nil {
		return nil, err
	}
	return &conversation, nil
}

func (store *Store) UpdateConversation(id string, patch ConversationPatch) (*Conversation, error) {
	err := store.withTransaction("update conversation", func(txApp core.App) error {
		record, err := txApp.FindRecordById("conversations", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if patch.Title != nil {
			record.Set("title", *patch.Title)
		}
		if patch.Pinned != nil {
			if *patch.Pinned {
				if strings.TrimSpace(record.GetString("pinned_at")) == "" {
					record.Set("pinned_at", pbNow())
				}
			} else {
				record.Set("pinned_at", "")
			}
		}
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.GetConversation(id)
}

func (store *Store) RenameConversation(id string, title string) error {
	_, err := store.UpdateConversation(id, ConversationPatch{Title: &title})
	return err
}

func (store *Store) TouchConversation(id string) error {
	return store.withTransaction("touch conversation", func(txApp core.App) error {
		record, err := txApp.FindRecordById("conversations", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		record.Set("updated", pbNow())
		return txApp.Save(record)
	})
}

func (store *Store) DeleteConversation(id string) error {
	return store.withTransaction("delete conversation", func(txApp core.App) error {
		record, err := txApp.FindRecordById("conversations", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func (store *Store) DeleteConversations(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return []string{}, nil
	}
	deleted := []string{}
	err := store.withTransaction("delete conversations", func(txApp core.App) error {
		for _, id := range ids {
			record, err := txApp.FindRecordById("conversations", id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if err := txApp.Delete(record); err != nil {
				return err
			}
			deleted = append(deleted, id)
		}
		return nil
	})
	return deleted, err
}

func cleanUTF8(value string) string {
	if utf8.ValidString(value) {
		return value
	}
	return strings.ToValidUTF8(value, "?")
}

func (store *Store) AppendConvActivity(convID string, activity Activity) (string, error) {
	fields := map[string]any{
		"conversation_id":    convID,
		"worker":             cleanUTF8(activity.Worker),
		"kind":               cleanUTF8(activity.Kind),
		"tool":               cleanUTF8(activity.Tool),
		"tool_use_id":        cleanUTF8(activity.ToolUseID),
		"is_error":           activity.IsError,
		"summary":            cleanUTF8(activity.Summary),
		"detail":             cleanUTF8(activity.Detail),
		"input_tokens":       0,
		"output_tokens":      0,
		"cache_read_tokens":  0,
		"cache_write_tokens": 0,
	}
	if activity.InputTokens != nil {
		fields["input_tokens"] = *activity.InputTokens
	}
	if activity.OutputTokens != nil {
		fields["output_tokens"] = *activity.OutputTokens
	}
	if activity.CacheReadTokens != nil {
		fields["cache_read_tokens"] = *activity.CacheReadTokens
	}
	if activity.CacheWriteTokens != nil {
		fields["cache_write_tokens"] = *activity.CacheWriteTokens
	}
	var id string
	err := store.withTransaction("append conversation activity", func(txApp core.App) error {
		record, err := createRecord(txApp, "conversation_activities", fields)
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

const conversationActivityColumns = `id, seq, COALESCE(worker, ''), COALESCE(kind, ''), COALESCE(tool, ''),
	COALESCE(tool_use_id, ''), is_error, COALESCE(summary, ''), COALESCE(created, ''),
	input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`

func scanConversationActivity(row interface{ Scan(...any) error }) (Activity, error) {
	activity := Activity{}
	var createdAt string
	var isError, input, output, read, write int
	if err := row.Scan(&activity.ID, &activity.Seq, &activity.Worker, &activity.Kind, &activity.Tool,
		&activity.ToolUseID, &isError, &activity.Summary, &createdAt, &input, &output, &read, &write); err != nil {
		return activity, err
	}
	activity.IsError = isError != 0
	activity.CreatedAt = parsePBTime(createdAt)
	activity.InputTokens = intPointerIfNonZero(input)
	activity.OutputTokens = intPointerIfNonZero(output)
	activity.CacheReadTokens = intPointerIfNonZero(read)
	activity.CacheWriteTokens = intPointerIfNonZero(write)
	return activity, nil
}

func (store *Store) ConvActivityList(convID string, sinceSeq int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + conversationActivityColumns + `
FROM conversation_activities
WHERE conversation_id = {:conv} AND seq > {:since}
ORDER BY seq LIMIT {:limit}`).
		Bind(dbx.Params{"conv": convID, "since": sinceSeq, "limit": limit}).Rows()
	if err != nil {
		return nil, sinceSeq, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceSeq
	for rows.Next() {
		activity, err := scanConversationActivity(rows)
		if err != nil {
			return nil, sinceSeq, err
		}
		if activity.Seq > cursor {
			cursor = activity.Seq
		}
		out = append(out, activity)
	}
	return out, cursor, rows.Err()
}

func (store *Store) ConvActivityPage(convID string, beforeSeq int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	params := dbx.Params{"conv": convID, "limit": limit + 1}
	condition := ""
	if beforeSeq > 0 {
		condition = ` AND seq < {:before}`
		params["before"] = beforeSeq
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT ` + conversationActivityColumns + `
FROM conversation_activities
WHERE conversation_id = {:conv}` + condition + `
ORDER BY seq DESC LIMIT {:limit}`).Bind(params).Rows()
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	descending := []Activity{}
	for rows.Next() {
		activity, err := scanConversationActivity(rows)
		if err != nil {
			return nil, false, err
		}
		descending = append(descending, activity)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(descending) > limit
	if hasMore {
		descending = descending[:limit]
	}
	out := make([]Activity, len(descending))
	for index, activity := range descending {
		out[len(descending)-1-index] = activity
	}
	return out, hasMore, nil
}

func (store *Store) ConvActivityDetail(convID string, seq int64) (string, error) {
	var detail sql.NullString
	err := store.NonconcurrentDB().NewQuery(`
SELECT detail FROM conversation_activities
WHERE conversation_id = {:conv} AND seq = {:seq}`).
		Bind(dbx.Params{"conv": convID, "seq": seq}).Row(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return detail.String, err
}

var _ = json.RawMessage("")
