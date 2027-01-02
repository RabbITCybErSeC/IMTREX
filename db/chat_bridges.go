package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const chatBridgeColumns = `id, COALESCE(kind, ''), COALESCE(name, ''), enabled, COALESCE(bot_token_enc, ''),
	COALESCE(allowed_chat_ids, '[]'), COALESCE(allowed_user_ids, '[]'), share_text,
	config_version, COALESCE(created, ''), COALESCE(updated, '')`

func (store *Store) scanChatBridge(row interface{ Scan(...any) error }) (*ChatBridge, error) {
	bridge := ChatBridge{}
	var sealedToken, chatIDsJSON, userIDsJSON, created, updated string
	var enabled, shareText int
	if err := row.Scan(&bridge.ID, &bridge.Kind, &bridge.Name, &enabled, &sealedToken,
		&chatIDsJSON, &userIDsJSON, &shareText, &bridge.ConfigVersion, &created, &updated); err != nil {
		return nil, err
	}
	bridge.Enabled = enabled != 0
	bridge.ShareText = shareText != 0
	token, err := store.openText(sealedToken, chatBridgeBotTokenAAD)
	if err != nil {
		return nil, fmt.Errorf("decrypt chat_bridge %s bot token: %w", bridge.ID, err)
	}
	bridge.BotToken = token
	if err := json.Unmarshal([]byte(chatIDsJSON), &bridge.AllowedChatIDs); err != nil {
		return nil, fmt.Errorf("decode chat_bridge %s allowed_chat_ids: %w", bridge.ID, err)
	}
	if err := json.Unmarshal([]byte(userIDsJSON), &bridge.AllowedUserIDs); err != nil {
		return nil, fmt.Errorf("decode chat_bridge %s allowed_user_ids: %w", bridge.ID, err)
	}
	if bridge.AllowedChatIDs == nil {
		bridge.AllowedChatIDs = []string{}
	}
	if bridge.AllowedUserIDs == nil {
		bridge.AllowedUserIDs = []string{}
	}
	bridge.CreatedAt = parsePBTime(created)
	bridge.UpdatedAt = parsePBTime(updated)
	return &bridge, nil
}

func (store *Store) ListChatBridges(ctx context.Context) ([]ChatBridge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + chatBridgeColumns + ` FROM chat_bridges ORDER BY rowid`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bridges := []ChatBridge{}
	for rows.Next() {
		bridge, err := store.scanChatBridge(rows)
		if err != nil {
			return nil, err
		}
		bridges = append(bridges, *bridge)
	}
	return bridges, rows.Err()
}

func (store *Store) GetChatBridge(ctx context.Context, id string) (*ChatBridge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + chatBridgeColumns + ` FROM chat_bridges WHERE id = {:id}`,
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
	return store.scanChatBridge(rows)
}

func (store *Store) CreateChatBridge(ctx context.Context, bridge ChatBridge) (*ChatBridge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if bridge.AllowedChatIDs == nil {
		bridge.AllowedChatIDs = []string{}
	}
	if bridge.AllowedUserIDs == nil {
		bridge.AllowedUserIDs = []string{}
	}
	chatIDs, err := json.Marshal(bridge.AllowedChatIDs)
	if err != nil {
		return nil, err
	}
	userIDs, err := json.Marshal(bridge.AllowedUserIDs)
	if err != nil {
		return nil, err
	}
	var id string
	err = store.withTransaction("create chat bridge", func(txApp core.App) error {
		record, err := createRecord(txApp, "chat_bridges", map[string]any{
			"kind": bridge.Kind, "name": bridge.Name, "enabled": bridge.Enabled,
			"bot_token_enc": bridge.BotToken, "allowed_chat_ids": string(chatIDs),
			"allowed_user_ids": string(userIDs), "share_text": bridge.ShareText,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("seal chat bridge bot token: %w", err)
	}
	return store.GetChatBridge(ctx, id)
}

func (store *Store) UpdateChatBridge(ctx context.Context, bridge ChatBridge) (*ChatBridge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if bridge.AllowedChatIDs == nil {
		bridge.AllowedChatIDs = []string{}
	}
	if bridge.AllowedUserIDs == nil {
		bridge.AllowedUserIDs = []string{}
	}
	chatIDs, err := json.Marshal(bridge.AllowedChatIDs)
	if err != nil {
		return nil, err
	}
	userIDs, err := json.Marshal(bridge.AllowedUserIDs)
	if err != nil {
		return nil, err
	}
	found := false
	err = store.withTransaction("update chat bridge", func(txApp core.App) error {
		record, err := txApp.FindRecordById("chat_bridges", bridge.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		record.Set("kind", bridge.Kind)
		record.Set("name", bridge.Name)
		record.Set("enabled", bridge.Enabled)
		record.Set("bot_token_enc", bridge.BotToken)
		record.Set("allowed_chat_ids", string(chatIDs))
		record.Set("allowed_user_ids", string(userIDs))
		record.Set("share_text", bridge.ShareText)
		record.Set("config_version", record.GetInt("config_version")+1)
		return txApp.Save(record)
	})
	if err != nil {
		return nil, fmt.Errorf("seal chat bridge bot token: %w", err)
	}
	if !found {
		return nil, nil
	}
	return store.GetChatBridge(ctx, bridge.ID)
}

func (store *Store) DeleteChatBridge(ctx context.Context, id string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	deleted := false
	err := store.withTransaction("delete chat bridge", func(txApp core.App) error {
		record, err := txApp.FindRecordById("chat_bridges", id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := txApp.Delete(record); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	return deleted, err
}

func (store *Store) CreateChatBridgeApproval(ctx context.Context, approval ChatBridgeApproval) (*ChatBridgeApproval, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	saved := &ChatBridgeApproval{
		BridgeID: approval.BridgeID, ApprovalID: approval.ApprovalID,
		NonceSHA256: approval.NonceSHA256, ConfigVersion: approval.ConfigVersion,
		ExpiresAt: approval.ExpiresAt,
	}
	err := store.withTransaction("create chat bridge approval", func(txApp core.App) error {
		record, err := createRecord(txApp, "chat_bridge_approvals", map[string]any{
			"bridge_id": approval.BridgeID, "approval_id": approval.ApprovalID,
			"nonce_sha256": approval.NonceSHA256, "config_version": approval.ConfigVersion,
			"expires_at": formatPBTime(approval.ExpiresAt),
		})
		if err != nil {
			return err
		}
		saved.ID = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return saved, nil
}

func (store *Store) ConsumeChatBridgeApproval(ctx context.Context, bridgeID string, nonceSHA256 string, configVersion int64) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	var approvalID string
	consumed := false
	err := store.withTransaction("consume chat bridge approval", func(txApp core.App) error {
		consumed = false
		record, err := findByFilter(txApp, "chat_bridge_approvals",
			"bridge_id = {:bridge} && nonce_sha256 = {:nonce} && consumed_at = '' && config_version = {:version} && expires_at > {:now}",
			dbx.Params{"bridge": bridgeID, "nonce": nonceSHA256, "version": configVersion, "now": pbNow()})
		if err != nil || record == nil {
			return err
		}
		storedVersion := record.GetString("approval_id")
		record.Set("consumed_at", pbNow())
		if err := txApp.Save(record); err != nil {
			return err
		}
		approvalID = storedVersion
		consumed = true
		return nil
	})
	if err != nil || !consumed {
		return "", false, err
	}
	return approvalID, true, nil
}

func (store *Store) HasChatBridgeApproval(ctx context.Context, bridgeID string, approvalID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var exists int
	err := store.NonconcurrentDB().NewQuery(`
SELECT EXISTS(SELECT 1 FROM chat_bridge_approvals WHERE bridge_id = {:bridge} AND approval_id = {:approval})`,
	).Bind(dbx.Params{"bridge": bridgeID, "approval": approvalID}).Row(&exists)
	return exists != 0, err
}

var _ = strings.TrimSpace
