package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const chatBridgeBotTokenAAD = "chat_bridges.bot_token_enc"

// The pgx stdlib driver has no database/sql Scan target for text[], so arrays
// cross the boundary as JSON text and are parsed with encoding/json.
const chatBridgeColumns = `id, kind, name, enabled, bot_token_enc,
COALESCE(array_to_json(allowed_chat_ids), '[]')::text,
COALESCE(array_to_json(allowed_user_ids), '[]')::text,
share_text, config_version, created_at, updated_at`

// ChatBridge is one persisted Telegram chat bridge. BotToken is sealed with
// AES-256-GCM at rest and decrypted only when read from the database.
type ChatBridge struct {
	ID             int64     `json:"id"`
	Kind           string    `json:"kind"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	BotToken       string    `json:"-"`
	AllowedChatIDs []string  `json:"allowed_chat_ids"`
	AllowedUserIDs []string  `json:"allowed_user_ids"`
	ShareText      bool      `json:"share_text"`
	ConfigVersion  int64     `json:"config_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ChatBridgeApproval stores only the SHA-256 hash of an approval button nonce.
type ChatBridgeApproval struct {
	ID            int64      `json:"id"`
	BridgeID      int64      `json:"bridge_id"`
	ApprovalID    int64      `json:"approval_id"`
	NonceSHA256   string     `json:"nonce_sha256"`
	ConfigVersion int64      `json:"config_version"`
	ExpiresAt     time.Time  `json:"expires_at"`
	ConsumedAt    *time.Time `json:"consumed_at,omitempty"`
}

func (d *DB) scanChatBridge(row interface{ Scan(...any) error }) (*ChatBridge, error) {
	var bridge ChatBridge
	var sealedToken string
	var chatIDsJSON string
	var userIDsJSON string
	if err := row.Scan(
		&bridge.ID,
		&bridge.Kind,
		&bridge.Name,
		&bridge.Enabled,
		&sealedToken,
		&chatIDsJSON,
		&userIDsJSON,
		&bridge.ShareText,
		&bridge.ConfigVersion,
		&bridge.CreatedAt,
		&bridge.UpdatedAt,
	); err != nil {
		return nil, err
	}
	token, err := d.openText(sealedToken, chatBridgeBotTokenAAD)
	if err != nil {
		return nil, fmt.Errorf("decrypt chat_bridge %d bot token: %w", bridge.ID, err)
	}
	bridge.BotToken = token
	if err := json.Unmarshal([]byte(chatIDsJSON), &bridge.AllowedChatIDs); err != nil {
		return nil, fmt.Errorf("decode chat_bridge %d allowed_chat_ids: %w", bridge.ID, err)
	}
	if err := json.Unmarshal([]byte(userIDsJSON), &bridge.AllowedUserIDs); err != nil {
		return nil, fmt.Errorf("decode chat_bridge %d allowed_user_ids: %w", bridge.ID, err)
	}
	if bridge.AllowedChatIDs == nil {
		bridge.AllowedChatIDs = []string{}
	}
	if bridge.AllowedUserIDs == nil {
		bridge.AllowedUserIDs = []string{}
	}
	return &bridge, nil
}

func encodeChatBridgeIDs(ids []string) string {
	if len(ids) == 0 {
		return "{}"
	}
	parts := make([]string, len(ids))
	for index, id := range ids {
		escaped := strings.ReplaceAll(id, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		parts[index] = `"` + escaped + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func (d *DB) ListChatBridges(ctx context.Context) ([]ChatBridge, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+chatBridgeColumns+` FROM chat_bridges ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bridges := []ChatBridge{}
	for rows.Next() {
		bridge, err := d.scanChatBridge(rows)
		if err != nil {
			return nil, err
		}
		bridges = append(bridges, *bridge)
	}
	return bridges, rows.Err()
}

func (d *DB) GetChatBridge(ctx context.Context, id int64) (*ChatBridge, error) {
	bridge, err := d.scanChatBridge(d.QueryRowContext(ctx, `SELECT `+chatBridgeColumns+` FROM chat_bridges WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return bridge, err
}

func (d *DB) CreateChatBridge(ctx context.Context, bridge ChatBridge) (*ChatBridge, error) {
	sealedToken, err := d.sealText(bridge.BotToken, chatBridgeBotTokenAAD)
	if err != nil {
		return nil, fmt.Errorf("seal chat bridge bot token: %w", err)
	}
	if bridge.AllowedChatIDs == nil {
		bridge.AllowedChatIDs = []string{}
	}
	if bridge.AllowedUserIDs == nil {
		bridge.AllowedUserIDs = []string{}
	}
	var id int64
	err = d.QueryRowContext(ctx, `
INSERT INTO chat_bridges(kind, name, enabled, bot_token_enc, allowed_chat_ids, allowed_user_ids, share_text)
VALUES ($1, $2, $3, $4, $5::text[], $6::text[], $7)
RETURNING id`,
		bridge.Kind, bridge.Name, bridge.Enabled, sealedToken,
		encodeChatBridgeIDs(bridge.AllowedChatIDs), encodeChatBridgeIDs(bridge.AllowedUserIDs), bridge.ShareText,
	).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.GetChatBridge(ctx, id)
}

// UpdateChatBridge saves every editable field and always increments
// config_version so already-queued approval buttons are invalidated.
func (d *DB) UpdateChatBridge(ctx context.Context, bridge ChatBridge) (*ChatBridge, error) {
	sealedToken, err := d.sealText(bridge.BotToken, chatBridgeBotTokenAAD)
	if err != nil {
		return nil, fmt.Errorf("seal chat bridge bot token: %w", err)
	}
	if bridge.AllowedChatIDs == nil {
		bridge.AllowedChatIDs = []string{}
	}
	if bridge.AllowedUserIDs == nil {
		bridge.AllowedUserIDs = []string{}
	}
	var id int64
	err = d.QueryRowContext(ctx, `
UPDATE chat_bridges
SET kind = $2,
    name = $3,
    enabled = $4,
    bot_token_enc = $5,
    allowed_chat_ids = $6::text[],
    allowed_user_ids = $7::text[],
    share_text = $8,
    config_version = config_version + 1
WHERE id = $1
RETURNING id`,
		bridge.ID, bridge.Kind, bridge.Name, bridge.Enabled, sealedToken,
		encodeChatBridgeIDs(bridge.AllowedChatIDs), encodeChatBridgeIDs(bridge.AllowedUserIDs), bridge.ShareText,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d.GetChatBridge(ctx, bridge.ID)
}

func (d *DB) DeleteChatBridge(ctx context.Context, id int64) (bool, error) {
	result, err := d.ExecContext(ctx, `DELETE FROM chat_bridges WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	affected, err := result.RowsAffected()
	return affected > 0, err
}

func (d *DB) CreateChatBridgeApproval(ctx context.Context, approval ChatBridgeApproval) (*ChatBridgeApproval, error) {
	row := d.QueryRowContext(ctx, `
INSERT INTO chat_bridge_approvals(bridge_id, approval_id, nonce_sha256, config_version, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, bridge_id, approval_id, nonce_sha256, config_version, expires_at, consumed_at`,
		approval.BridgeID, approval.ApprovalID, approval.NonceSHA256, approval.ConfigVersion, approval.ExpiresAt)
	var saved ChatBridgeApproval
	if err := row.Scan(
		&saved.ID,
		&saved.BridgeID,
		&saved.ApprovalID,
		&saved.NonceSHA256,
		&saved.ConfigVersion,
		&saved.ExpiresAt,
		&saved.ConsumedAt,
	); err != nil {
		return nil, err
	}
	return &saved, nil
}

// ConsumeChatBridgeApproval atomically settles one queued button. The bridge
// id keeps group chats inside their own bridge, config_version revokes buttons
// after any config edit, and consumed_at makes a second tap a no-op.
func (d *DB) ConsumeChatBridgeApproval(ctx context.Context, bridgeID int64, nonceSHA256 string, configVersion int64) (int64, bool, error) {
	var approvalID int64
	err := d.QueryRowContext(ctx, `
UPDATE chat_bridge_approvals
SET consumed_at = now()
WHERE bridge_id = $1
  AND nonce_sha256 = $2
  AND consumed_at IS NULL
  AND config_version = $3
  AND expires_at > now()
RETURNING approval_id`, bridgeID, nonceSHA256, configVersion).Scan(&approvalID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return approvalID, true, nil
}

func (d *DB) HasChatBridgeApproval(ctx context.Context, bridgeID int64, approvalID int64) (bool, error) {
	var exists bool
	err := d.QueryRowContext(ctx, `
SELECT EXISTS(
    SELECT 1 FROM chat_bridge_approvals WHERE bridge_id = $1 AND approval_id = $2
)`, bridgeID, approvalID).Scan(&exists)
	return exists, err
}
