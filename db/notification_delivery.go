package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const MaxNotifyAttempts = 3
const MaxDigestBatchSize = 500

const notificationDeliveryColumns = `d.id, COALESCE(d.event_id, ''), COALESCE(d.channel_id, ''), d.state,
	COALESCE(d.attempts, 0), COALESCE(d.next_attempt_at, ''), COALESCE(d.last_error, ''),
	COALESCE(d.batch_id, 0), COALESCE(d.created, ''), COALESCE(d.sent_at, '')`

const joinedDeliveryQuery = `SELECT ` + notificationDeliveryColumns + `,
       COALESCE(e.snapshot, '{}'), COALESCE(e.kind, ''), COALESCE(e.finding_id, ''),
       c.id, c.name, COALESCE(c.kind, ''), c.enabled, COALESCE(c.config, '{}'), COALESCE(c.mode, ''),
       COALESCE(c.filter, '{}'), c.rate_per_min
FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id
JOIN notification_channels c ON c.id = d.channel_id`

func (store *Store) scanNotificationDelivery(scanner interface{ Scan(...any) error }) (*NotificationDelivery, error) {
	delivery := NotificationDelivery{}
	var nextAttemptAt, createdAt, sentAt, snapshotRaw, channelConfig string
	var batchID int64
	var channelEnabled int
	var channel NotificationChannel
	if err := scanner.Scan(
		&delivery.ID, &delivery.EventID, &delivery.ChannelID, &delivery.State,
		&delivery.Attempts, &nextAttemptAt, &delivery.LastError,
		&batchID, &createdAt, &sentAt,
		&snapshotRaw, &delivery.EventKind, &delivery.FindingID,
		&channel.ID, &channel.Name, &channel.Kind, &channelEnabled, &channelConfig,
		&channel.Mode, &channel.Filter, &channel.RatePerMin,
	); err != nil {
		return nil, err
	}
	delivery.NextAttemptAt = parsePBTime(nextAttemptAt)
	delivery.CreatedAt = parsePBTime(createdAt)
	if strings.TrimSpace(sentAt) != "" {
		parsed := parsePBTime(sentAt)
		delivery.SentAt = &parsed
	}
	if batchID != 0 {
		delivery.BatchID = &batchID
	}
	delivery.Snapshot = json.RawMessage(snapshotRaw)
	openedConfig, err := openJSONSecret(store.currentSecretBox(), channelConfig, notificationConfigAAD)
	if err != nil {
		return nil, fmt.Errorf("notification_channels id=%s config: %w", channel.ID, err)
	}
	channel.Config = json.RawMessage(openedConfig)
	channel.Enabled = new(bool)
	*channel.Enabled = channelEnabled != 0
	delivery.Channel = &channel
	delivery.ChannelName = channel.Name
	delivery.ChannelKind = channel.Kind
	return &delivery, nil
}

func (store *Store) ClaimRealtimeDeliveries(ctx context.Context, channelID string, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	return store.claimDeliveries(ctx, lease, `
SELECT dd.id FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = {:channel} AND dd.state IN ('pending', 'sending')
  AND dd.next_attempt_at <= {:now} AND c.enabled = true AND c.mode = {:mode}
ORDER BY dd.next_attempt_at, dd.rowid
LIMIT {:limit}`,
		dbx.Params{"channel": channelID, "now": pbNow(), "mode": NotifyModeRealtime, "limit": limit}, nil)
}

func (store *Store) DigestBatchDue(ctx context.Context, channelID string, minAge time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var count int
	if err := store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*) FROM notification_deliveries d
JOIN notification_channels c ON c.id = d.channel_id
WHERE d.channel_id = {:channel} AND d.state IN ('pending', 'sending') AND c.enabled = true
  AND d.created <= {:cutoff}`).
		Bind(dbx.Params{"channel": channelID, "cutoff": formatPBTime(time.Now().UTC().Add(-minAge))}).
		Row(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (store *Store) ClaimDigestBatch(ctx context.Context, channelID string, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	if limit > MaxDigestBatchSize {
		limit = MaxDigestBatchSize
	}
	return store.claimDeliveries(ctx, lease, `
SELECT dd.id FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = {:channel} AND dd.state IN ('pending', 'sending')
  AND dd.next_attempt_at <= {:now} AND c.enabled = true
ORDER BY dd.rowid
LIMIT {:limit}`,
		dbx.Params{"channel": channelID, "now": pbNow(), "limit": limit},
		func(txApp core.App, records []*core.Record) error {
			var batchNumber int64
			for _, record := range records {
				if record.GetInt("batch_id") != 0 {
					continue
				}
				if batchNumber == 0 {
					next, err := NextSequence(txApp, "notification_deliveries.batch")
					if err != nil {
						return err
					}
					batchNumber = next
				}
				record.Set("batch_id", batchNumber)
				if err := txApp.Save(record); err != nil {
					return err
				}
			}
			return nil
		})
}

func (store *Store) claimDeliveries(ctx context.Context, lease time.Duration, selectQuery string, params dbx.Params, postClaim func(core.App, []*core.Record) error) ([]*NotificationDelivery, error) {
	var claimed []*NotificationDelivery
	err := store.withTransaction("claim notification deliveries", func(txApp core.App) error {
		claimed = nil
		rows, err := txApp.NonconcurrentDB().NewQuery(selectQuery).Bind(params).Rows()
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		leaseUntil := formatPBTime(time.Now().UTC().Add(lease))
		records := make([]*core.Record, 0, len(ids))
		for _, id := range ids {
			record, err := txApp.FindRecordById("notification_deliveries", id)
			if err != nil {
				return err
			}
			record.Set("state", NotifyStateSending)
			record.Set("attempts", record.GetInt("attempts")+1)
			record.Set("next_attempt_at", leaseUntil)
			if err := txApp.Save(record); err != nil {
				return err
			}
			records = append(records, record)
		}
		if postClaim != nil {
			if err := postClaim(txApp, records); err != nil {
				return err
			}
		}
		loaded, err := store.loadDeliveriesTx(txApp, ids)
		if err != nil {
			return err
		}
		claimed = loaded
		return nil
	})
	return claimed, err
}

func (store *Store) loadDeliveriesTx(txApp core.App, ids []string) ([]*NotificationDelivery, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	params := dbx.Params{}
	placeholders := make([]string, 0, len(ids))
	for index, id := range ids {
		name := fmt.Sprintf("id%d", index)
		params[name] = id
		placeholders = append(placeholders, "{:"+name+"}")
	}
	rows, err := txApp.NonconcurrentDB().NewQuery(
		joinedDeliveryQuery + ` WHERE d.id IN (` + strings.Join(placeholders, ",") + `) ORDER BY d.rowid`,
	).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationDelivery{}
	for rows.Next() {
		delivery, err := store.scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, delivery)
	}
	return out, rows.Err()
}

func (store *Store) updateDeliveries(ctx context.Context, ids []string, update func(*core.Record)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	return store.withTransaction("update notification deliveries", func(txApp core.App) error {
		for _, id := range ids {
			record, err := txApp.FindRecordById("notification_deliveries", id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			update(record)
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) MarkDeliveriesSent(ctx context.Context, ids []string) error {
	now := pbNow()
	return store.updateDeliveries(ctx, ids, func(record *core.Record) {
		record.Set("state", NotifyStateSent)
		record.Set("sent_at", now)
		record.Set("last_error", "")
	})
}

func (store *Store) RescheduleDeliveries(ctx context.Context, ids []string, delay time.Duration, errMsg string) error {
	nextAttempt := formatPBTime(time.Now().UTC().Add(delay))
	truncated := truncateNotifyError(errMsg)
	return store.updateDeliveries(ctx, ids, func(record *core.Record) {
		record.Set("state", NotifyStatePending)
		record.Set("next_attempt_at", nextAttempt)
		record.Set("last_error", truncated)
	})
}

func (store *Store) DeferDeliveries(ctx context.Context, ids []string, reason string) error {
	now := pbNow()
	truncated := truncateNotifyError(reason)
	return store.updateDeliveries(ctx, ids, func(record *core.Record) {
		record.Set("state", NotifyStatePending)
		attempts := record.GetInt("attempts") - 1
		if attempts < 0 {
			attempts = 0
		}
		record.Set("attempts", attempts)
		record.Set("next_attempt_at", now)
		record.Set("last_error", truncated)
	})
}

func (store *Store) FailDeliveries(ctx context.Context, ids []string, errMsg string) error {
	truncated := truncateNotifyError(errMsg)
	return store.updateDeliveries(ctx, ids, func(record *core.Record) {
		record.Set("state", NotifyStateFailed)
		record.Set("last_error", truncated)
	})
}

func (store *Store) RetryNotificationDelivery(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("retry notification delivery", func(txApp core.App) error {
		record, err := txApp.FindRecordById("notification_deliveries", id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("delivery %s does not exist, or its current state does not allow resending", id)
		}
		if err != nil {
			return err
		}
		switch record.GetString("state") {
		case NotifyStatePending, NotifyStateFailed, NotifyStateSkipped:
		default:
			return fmt.Errorf("delivery %s does not exist, or its current state does not allow resending", id)
		}
		record.Set("state", NotifyStatePending)
		record.Set("attempts", 0)
		record.Set("next_attempt_at", pbNow())
		record.Set("last_error", "")
		return txApp.Save(record)
	})
}

func (store *Store) ListNotificationDeliveries(ctx context.Context, filter NotificationDeliveryFilter, page, pageSize int) ([]*NotificationDelivery, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	conditions := []string{"1 = 1"}
	params := dbx.Params{}
	if filter.ChannelID != "" {
		params["channel"] = filter.ChannelID
		conditions = append(conditions, "d.channel_id = {:channel}")
	}
	if filter.State != "" {
		params["state"] = filter.State
		conditions = append(conditions, "d.state = {:state}")
	}
	if filter.EventKind != "" {
		params["eventKind"] = filter.EventKind
		conditions = append(conditions, "e.kind = {:eventKind}")
	}
	where := " WHERE " + strings.Join(conditions, " AND ")
	var total int
	if err := store.NonconcurrentDB().NewQuery(`
SELECT COUNT(*) FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id` + where).Bind(params).Row(&total); err != nil {
		return nil, 0, err
	}
	params["limit"] = pageSize
	params["offset"] = (page - 1) * pageSize
	rows, err := store.NonconcurrentDB().NewQuery(
		joinedDeliveryQuery + where + ` ORDER BY d.rowid DESC LIMIT {:limit} OFFSET {:offset}`,
	).Bind(params).Rows()
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*NotificationDelivery{}
	for rows.Next() {
		delivery, err := store.scanNotificationDelivery(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, delivery)
	}
	return out, total, rows.Err()
}

func truncateNotifyError(msg string) string {
	const maxLength = 500
	if len(msg) <= maxLength {
		return msg
	}
	cut := maxLength
	for cut > 0 && msg[cut]&0xC0 == 0x80 {
		cut--
	}
	return msg[:cut] + "…"
}
