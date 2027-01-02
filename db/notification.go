package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"github.com/RabbITCybErSeC/IMTREX/notify"
)

var ErrNotificationChannelNotFound = errors.New("notification channel not found")

const (
	NotifyStatePending = "pending"
	NotifyStateSending = "sending"
	NotifyStateSent    = "sent"
	NotifyStateFailed  = "failed"
	NotifyStateSkipped = "skipped"
)

const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

func ValidNotifyMode(mode string) bool {
	return mode == NotifyModeRealtime || mode == NotifyModeDigest
}

func (channel *NotificationChannel) IsEnabled() bool {
	return channel.Enabled == nil || *channel.Enabled
}

func (store *Store) syncNotifyRenderLimits() {
	summary := notify.DefaultSummaryMaxRunes
	if raw, ok, err := store.GetSetting(notify.SettingNotifySummaryMaxRunes); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n >= 0 && n <= notify.SummaryMaxRunesLimit {
			summary = n
		}
	}
	assets := notify.DefaultAssetsMaxShown
	if raw, ok, err := store.GetSetting(notify.SettingNotifyAssetsMaxShown); err == nil && ok {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n >= 0 && n <= notify.AssetsMaxShownLimit {
			assets = n
		}
	}
	notify.SetRenderLimits(summary, assets)
}

const notificationChannelColumns = `id, name, COALESCE(kind, ''), enabled, COALESCE(config, '{}'),
	COALESCE(mode, ''), COALESCE(filter, '{}'), rate_per_min, COALESCE(created, ''), COALESCE(updated, '')`

func (store *Store) scanNotificationChannel(scanner interface{ Scan(...any) error }) (*NotificationChannel, error) {
	channel := NotificationChannel{}
	var enabled int
	var configRaw, created, updated string
	if err := scanner.Scan(&channel.ID, &channel.Name, &channel.Kind, &enabled, &configRaw,
		&channel.Mode, &channel.Filter, &channel.RatePerMin, &created, &updated); err != nil {
		return nil, err
	}
	opened, err := openJSONSecret(store.currentSecretBox(), configRaw, notificationConfigAAD)
	if err != nil {
		return nil, fmt.Errorf("notification_channels id=%s config: %w", channel.ID, err)
	}
	channel.Config = json.RawMessage(opened)
	channel.Enabled = new(bool)
	*channel.Enabled = enabled != 0
	channel.CreatedAt = parsePBTime(created)
	channel.UpdatedAt = parsePBTime(updated)
	return &channel, nil
}

func (store *Store) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store.syncNotifyRenderLimits()
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + notificationChannelColumns + ` FROM notification_channels ORDER BY enabled DESC, rowid`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := []*NotificationChannel{}
	for rows.Next() {
		channel, err := store.scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		channels = append(channels, channel)
	}
	return channels, rows.Err()
}

func (store *Store) NotificationChannelByID(ctx context.Context, id string) (*NotificationChannel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store.syncNotifyRenderLimits()
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + notificationChannelColumns + ` FROM notification_channels WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		return nil, ErrNotificationChannelNotFound
	}
	return store.scanNotificationChannel(rows)
}

func (store *Store) SaveNotificationChannel(ctx context.Context, channel *NotificationChannel) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if channel == nil {
		return "", errors.New("notification channel is required")
	}
	if channel.Mode == "" {
		channel.Mode = NotifyModeRealtime
	}
	if channel.RatePerMin < 0 {
		return "", errors.New("the rate limit must not be negative")
	}
	if channel.Config == nil {
		channel.Config = json.RawMessage(`{}`)
	}
	if channel.Filter == nil {
		channel.Filter = json.RawMessage(`{}`)
	}
	enabled := channel.IsEnabled()
	var savedID string
	err := store.withTransaction("save notification channel", func(txApp core.App) error {
		var record *core.Record
		if channel.ID != "" {
			existing, err := txApp.FindRecordById("notification_channels", channel.ID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotificationChannelNotFound
			}
			if err != nil {
				return err
			}
			record = existing
		} else {
			collection, err := txApp.FindCollectionByNameOrId("notification_channels")
			if err != nil {
				return err
			}
			record = core.NewRecord(collection)
		}
		record.Set("name", channel.Name)
		record.Set("kind", channel.Kind)
		record.Set("enabled", enabled)
		record.Set("config", string(channel.Config))
		record.Set("mode", channel.Mode)
		record.Set("filter", string(channel.Filter))
		record.Set("rate_per_min", channel.RatePerMin)
		if err := txApp.Save(record); err != nil {
			return err
		}
		savedID = record.Id
		return nil
	})
	if err != nil {
		return "", err
	}
	return savedID, nil
}

func (store *Store) SetNotificationChannelEnabled(ctx context.Context, id string, enabled bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("set notification channel enabled", func(txApp core.App) error {
		record, err := txApp.FindRecordById("notification_channels", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotificationChannelNotFound
		}
		if err != nil {
			return err
		}
		record.Set("enabled", enabled)
		if err := txApp.Save(record); err != nil {
			return err
		}
		if enabled {
			return nil
		}
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id FROM notification_deliveries
WHERE channel_id = {:channel} AND state IN ('pending', 'sending')`).
			Bind(dbx.Params{"channel": id}).Rows()
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var deliveryID string
			if err := rows.Scan(&deliveryID); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, deliveryID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, deliveryID := range ids {
			delivery, err := txApp.FindRecordById("notification_deliveries", deliveryID)
			if err != nil {
				return err
			}
			delivery.Set("state", NotifyStateSkipped)
			delivery.Set("last_error", "the channel was disabled")
			if err := txApp.Save(delivery); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) DeleteNotificationChannel(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("delete notification channel", func(txApp core.App) error {
		record, err := txApp.FindRecordById("notification_channels", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotificationChannelNotFound
		}
		if err != nil {
			return err
		}
		return txApp.Delete(record)
	})
}

func recordNotificationEvent(txApp core.App, kind, findingID string, snapshot notify.Snapshot) bool {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		log.Printf("[notify] failed to serialize the notification event finding=%s: %v", findingID, err)
		return false
	}
	if _, err := createRecord(txApp, "notification_events", map[string]any{
		"kind": kind, "finding_id": findingID, "snapshot": string(raw), "fanned_out": false,
	}); err != nil {
		log.Printf("[notify] failed to write the notification event finding=%s (the finding record is unaffected): %v", findingID, err)
		return false
	}
	return true
}

func (store *Store) AddNotificationEvent(ctx context.Context, kind, findingID string, snapshot notify.Snapshot) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return "", fmt.Errorf("failed to serialize the notification event snapshot: %w", err)
	}
	var id string
	err = store.withTransaction("add notification event", func(txApp core.App) error {
		record, err := createRecord(txApp, "notification_events", map[string]any{
			"kind": kind, "finding_id": findingID, "snapshot": string(raw), "fanned_out": false,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	return id, err
}

func (store *Store) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if limit <= 0 {
		limit = 200
	}
	err = store.withTransaction("fan out notification events", func(txApp core.App) error {
		eventCount, deliveryCount = 0, 0
		channels, err := store.listEnabledNotificationChannelsTx(txApp)
		if err != nil {
			return err
		}
		rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id, COALESCE(kind, ''), COALESCE(finding_id, ''), COALESCE(snapshot, '{}')
FROM notification_events
WHERE fanned_out = false
ORDER BY rowid LIMIT {:limit}`).Bind(dbx.Params{"limit": limit}).Rows()
		if err != nil {
			return err
		}
		type eventRow struct {
			id        string
			kind      string
			findingID string
			snapshot  json.RawMessage
		}
		var events []eventRow
		for rows.Next() {
			event := eventRow{}
			var snapshotRaw string
			if err := rows.Scan(&event.id, &event.kind, &event.findingID, &snapshotRaw); err != nil {
				rows.Close()
				return err
			}
			event.snapshot = json.RawMessage(snapshotRaw)
			events = append(events, event)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(events) == 0 {
			return nil
		}
		for _, event := range events {
			var snapshot notify.Snapshot
			_ = json.Unmarshal(event.snapshot, &snapshot)
			snapshot.Kind = event.kind
			for _, channel := range channels {
				if !notify.Match(notify.ParseFilter(channel.Filter), snapshot) {
					continue
				}
				if _, err := createRecord(txApp, "notification_deliveries", map[string]any{
					"event_id": event.id, "channel_id": channel.ID, "state": NotifyStatePending,
					"attempts": 0, "next_attempt_at": pbNow(), "last_error": "", "batch_id": 0,
				}); err != nil {
					return err
				}
				deliveryCount++
			}
			eventRecord, err := txApp.FindRecordById("notification_events", event.id)
			if err != nil {
				return err
			}
			eventRecord.Set("fanned_out", true)
			if err := txApp.Save(eventRecord); err != nil {
				return err
			}
			eventCount++
		}
		return nil
	})
	return eventCount, deliveryCount, err
}

func (store *Store) listEnabledNotificationChannelsTx(txApp core.App) ([]*NotificationChannel, error) {
	rows, err := txApp.NonconcurrentDB().NewQuery(`
SELECT id, name, COALESCE(kind, ''), COALESCE(config, '{}'), COALESCE(mode, ''),
       COALESCE(filter, '{}'), rate_per_min
FROM notification_channels WHERE enabled = true ORDER BY rowid`).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := []*NotificationChannel{}
	for rows.Next() {
		channel := NotificationChannel{}
		var configRaw string
		if err := rows.Scan(&channel.ID, &channel.Name, &channel.Kind, &configRaw,
			&channel.Mode, &channel.Filter, &channel.RatePerMin); err != nil {
			return nil, err
		}
		opened, err := openJSONSecret(store.currentSecretBox(), configRaw, notificationConfigAAD)
		if err != nil {
			return nil, fmt.Errorf("notification_channels id=%s config: %w", channel.ID, err)
		}
		channel.Config = json.RawMessage(opened)
		channels = append(channels, &channel)
	}
	return channels, rows.Err()
}

func (store *Store) NotificationAssetNames(ctx context.Context, ids []string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT id, type, COALESCE(domain, ''), COALESCE(ip, ''), COALESCE(url, ''),
       COALESCE(app_name, ''), COALESCE(bundle_id, '')
FROM assets WHERE id IN (` + strings.Join(placeholders, ",") + `)`).Bind(params).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[string]string{}
	for rows.Next() {
		var id, assetType, domain, ip, url, appName, bundleID string
		if err := rows.Scan(&id, &assetType, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(assetType, domain, ip, url, appName, bundleID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(values ...string) string {
		for _, value := range values {
			if strings.TrimSpace(value) != "" {
				return value
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

func (store *Store) SetFindingStatusWithNotify(ctx context.Context, id, status string) (from string, found bool, notified bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, false, err
	}
	err = store.withTransaction("set finding status with notify", func(txApp core.App) error {
		from, found, _, notified, err = setFindingStatusInTransaction(ctx, txApp, id, status)
		return err
	})
	return from, found, notified, err
}

func setFindingStatusInTransaction(ctx context.Context, txApp core.App, id, status string) (from string, found bool, changed bool, notified bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, false, false, err
	}
	record, err := txApp.FindRecordById("findings", id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, false, nil
	}
	if err != nil {
		return "", false, false, false, err
	}
	found = true
	from = record.GetString("status")
	if from == status {
		return from, true, false, false, nil
	}
	taskID := record.GetString("task_id")
	assetIDs := []string{}
	rawAssetIDs := strings.TrimSpace(rawJSONString(record.GetRaw("asset_ids")))
	if rawAssetIDs != "" {
		_ = json.Unmarshal([]byte(rawAssetIDs), &assetIDs)
	}
	record.Set("status", status)
	if err := txApp.Save(record); err != nil {
		return from, true, false, false, err
	}
	notified = recordNotificationEvent(txApp, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID,
		VulnClass:  record.GetString("vulnclass"),
		Name:       record.GetString("name"),
		Severity:   record.GetString("severity"),
		Summary:    record.GetString("summary"),
		AssetIDs:   assetIDs,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, true, notified, nil
}

func (store *Store) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stats := NotificationStats{}
	if err := store.NonconcurrentDB().NewQuery(`
SELECT
    (SELECT COUNT(*) FROM notification_channels),
    (SELECT COUNT(*) FROM notification_channels WHERE enabled = true),
    (SELECT COUNT(*) FROM notification_deliveries WHERE state IN ('pending', 'sending')),
    (SELECT COUNT(*) FROM notification_deliveries WHERE state = 'failed'),
    (SELECT COUNT(*) FROM notification_deliveries WHERE state = 'sent' AND sent_at >= {:today})`).
		Bind(dbx.Params{"today": formatPBTime(startOfUTCDay(time.Now()))}).
		Row(&stats.Channels, &stats.ChannelsOn, &stats.Pending, &stats.Failed, &stats.SentToday); err != nil {
		return nil, err
	}
	var oldest string
	err := store.NonconcurrentDB().NewQuery(`
SELECT COALESCE(MIN(created), '') FROM notification_deliveries WHERE state IN ('pending', 'sending')`).
		Row(&oldest)
	if err != nil {
		return nil, err
	}
	if oldest != "" {
		stats.BacklogAgeMS = time.Since(parsePBTime(oldest)).Milliseconds()
	}
	return &stats, nil
}

func startOfUTCDay(now time.Time) time.Time {
	utc := now.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
}
