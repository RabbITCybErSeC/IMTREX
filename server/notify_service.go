package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/notify"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// NotifyService implements notification channel and delivery operations for the
// Gin API layer.
type NotifyService struct {
	server *Server
}

// NewNotifyService constructs a NotifyService backed by server.
func NewNotifyService(server *Server) *NotifyService {
	return &NotifyService{server: server}
}

func (service *NotifyService) Meta(ctx context.Context) (map[string]any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	kinds := make([]map[string]any, 0, len(notify.Kinds()))
	for _, kind := range notify.Kinds() {
		channel, _ := notify.Get(kind)
		kinds = append(kinds, map[string]any{
			"kind":                 kind,
			"default_rate_per_min": channel.DefaultRatePerMin(),
			"secret_keys":          channel.SecretKeys(),
		})
	}
	baseURL, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	digest, _, _ := pg.GetSetting(settingNotifyDigestMinutes)
	stats, err := pg.NotificationStatsSnapshot(ctx)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	return map[string]any{
		"kinds":               kinds,
		"enabled":             pg.GetBool(settingNotifyEnabled, true),
		"public_base_url":     baseURL,
		"digest_interval_min": digest,
		"defaults": map[string]any{
			"digest_interval_min": notifyDefaultDigestMinutes,
		},
		"stats": stats,
	}, nil
}

func (service *NotifyService) ListChannels(ctx context.Context) (any, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, err
	}
	channels, err := pg.ListNotificationChannels(ctx)
	if err != nil {
		return nil, &api.ServiceError{Cause: err}
	}
	out := make([]notifyChannelDTO, 0, len(channels))
	for _, channel := range channels {
		out = append(out, toNotifyChannelDTO(channel))
	}
	return out, nil
}

func (service *NotifyService) CreateChannel(ctx context.Context, req api.NotifyChannelRequest) (int64, error) {
	pg, err := service.requirePG()
	if err != nil {
		return 0, err
	}
	if req.Kind == nil || !notify.ValidKind(*req.Kind) {
		return 0, &api.ServiceError{
			Kind:    api.ErrValidation,
			Message: fmt.Sprintf("invalid channel type; the options are: %s", strings.Join(notify.Kinds(), " / ")),
		}
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "the channel name is missing"}
	}
	channel, _ := notify.Get(*req.Kind)
	if err := channel.Validate(req.Config); err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	record := &db.NotificationChannel{
		Name:       name,
		Kind:       *req.Kind,
		Enabled:    req.Enabled,
		Mode:       db.NotifyModeRealtime,
		RatePerMin: channel.DefaultRatePerMin(),
	}
	if req.Mode != nil {
		if !db.ValidNotifyMode(*req.Mode) {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid push mode; the options are: realtime / digest"}
		}
		record.Mode = *req.Mode
	}
	if req.RatePerMin != nil {
		if *req.RatePerMin < 0 {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "the rate limit must not be negative"}
		}
		record.RatePerMin = *req.RatePerMin
	}
	if req.Filter != nil {
		if err := req.Filter.Validate(); err != nil {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
		rawFilter, _ := json.Marshal(req.Filter)
		record.Filter = rawFilter
	}
	rawCfg, _ := json.Marshal(req.Config)
	record.Config = rawCfg

	id, err := pg.SaveNotificationChannel(ctx, record)
	if err != nil {
		return 0, &api.ServiceError{Cause: err}
	}
	return id, nil
}

func (service *NotifyService) UpdateChannel(ctx context.Context, id int64, req api.NotifyChannelRequest) (int64, error) {
	pg, err := service.requirePG()
	if err != nil {
		return 0, err
	}
	current, err := pg.NotificationChannelByID(ctx, id)
	if err != nil {
		return 0, translateNotifyChannelLookupErr(err)
	}

	kind := current.Kind
	if req.Kind != nil {
		if !notify.ValidKind(*req.Kind) {
			return 0, &api.ServiceError{
				Kind:    api.ErrValidation,
				Message: fmt.Sprintf("invalid channel type; the options are: %s", strings.Join(notify.Kinds(), " / ")),
			}
		}
		kind = *req.Kind
	}
	channel, _ := notify.Get(kind)

	var stored map[string]any
	if kind == current.Kind && len(current.Config) > 0 {
		_ = json.Unmarshal(current.Config, &stored)
	}
	if stored == nil {
		stored = map[string]any{}
	}
	// PrepareConfigUpdate clears secrets when destination changes so stored credentials are not sent to a new URL.
	merged, err := notify.PrepareConfigUpdate(kind, stored, req.Config)
	if err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	if err := channel.Validate(merged); err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	rawCfg, _ := json.Marshal(merged)

	updated := &db.NotificationChannel{
		ID:         id,
		Name:       current.Name,
		Kind:       kind,
		Enabled:    current.Enabled,
		Mode:       current.Mode,
		Config:     rawCfg,
		Filter:     current.Filter,
		RatePerMin: current.RatePerMin,
	}
	if req.Name != nil {
		if updated.Name = strings.TrimSpace(*req.Name); updated.Name == "" {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "the channel name must not be empty"}
		}
	}
	if req.Enabled != nil {
		updated.Enabled = req.Enabled
	}
	if req.Mode != nil {
		if !db.ValidNotifyMode(*req.Mode) {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "invalid push mode; the options are: realtime / digest"}
		}
		updated.Mode = *req.Mode
	}
	if req.RatePerMin != nil {
		if *req.RatePerMin < 0 {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "the rate limit must not be negative"}
		}
		updated.RatePerMin = *req.RatePerMin
	}
	if req.Filter != nil {
		if err := req.Filter.Validate(); err != nil {
			return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
		}
		rawFilter, _ := json.Marshal(req.Filter)
		updated.Filter = rawFilter
	}

	enabledChanged := updated.Enabled != nil && current.Enabled != nil && *updated.Enabled != *current.Enabled
	if enabledChanged {
		// Persist config first with old enabled flag, then toggle via SetNotificationChannelEnabled
		// so disabling also marks pending deliveries as skipped.
		nextEnabled := updated.Enabled
		updated.Enabled = current.Enabled
		if _, err := pg.SaveNotificationChannel(ctx, updated); err != nil {
			return 0, &api.ServiceError{Cause: err}
		}
		if err := pg.SetNotificationChannelEnabled(ctx, id, *nextEnabled); err != nil {
			return 0, &api.ServiceError{Cause: err}
		}
		return id, nil
	}
	if _, err := pg.SaveNotificationChannel(ctx, updated); err != nil {
		return 0, &api.ServiceError{Cause: err}
	}
	return id, nil
}

func (service *NotifyService) DeleteChannel(ctx context.Context, id int64) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteNotificationChannel(ctx, id); err != nil {
		return translateNotifyChannelLookupErr(err)
	}
	return nil
}

func (service *NotifyService) TestChannel(ctx context.Context, id int64) (int64, error) {
	pg, err := service.requirePG()
	if err != nil {
		return 0, err
	}
	record, err := pg.NotificationChannelByID(ctx, id)
	if err != nil {
		return 0, translateNotifyChannelLookupErr(err)
	}
	channel, ok := notify.Get(record.Kind)
	if !ok {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: fmt.Sprintf("channel type %q is not registered", record.Kind)}
	}
	var cfg map[string]any
	if len(record.Config) > 0 {
		_ = json.Unmarshal(record.Config, &cfg)
	}
	if err := channel.Validate(cfg); err != nil {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	msg := notifyTestMessage(service.server.notifierBaseURL(pg))
	start := time.Now()
	if _, err := channel.Send(ctx, cfg, msg); err != nil {
		// Surface the raw channel error so the user can debug their webhook/SMTP settings.
		return 0, &api.ServiceError{Kind: api.ErrUpstream, Message: err.Error(), Cause: err}
	}
	return time.Since(start).Milliseconds(), nil
}

func (service *NotifyService) ListDeliveries(ctx context.Context, state string, eventKind string, channelID int64, page int, pageSize int) (any, int64, error) {
	pg, err := service.requirePG()
	if err != nil {
		return nil, 0, err
	}
	filter := db.NotificationDeliveryFilter{
		State:     state,
		EventKind: eventKind,
		ChannelID: channelID,
	}
	items, total, err := pg.ListNotificationDeliveries(ctx, filter, page, pageSize)
	if err != nil {
		return nil, 0, &api.ServiceError{Cause: err}
	}
	out := make([]notifyDeliveryDTO, 0, len(items))
	for _, delivery := range items {
		out = append(out, toNotifyDeliveryDTO(delivery))
	}
	return out, int64(total), nil
}

func (service *NotifyService) RetryDelivery(ctx context.Context, id int64) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if err := pg.RetryNotificationDelivery(ctx, id); err != nil {
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	return nil
}

func (service *NotifyService) requirePG() (*db.DB, error) {
	if service.server.m.pg == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "the admin data source (PostgreSQL) is not connected"}
	}
	return service.server.m.pg, nil
}

func translateNotifyChannelLookupErr(err error) error {
	if errors.Is(err, db.ErrNotificationChannelNotFound) {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "the notification channel does not exist", Cause: err}
	}
	return &api.ServiceError{Cause: err}
}
