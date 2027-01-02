package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const MaskedProxyAddress = "**masked**"

const (
	settingProxyCheckURL  = "proxy_check_url"
	settingGlobalProxyKey = "global_proxy"
)

var (
	ErrProxyPoolNotFound  = errors.New("proxy pool entry not found")
	ErrProxyPoolDuplicate = errors.New("proxy address already exists")
	ErrProxyPoolActive    = errors.New("active proxy cannot be disabled or deleted")
	ErrProxyPoolDisabled  = errors.New("disabled proxy cannot be activated")
	ErrProxyPoolEdited    = errors.New("proxy was modified during check")
)

var (
	errProxyPoolLabelRequired     = errors.New("proxy label is required")
	errProxyPoolAddressRequired   = errors.New("proxy address is required")
	errProxyPoolAddressInvalid    = errors.New("invalid proxy address")
	errProxyPoolSchemeUnsupported = errors.New("unsupported proxy scheme")
	errProxyPoolHostRequired      = errors.New("proxy address is missing a host")
	errProxyPoolPortInvalid       = errors.New("invalid proxy port")
)

func (entry ProxyPoolEntry) MarshalJSON() ([]byte, error) {
	type entryAlias ProxyPoolEntry
	address := ""
	if entry.Address != "" {
		address = MaskedProxyAddress
	}
	return json.Marshal(struct {
		entryAlias
		Address    string `json:"address"`
		AddressSet bool   `json:"address_set"`
	}{
		entryAlias: entryAlias(entry),
		Address:    address,
		AddressSet: entry.Address != "",
	})
}

func defaultProxyPort(scheme string) string {
	switch scheme {
	case "https":
		return "443"
	case "socks5":
		return "1080"
	default:
		return "80"
	}
}

func NormalizeProxyAddress(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errProxyPoolAddressRequired
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Opaque != "" {
		return "", errProxyPoolAddressInvalid
	}
	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	switch scheme {
	case "http", "https", "socks5":
	default:
		return "", errProxyPoolSchemeUnsupported
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.Hostname())), ".")
	if host == "" || strings.ContainsAny(host, "/\\ \t\r\n") {
		return "", errProxyPoolHostRequired
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port := parsed.Port()
	if port == "" {
		port = defaultProxyPort(scheme)
	} else {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return "", errProxyPoolPortInvalid
		}
		port = strconv.Itoa(number)
	}
	authority := net.JoinHostPort(host, port)
	if parsed.User != nil {
		authority = parsed.User.String() + "@" + authority
	}
	return scheme + "://" + authority, nil
}

const proxyPoolColumns = `id, COALESCE(label, ''), COALESCE(address_enc, ''), enabled, active,
	COALESCE(egress_ip, ''), COALESCE(last_check_at, ''), last_check_ok,
	COALESCE(created, ''), COALESCE(updated, '')`

func (store *Store) scanProxyPoolEntry(row interface{ Scan(...any) error }) (*ProxyPoolEntry, error) {
	entry := ProxyPoolEntry{}
	var sealedAddress, lastCheckAt, created, updated string
	var enabled, active, lastCheckOK int
	if err := row.Scan(&entry.ID, &entry.Label, &sealedAddress, &enabled, &active, &entry.EgressIP,
		&lastCheckAt, &lastCheckOK, &created, &updated); err != nil {
		return nil, err
	}
	entry.Enabled = enabled != 0
	entry.Active = active != 0
	address, err := store.openText(sealedAddress, proxyPoolAddressAAD)
	if err != nil {
		return nil, fmt.Errorf("open proxy pool address: %w", err)
	}
	entry.Address = address
	if lastCheckAt != "" {
		parsed := parsePBTime(lastCheckAt)
		entry.LastCheckAt = &parsed
		ok := lastCheckOK != 0
		entry.LastCheckOK = &ok
	}
	entry.CreatedAt = parsePBTime(created)
	entry.UpdatedAt = parsePBTime(updated)
	return &entry, nil
}

func (store *Store) getProxyPoolEntry(id string) (*ProxyPoolEntry, error) {
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + proxyPoolColumns + ` FROM proxy_pool WHERE id = {:id}`,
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
	return store.scanProxyPoolEntry(rows)
}

func (store *Store) ListProxyPool(ctx context.Context) ([]ProxyPoolEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := store.NonconcurrentDB().NewQuery(
		`SELECT ` + proxyPoolColumns + ` FROM proxy_pool ORDER BY rowid`,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []ProxyPoolEntry{}
	for rows.Next() {
		entry, err := store.scanProxyPoolEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, *entry)
	}
	return entries, rows.Err()
}

func (store *Store) GetProxyPoolEntry(ctx context.Context, id string) (*ProxyPoolEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return store.getProxyPoolEntry(id)
}

func decodeProxyPoolSeed(box *SecretBox, sealed string) ([]byte, error) {
	plain, err := box.Open(sealed, proxyPoolSeedAAD)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(plain))
	if err != nil || len(seed) == 0 {
		return nil, errors.New("invalid proxy pool hmac seed")
	}
	return seed, nil
}

func loadProxyPoolSeed(txApp core.App) ([]byte, bool, error) {
	record, err := findByField(txApp, "settings", "key", proxyPoolSeedKey)
	if err != nil || record == nil {
		return nil, false, err
	}
	box := boxForApp(txApp)
	if box == nil {
		return nil, false, errors.New("secret key is not configured")
	}
	seed, err := decodeProxyPoolSeed(box, record.GetString("value"))
	if err != nil {
		return nil, false, err
	}
	return seed, true, nil
}

func ensureProxyPoolSeed(txApp core.App) ([]byte, error) {
	seed, ok, err := loadProxyPoolSeed(txApp)
	if err != nil || ok {
		return seed, err
	}
	seed = make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate proxy pool hmac seed: %w", err)
	}
	if err := writeSetting(txApp, proxyPoolSeedKey, hex.EncodeToString(seed)); err != nil {
		return nil, err
	}
	seed, ok, err = loadProxyPoolSeed(txApp)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("proxy pool hmac seed is unavailable")
	}
	return seed, nil
}

func (store *Store) CreateProxyPoolEntry(ctx context.Context, label, rawAddress string, enabled bool) (*ProxyPoolEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	label = strings.TrimSpace(label)
	if label == "" {
		return nil, errProxyPoolLabelRequired
	}
	address, err := NormalizeProxyAddress(rawAddress)
	if err != nil {
		return nil, err
	}
	var id string
	err = store.withTransaction("create proxy pool entry", func(txApp core.App) error {
		seed, err := ensureProxyPoolSeed(txApp)
		if err != nil {
			return err
		}
		addressHMAC := computeProxyAddressHMAC(seed, address)
		if existing, err := findByField(txApp, "proxy_pool", "address_hmac", addressHMAC); err != nil {
			return err
		} else if existing != nil {
			return ErrProxyPoolDuplicate
		}
		record, err := createRecord(txApp, "proxy_pool", map[string]any{
			"label": label, "address_enc": address, "address_hmac": addressHMAC, "enabled": enabled,
		})
		if err != nil {
			return err
		}
		id = record.Id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return store.getProxyPoolEntry(id)
}

func (store *Store) UpdateProxyPoolEntry(ctx context.Context, id string, label *string, rawAddress *string, enabled *bool) (*ProxyPoolEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := store.withTransaction("update proxy pool entry", func(txApp core.App) error {
		record, err := txApp.FindRecordById("proxy_pool", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProxyPoolNotFound
		}
		if err != nil {
			return err
		}
		existing, err := store.scanProxyPoolEntryRecord(record)
		if err != nil {
			return err
		}
		if enabled != nil && existing.Active && !*enabled {
			return ErrProxyPoolActive
		}
		newLabel := existing.Label
		if label != nil {
			trimmed := strings.TrimSpace(*label)
			if trimmed == "" {
				return errProxyPoolLabelRequired
			}
			newLabel = trimmed
		}
		newAddress := existing.Address
		addressChanged := false
		if rawAddress != nil {
			normalized, err := NormalizeProxyAddress(*rawAddress)
			if err != nil {
				return err
			}
			newAddress = normalized
			addressChanged = normalized != existing.Address
		}
		newEnabled := existing.Enabled
		if enabled != nil {
			newEnabled = *enabled
		}
		seed, err := ensureProxyPoolSeed(txApp)
		if err != nil {
			return err
		}
		addressHMAC := computeProxyAddressHMAC(seed, newAddress)
		duplicate, err := findByFilter(txApp, "proxy_pool", "address_hmac = {:hmac} && id != {:id}",
			dbx.Params{"hmac": addressHMAC, "id": id})
		if err != nil {
			return err
		}
		if duplicate != nil {
			return ErrProxyPoolDuplicate
		}
		record.Set("label", newLabel)
		record.Set("address_enc", newAddress)
		record.Set("address_hmac", addressHMAC)
		record.Set("enabled", newEnabled)
		if addressChanged {
			record.Set("egress_ip", "")
			record.Set("last_check_at", "")
			record.Set("last_check_ok", false)
		}
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.getProxyPoolEntry(id)
}

func (store *Store) scanProxyPoolEntryRecord(record *core.Record) (*ProxyPoolEntry, error) {
	entry := ProxyPoolEntry{
		ID: record.Id, Label: record.GetString("label"), Enabled: record.GetBool("enabled"),
		Active: record.GetBool("active"), EgressIP: record.GetString("egress_ip"),
	}
	address, err := store.openText(record.GetString("address_enc"), proxyPoolAddressAAD)
	if err != nil {
		return nil, fmt.Errorf("open proxy pool address: %w", err)
	}
	entry.Address = address
	if lastCheckAt := record.GetString("last_check_at"); lastCheckAt != "" {
		parsed := parsePBTime(lastCheckAt)
		entry.LastCheckAt = &parsed
		ok := record.GetBool("last_check_ok")
		entry.LastCheckOK = &ok
	}
	if created := record.GetString("created"); created != "" {
		entry.CreatedAt = parsePBTime(created)
	}
	if updated := record.GetString("updated"); updated != "" {
		entry.UpdatedAt = parsePBTime(updated)
	}
	return &entry, nil
}

func (store *Store) DeleteProxyPoolEntry(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.withTransaction("delete proxy pool entry", func(txApp core.App) error {
		record, err := txApp.FindRecordById("proxy_pool", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProxyPoolNotFound
		}
		if err != nil {
			return err
		}
		if record.GetBool("active") {
			return ErrProxyPoolActive
		}
		return txApp.Delete(record)
	})
}

func (store *Store) ActivateProxyPoolEntry(ctx context.Context, id string) (*ProxyPoolEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	err := store.withTransaction("activate proxy pool entry", func(txApp core.App) error {
		record, err := txApp.FindRecordById("proxy_pool", id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProxyPoolNotFound
		}
		if err != nil {
			return err
		}
		if !record.GetBool("enabled") {
			return ErrProxyPoolDisabled
		}
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM proxy_pool WHERE active = true AND id != {:id}`,
		).Bind(dbx.Params{"id": id}).Rows()
		if err != nil {
			return err
		}
		var activeIDs []string
		for rows.Next() {
			var activeID string
			if err := rows.Scan(&activeID); err != nil {
				rows.Close()
				return err
			}
			activeIDs = append(activeIDs, activeID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, activeID := range activeIDs {
			other, err := txApp.FindRecordById("proxy_pool", activeID)
			if err != nil {
				return err
			}
			other.Set("active", false)
			if err := txApp.Save(other); err != nil {
				return err
			}
		}
		record.Set("active", true)
		if err := txApp.Save(record); err != nil {
			return err
		}
		entry, err := store.scanProxyPoolEntryRecord(record)
		if err != nil {
			return err
		}
		return writeSetting(txApp, settingGlobalProxyKey, entry.Address)
	})
	if err != nil {
		return nil, err
	}
	return store.getProxyPoolEntry(id)
}

func (store *Store) SetGlobalProxySettingDeactivatingPool(ctx context.Context, raw string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(raw)
	return store.withTransaction("set global proxy setting", func(txApp core.App) error {
		if err := writeSetting(txApp, settingGlobalProxyKey, trimmed); err != nil {
			return err
		}
		rows, err := txApp.NonconcurrentDB().NewQuery(
			`SELECT id FROM proxy_pool WHERE active = true`,
		).Rows()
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
		for _, id := range ids {
			record, err := txApp.FindRecordById("proxy_pool", id)
			if err != nil {
				return err
			}
			record.Set("active", false)
			if err := txApp.Save(record); err != nil {
				return err
			}
		}
		return nil
	})
}

func (store *Store) RecordProxyPoolCheck(ctx context.Context, expected *ProxyPoolEntry, ok bool, egressIP string) (*ProxyPoolEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expected == nil {
		return nil, ErrProxyPoolEdited
	}
	err := store.withTransaction("record proxy pool check", func(txApp core.App) error {
		record, err := txApp.FindRecordById("proxy_pool", expected.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProxyPoolEdited
		}
		if err != nil {
			return err
		}
		current, err := store.scanProxyPoolEntryRecord(record)
		if err != nil {
			return err
		}
		if !current.UpdatedAt.Equal(expected.UpdatedAt) || current.Address != expected.Address ||
			current.Label != expected.Label || current.Enabled != expected.Enabled || current.Active != expected.Active {
			return ErrProxyPoolEdited
		}
		record.Set("last_check_at", pbNow())
		record.Set("last_check_ok", ok)
		record.Set("egress_ip", strings.TrimSpace(egressIP))
		return txApp.Save(record)
	})
	if err != nil {
		return nil, err
	}
	return store.getProxyPoolEntry(expected.ID)
}

func (store *Store) GetProxyCheckURL() (string, error) {
	raw, ok, err := store.GetSetting(settingProxyCheckURL)
	if err != nil || !ok {
		return "", err
	}
	return raw, nil
}

func (store *Store) SetProxyCheckURL(value string) error {
	return store.SetSetting(settingProxyCheckURL, strings.TrimSpace(value))
}

func boxForApp(app core.App) *SecretBox {
	if store, ok := app.(*Store); ok {
		return store.currentSecretBox()
	}
	return nil
}

var _ = time.Now
