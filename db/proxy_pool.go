package db

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/jackc/pgx/v5/pgconn"
)

const MaskedProxyAddress = "**masked**"

const (
	proxyPoolAddressAAD   = "proxy_pool.address"
	proxyPoolSeedAAD      = "proxy_pool.address_hmac_seed"
	proxyPoolSeedKey      = "proxy_pool_hmac_seed"
	settingProxyCheckURL  = "proxy_check_url"
	settingGlobalProxyKey = "global_proxy"
)

func init() {
	secretSettingKeys[settingProxyCheckURL] = struct{}{}
}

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

type ProxyPoolEntry struct {
	ID          int64      `json:"id"`
	Label       string     `json:"label"`
	Address     string     `json:"-"`
	Enabled     bool       `json:"enabled"`
	Active      bool       `json:"active"`
	EgressIP    string     `json:"egress_ip,omitempty"`
	LastCheckAt *time.Time `json:"last_check_at,omitempty"`
	LastCheckOK *bool      `json:"last_check_ok,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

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

const proxyPoolColumns = `id, label, address_enc, enabled, active, COALESCE(egress_ip, ''), last_check_at, last_check_ok, created_at, updated_at`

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

func proxyPoolUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func scanProxyPoolEntry(d *DB, row interface{ Scan(...any) error }) (*ProxyPoolEntry, error) {
	var entry ProxyPoolEntry
	var sealedAddress string
	var lastCheckAt sql.NullTime
	var lastCheckOK sql.NullBool
	if err := row.Scan(
		&entry.ID,
		&entry.Label,
		&sealedAddress,
		&entry.Enabled,
		&entry.Active,
		&entry.EgressIP,
		&lastCheckAt,
		&lastCheckOK,
		&entry.CreatedAt,
		&entry.UpdatedAt,
	); err != nil {
		return nil, err
	}
	address, err := d.openText(sealedAddress, proxyPoolAddressAAD)
	if err != nil {
		return nil, fmt.Errorf("open proxy pool address: %w", err)
	}
	entry.Address = address
	if lastCheckAt.Valid {
		checkedAt := lastCheckAt.Time
		entry.LastCheckAt = &checkedAt
	}
	if lastCheckOK.Valid {
		ok := lastCheckOK.Bool
		entry.LastCheckOK = &ok
	}
	return &entry, nil
}

func (d *DB) ListProxyPool(ctx context.Context) ([]ProxyPoolEntry, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []ProxyPoolEntry{}
	for rows.Next() {
		entry, err := scanProxyPoolEntry(d, rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, *entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (d *DB) GetProxyPoolEntry(ctx context.Context, id int64) (*ProxyPoolEntry, error) {
	entry, err := scanProxyPoolEntry(d, d.QueryRowContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return entry, err
}

func deriveProxyPoolHMACKey(seed []byte) []byte {
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte("imtrex/proxy_pool/address_hmac/v1"))
	return mac.Sum(nil)
}

func computeProxyAddressHMAC(seed []byte, normalizedAddress string) string {
	mac := hmac.New(sha256.New, deriveProxyPoolHMACKey(seed))
	_, _ = mac.Write([]byte(normalizedAddress))
	return hex.EncodeToString(mac.Sum(nil))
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

func loadProxyPoolSeed(ctx context.Context, tx *sql.Tx, box *SecretBox) ([]byte, bool, error) {
	var sealed string
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, proxyPoolSeedKey).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	seed, err := decodeProxyPoolSeed(box, sealed)
	if err != nil {
		return nil, false, err
	}
	return seed, true, nil
}

func ensureProxyPoolSeed(ctx context.Context, tx *sql.Tx, box *SecretBox) ([]byte, error) {
	seed, ok, err := loadProxyPoolSeed(ctx, tx, box)
	if err != nil || ok {
		return seed, err
	}
	seed = make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate proxy pool hmac seed: %w", err)
	}
	sealed, err := box.Seal(hex.EncodeToString(seed), proxyPoolSeedAAD)
	if err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx,
		`INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`,
		proxyPoolSeedKey, sealed)
	if err != nil {
		return nil, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected > 0 {
		return seed, nil
	}
	seed, ok, err = loadProxyPoolSeed(ctx, tx, box)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("proxy pool hmac seed is unavailable")
	}
	return seed, nil
}

func (d *DB) CreateProxyPoolEntry(ctx context.Context, label, rawAddress string, enabled bool) (*ProxyPoolEntry, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return nil, errProxyPoolLabelRequired
	}
	address, err := NormalizeProxyAddress(rawAddress)
	if err != nil {
		return nil, err
	}
	box, err := d.secretBox()
	if err != nil {
		return nil, err
	}
	sealedAddress, err := box.Seal(address, proxyPoolAddressAAD)
	if err != nil {
		return nil, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	seed, err := ensureProxyPoolSeed(ctx, tx, box)
	if err != nil {
		return nil, err
	}
	addressHMAC := computeProxyAddressHMAC(seed, address)
	var id int64
	err = tx.QueryRowContext(ctx, `
INSERT INTO proxy_pool(label, address_enc, address_hmac, enabled)
VALUES ($1, $2, $3, $4)
RETURNING id`, label, sealedAddress, addressHMAC, enabled).Scan(&id)
	if err != nil {
		if proxyPoolUniqueViolation(err) {
			return nil, ErrProxyPoolDuplicate
		}
		return nil, err
	}
	entry, err := scanProxyPoolEntry(d, tx.QueryRowContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (d *DB) UpdateProxyPoolEntry(ctx context.Context, id int64, label *string, rawAddress *string, enabled *bool) (*ProxyPoolEntry, error) {
	box, err := d.secretBox()
	if err != nil {
		return nil, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	existing, err := scanProxyPoolEntry(d, tx.QueryRowContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProxyPoolNotFound
	}
	if err != nil {
		return nil, err
	}
	if enabled != nil && existing.Active && !*enabled {
		return nil, ErrProxyPoolActive
	}
	newLabel := existing.Label
	if label != nil {
		trimmed := strings.TrimSpace(*label)
		if trimmed == "" {
			return nil, errProxyPoolLabelRequired
		}
		newLabel = trimmed
	}
	newAddress := existing.Address
	addressChanged := false
	if rawAddress != nil {
		normalized, err := NormalizeProxyAddress(*rawAddress)
		if err != nil {
			return nil, err
		}
		newAddress = normalized
		addressChanged = normalized != existing.Address
	}
	newEnabled := existing.Enabled
	if enabled != nil {
		newEnabled = *enabled
	}
	sealedAddress, err := box.Seal(newAddress, proxyPoolAddressAAD)
	if err != nil {
		return nil, err
	}
	seed, err := ensureProxyPoolSeed(ctx, tx, box)
	if err != nil {
		return nil, err
	}
	addressHMAC := computeProxyAddressHMAC(seed, newAddress)
	row := tx.QueryRowContext(ctx, `
UPDATE proxy_pool
SET label=$2,
    address_enc=$3,
    address_hmac=$4,
    enabled=$5,
    egress_ip = CASE WHEN $6 THEN NULL ELSE egress_ip END,
    last_check_at = CASE WHEN $6 THEN NULL ELSE last_check_at END,
    last_check_ok = CASE WHEN $6 THEN NULL ELSE last_check_ok END,
    updated_at = now()
WHERE id=$1
RETURNING `+proxyPoolColumns, id, newLabel, sealedAddress, addressHMAC, newEnabled, addressChanged)
	updated, err := scanProxyPoolEntry(d, row)
	if err != nil {
		if proxyPoolUniqueViolation(err) {
			return nil, ErrProxyPoolDuplicate
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

func (d *DB) DeleteProxyPoolEntry(ctx context.Context, id int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var active bool
	err = tx.QueryRowContext(ctx, `SELECT active FROM proxy_pool WHERE id=$1 FOR UPDATE`, id).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrProxyPoolNotFound
	}
	if err != nil {
		return err
	}
	if active {
		return ErrProxyPoolActive
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM proxy_pool WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) ActivateProxyPoolEntry(ctx context.Context, id int64) (*ProxyPoolEntry, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	entry, err := scanProxyPoolEntry(d, tx.QueryRowContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProxyPoolNotFound
	}
	if err != nil {
		return nil, err
	}
	if !entry.Enabled {
		return nil, ErrProxyPoolDisabled
	}
	if _, err := tx.ExecContext(ctx, `UPDATE proxy_pool SET active=false, updated_at=now() WHERE active=true AND id<>$1`, id); err != nil {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, `UPDATE proxy_pool SET active=true, updated_at=now() WHERE id=$1 RETURNING updated_at`, id).Scan(&entry.UpdatedAt); err != nil {
		return nil, err
	}
	entry.Active = true
	sealedProxy, err := d.sealText(entry.Address, settingAAD(settingGlobalProxyKey))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`,
		settingGlobalProxyKey, sealedProxy); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (d *DB) SetGlobalProxySettingDeactivatingPool(ctx context.Context, raw string) error {
	trimmed := strings.TrimSpace(raw)
	sealedValue, err := d.sealText(trimmed, settingAAD(settingGlobalProxyKey))
	if err != nil {
		return err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`,
		settingGlobalProxyKey, sealedValue); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE proxy_pool SET active=false, updated_at=now() WHERE active=true`); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) RecordProxyPoolCheck(ctx context.Context, expected *ProxyPoolEntry, ok bool, egressIP string) (*ProxyPoolEntry, error) {
	if expected == nil {
		return nil, ErrProxyPoolEdited
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	current, err := scanProxyPoolEntry(d, tx.QueryRowContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool WHERE id=$1 FOR UPDATE`, expected.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProxyPoolEdited
	}
	if err != nil {
		return nil, err
	}
	if !current.UpdatedAt.Equal(expected.UpdatedAt) ||
		current.Address != expected.Address ||
		current.Label != expected.Label ||
		current.Enabled != expected.Enabled ||
		current.Active != expected.Active {
		return nil, ErrProxyPoolEdited
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE proxy_pool
SET last_check_at=now(), last_check_ok=$2, egress_ip=NULLIF($3, ''), updated_at=now()
WHERE id=$1`, expected.ID, ok, strings.TrimSpace(egressIP)); err != nil {
		return nil, err
	}
	updated, err := scanProxyPoolEntry(d, tx.QueryRowContext(ctx, `SELECT `+proxyPoolColumns+` FROM proxy_pool WHERE id=$1`, expected.ID))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

func (d *DB) GetProxyCheckURL() (string, error) {
	raw, ok, err := d.GetSetting(settingProxyCheckURL)
	if err != nil || !ok {
		return "", err
	}
	return d.openText(raw, settingAAD(settingProxyCheckURL))
}

func (d *DB) SetProxyCheckURL(value string) error {
	trimmed := strings.TrimSpace(value)
	sealedValue, err := d.sealText(trimmed, settingAAD(settingProxyCheckURL))
	if err != nil {
		return err
	}
	_, err = d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`,
		settingProxyCheckURL, sealedValue)
	return err
}

func rotateProxyPoolSecrets(ctx context.Context, tx *sql.Tx, newBox *SecretBox) error {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return fmt.Errorf("proxy_pool hmac seed: %w", err)
	}
	sealedSeed, err := newBox.Seal(hex.EncodeToString(seed), proxyPoolSeedAAD)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`,
		proxyPoolSeedKey, sealedSeed); err != nil {
		return fmt.Errorf("proxy_pool hmac seed: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, address_enc FROM proxy_pool ORDER BY id`)
	if err != nil {
		return fmt.Errorf("read proxy_pool: %w", err)
	}
	type proxyRow struct {
		id  int64
		enc string
	}
	var proxyRows []proxyRow
	for rows.Next() {
		var row proxyRow
		if err := rows.Scan(&row.id, &row.enc); err != nil {
			rows.Close()
			return fmt.Errorf("scan proxy_pool: %w", err)
		}
		proxyRows = append(proxyRows, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read proxy_pool: %w", err)
	}
	rows.Close()
	for _, row := range proxyRows {
		address, err := newBox.Open(row.enc, proxyPoolAddressAAD)
		if err != nil {
			return fmt.Errorf("rotate proxy_pool id=%d address: %w", row.id, err)
		}
		addressHMAC := computeProxyAddressHMAC(seed, address)
		if _, err := tx.ExecContext(ctx, `UPDATE proxy_pool SET address_hmac=$2 WHERE id=$1`, row.id, addressHMAC); err != nil {
			return fmt.Errorf("rotate proxy_pool id=%d hmac: %w", row.id, err)
		}
	}
	return nil
}
