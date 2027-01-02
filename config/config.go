// Package config loads runtime configuration from a JSON file, with environment
// variables taking precedence. Currently it carries the PostgreSQL connection.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Database is the PostgreSQL connection config. Either set DSN directly, or set
// the component fields and a DSN is assembled from them.
type Database struct {
	DSN      string `json:"dsn"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbname"`
	SSLMode  string `json:"sslmode"`
}

// ArchiveS3Config is the optional encrypted S3 task archive storage setting.
// Environment variables (IMTREX_ARCHIVE_S3_*) take precedence over the config file.
type ArchiveS3Config struct {
	Bucket    string `json:"bucket"`
	Region    string `json:"region"`
	Endpoint  string `json:"endpoint"`
	Prefix    string `json:"prefix"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

// Config is the on-disk config file shape.
type Config struct {
	Database  Database        `json:"database"`
	SkillDir  string          `json:"skill_dir"`
	ArchiveS3 ArchiveS3Config `json:"archive_s3"`
}

// BaseDir is the directory that anchors all runtime artifacts (config.json and
// the data/ store). It is the directory the running binary lives in, so a
// distributed executable keeps its files next to itself on any OS (Windows,
// Linux, …) regardless of the working directory it is launched from.
//
// When launched via `go run`, the binary is throwaway: it sits either in a temp
// build dir (cache miss → fresh link) OR straight inside the Go build cache
// (cache hit → run from $GOCACHE/.../...-d). We detect both and fall back to the
// current working directory so dev artifacts (data/, transcripts) and config
// resolve against the project dir, not the throwaway binary's location.
func BaseDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	dir := filepath.Dir(exe)
	if isGoRunDir(dir) {
		return "." // throwaway `go run` binary → use CWD
	}
	return dir
}

// isGoRunDir reports whether dir is where `go run` parked its executable: under
// the system temp dir (cache miss), or anywhere inside a Go build cache
// (…/go-build/…, the cache-hit case — NOT under os.TempDir(), which is why the
// old temp-only check failed intermittently). In both cases the binary is
// throwaway, so config/data must resolve against the CWD.
func isGoRunDir(dir string) bool {
	if tmp := os.TempDir(); tmp != "" {
		if rel, err := filepath.Rel(tmp, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
		if seg == "go-build" {
			return true
		}
	}
	return false
}

// Path returns the config file path. Resolution order:
//  1. env IMTREX_CONFIG (explicit override)
//  2. ./config.json in the current working directory (running from the project
//     dir — robust no matter where `go run` placed the temp/cached binary)
//  3. config.json next to the executable (a distributed binary keeps it beside)
//
// The first existing file wins. If none exist, the CWD path is returned so the
// "not found" message points at the project dir the user most likely expected.
func Path() string {
	if v := strings.TrimSpace(os.Getenv("IMTREX_CONFIG")); v != "" {
		return v
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "config.json"))
	}
	candidates = append(candidates, filepath.Join(BaseDir(), "config.json"))
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return candidates[0]
}

// Load reads and parses the config file. A missing/unreadable file yields a zero
// Config (so callers fall back to defaults) rather than an error.
func Load() Config {
	var c Config
	b, err := os.ReadFile(Path())
	if err != nil {
		return c
	}
	_ = json.Unmarshal(b, &c)
	return c
}

// KeyDir returns the directory holding jwt.key and secret.key. IMTREX_JWT_KEY_DIR
// takes precedence; otherwise keys/ next to the executable. It is deliberately
// outside ./data so workspace and archive APIs cannot reach key material.
func KeyDir() string {
	if dir := strings.TrimSpace(os.Getenv("IMTREX_JWT_KEY_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(BaseDir(), "keys")
}

// SkillDir returns the skill root directory with precedence:
//
//	env IMTREX_SKILL_DIR  >  config file (skill_dir)  >  BaseDir()/skills
//
// The directory is created if it does not exist.
func SkillDir() string {
	var d string
	if v := strings.TrimSpace(os.Getenv("IMTREX_SKILL_DIR")); v != "" {
		d = v
	} else if v := strings.TrimSpace(Load().SkillDir); v != "" {
		d = v
	} else {
		d = filepath.Join(BaseDir(), "skills")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// PBDataDir returns the PocketBase data directory. IMTREX_PB_DATA_DIR takes
// precedence; otherwise pb_data/ next to the executable. It is deliberately
// outside ./data so workspace and runner APIs cannot reach it.
func PBDataDir() string {
	if dir := strings.TrimSpace(os.Getenv("IMTREX_PB_DATA_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(BaseDir(), "pb_data")
}

// PBAdminUIEnabled reports whether the opt-in PocketBase Admin UI listener is
// enabled. It defaults to false.
func PBAdminUIEnabled() bool {
	enabled, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("IMTREX_PB_ADMIN_UI")))
	return err == nil && enabled
}

// PBAdminAddr returns the listen address for the opt-in PocketBase Admin UI.
func PBAdminAddr() string {
	if addr := strings.TrimSpace(os.Getenv("IMTREX_PB_ADMIN_ADDR")); addr != "" {
		return addr
	}
	return "127.0.0.1:8090"
}

// PBAdminAllowNonLoopback reports whether a non-loopback Admin UI address is
// explicitly allowed. It defaults to false so containerized exposure is opt-in.
func PBAdminAllowNonLoopback() bool {
	allowed, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("IMTREX_PB_ADMIN_ALLOW_NON_LOOPBACK")))
	return err == nil && allowed
}

// ArchiveS3 resolves the optional S3 archive backend configuration. A blank
// Bucket keeps the default local-disk task archive storage.
func ArchiveS3() ArchiveS3Config {
	stored := Load().ArchiveS3
	return ArchiveS3Config{
		Bucket:    envOr("IMTREX_ARCHIVE_S3_BUCKET", stored.Bucket),
		Region:    envOr("IMTREX_ARCHIVE_S3_REGION", stored.Region),
		Endpoint:  envOr("IMTREX_ARCHIVE_S3_ENDPOINT", stored.Endpoint),
		Prefix:    envOr("IMTREX_ARCHIVE_S3_PREFIX", stored.Prefix),
		AccessKey: envOr("IMTREX_ARCHIVE_S3_ACCESS_KEY", stored.AccessKey),
		SecretKey: envOr("IMTREX_ARCHIVE_S3_SECRET_KEY", stored.SecretKey),
	}
}

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return strings.TrimSpace(fallback)
}

// PostgresDSN resolves the connection string with precedence:
//
//	env IMTREX_PG_DSN  >  config file (database.dsn, or assembled from fields)
//
// There is NO built-in fallback: when neither source supplies a database config,
// it returns an error naming the config path it inspected, so startup fails loudly
// instead of silently connecting to a wrong default. source describes where the
// DSN came from (for startup logging).
func PostgresDSN() (dsn, source string, err error) {
	if v := strings.TrimSpace(os.Getenv("IMTREX_PG_DSN")); v != "" {
		return v, "environment variable IMTREX_PG_DSN", nil
	}
	db := Load().Database
	if d := strings.TrimSpace(db.DSN); d != "" {
		return d, "config file " + Path() + " (database.dsn)", nil
	}
	if db.Host != "" || db.DBName != "" || db.User != "" {
		return db.buildDSN(), "config file " + Path() + " (database fields)", nil
	}
	return "", "", fmt.Errorf("no database configuration found: the IMTREX_PG_DSN environment variable is not set, and the config file %s provides no database section (dsn, or host/user/dbname). Create that config file or set the environment variable and try again", Path())
}

func (d Database) buildDSN() string {
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := d.Port
	if port == 0 {
		port = 5432
	}
	ssl := d.SSLMode
	if ssl == "" {
		ssl = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   host + ":" + strconv.Itoa(port),
		Path:   "/" + d.DBName,
	}
	if d.User != "" {
		if d.Password != "" {
			u.User = url.UserPassword(d.User, d.Password)
		} else {
			u.User = url.User(d.User)
		}
	}
	u.RawQuery = url.Values{"sslmode": {ssl}}.Encode()
	return u.String()
}

// redactedDSNValue replaces the whole DSN when a postgres URL cannot be parsed:
// failing closed beats logging a malformed URL that still contains a secret.
const redactedDSNValue = "[redacted]"

// redactedParamValue masks a secret URL query/fragment or libpq parameter value.
const redactedParamValue = "*"

var secretURLParams = map[string]struct{}{
	"password":     {},
	"pgpassword":   {},
	"passwd":       {},
	"pass":         {},
	"token":        {},
	"access_token": {},
	"auth":         {},
	"key":          {},
	"secret":       {},
}

var libpqSecretPattern = regexp.MustCompile(`(?i)\b(password|pgpassword|passwd|pass|token|access_token|auth|key|secret)\s*=\s*(?:'(?:\\.|[^'\\])*'|(?:\\.|[^\s])*)`)

// Redact masks credentials in a PostgreSQL DSN for logging. It handles URL
// userinfo, URL query and fragment parameters, and libpq keyword/value forms.
// A malformed URL is replaced entirely rather than risking a leaked secret.
func Redact(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return dsn
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return redactedDSNValue
	}
	if u.Scheme == "" {
		return redactLibpqDSN(trimmed)
	}
	userinfo := ""
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			userinfo = url.User(u.User.Username()).String() + ":*"
		} else {
			userinfo = "*"
		}
		u.User = nil
	}
	u.RawQuery = redactRawParams(u.RawQuery)
	if u.Fragment != "" {
		u.Fragment = redactRawParams(u.Fragment)
		u.RawFragment = ""
	}
	redacted := u.String()
	if userinfo != "" {
		prefix := u.Scheme + "://"
		if strings.HasPrefix(redacted, prefix) {
			redacted = prefix + userinfo + "@" + strings.TrimPrefix(redacted, prefix)
		}
	}
	return redacted
}

func isSecretURLParam(rawKey string) bool {
	key, err := url.QueryUnescape(rawKey)
	if err != nil {
		key = rawKey
	}
	_, ok := secretURLParams[strings.ToLower(strings.TrimSpace(key))]
	return ok
}

// redactRawParams preserves the raw query/fragment shape while masking secret
// values, so log lines stay recognizable without re-encoding ordinary values.
func redactRawParams(raw string) string {
	if raw == "" {
		return raw
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' })
	for index, part := range parts {
		key, _, found := strings.Cut(part, "=")
		if found && isSecretURLParam(key) {
			parts[index] = key + "=" + redactedParamValue
		}
	}
	return strings.Join(parts, "&")
}

func redactLibpqDSN(dsn string) string {
	return libpqSecretPattern.ReplaceAllStringFunc(dsn, func(match string) string {
		equals := strings.Index(match, "=")
		if equals < 0 {
			return match
		}
		return match[:equals] + "=" + redactedParamValue
	})
}
