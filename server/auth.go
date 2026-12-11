package server

import (
	"crypto/rand"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/golang-jwt/jwt/v5"
)

const (
	jwtKeyFilename      = "jwt.key"
	authPassKey         = "auth.password_hash"
	authTokenVersionKey = "auth.token_version"
	jwtTTL              = 7 * 24 * time.Hour
	keyChars            = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Match the minimum length checked by the setup UI, but enforce it on the server as well.
	// The maximum is bcrypt's hard limit of 72 bytes; reject longer values up front.
	// This produces a clear error rather than a password-hashing failure.
	minPasswordRunes = 8
	maxPasswordBytes = 72
	maxAuthBodyBytes = 4 << 10

	authRateLimit   = 10
	authRateWindow  = 5 * time.Minute
	authRateMaxKeys = 4096
)

type authRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	limit    int
	window   time.Duration
	maxKeys  int
}

type tokenVersionEntry struct {
	version int
	loaded  bool
}

type tokenVersionStore struct {
	mu      sync.Mutex
	entries map[*Server]tokenVersionEntry
}

var (
	// shortcut: in-memory per-IP limiter resets on restart and ignores X-Forwarded-For; upgrade when deploying behind a trusted reverse proxy or multiple replicas
	defaultAuthLimiter   = newAuthRateLimiter(authRateLimit, authRateWindow, authRateMaxKeys)
	defaultTokenVersions = newTokenVersionStore()
)

func newAuthRateLimiter(limit int, window time.Duration, maxKeys int) *authRateLimiter {
	return &authRateLimiter{
		attempts: make(map[string][]time.Time),
		limit:    limit,
		window:   window,
		maxKeys:  maxKeys,
	}
}

func (limiter *authRateLimiter) allow(clientIP string, now time.Time) (bool, time.Duration) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	cutoff := now.Add(-limiter.window)
	active := pruneTimestamps(limiter.attempts[clientIP], cutoff)
	if len(active) >= limiter.limit {
		limiter.attempts[clientIP] = active
		retryAfter := active[0].Add(limiter.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}

	if len(active) == 0 && len(limiter.attempts) >= limiter.maxKeys {
		limiter.evictExpiredOrOldest(cutoff)
	}
	limiter.attempts[clientIP] = append(active, now)
	return true, 0
}

func (limiter *authRateLimiter) evictExpiredOrOldest(cutoff time.Time) {
	oldestKey := ""
	var oldestTime time.Time
	for key, timestamps := range limiter.attempts {
		active := pruneTimestamps(timestamps, cutoff)
		if len(active) == 0 {
			delete(limiter.attempts, key)
			continue
		}
		limiter.attempts[key] = active
		lastSeen := active[len(active)-1]
		if oldestKey == "" || lastSeen.Before(oldestTime) {
			oldestKey = key
			oldestTime = lastSeen
		}
	}
	if len(limiter.attempts) >= limiter.maxKeys && oldestKey != "" {
		delete(limiter.attempts, oldestKey)
	}
}

func (limiter *authRateLimiter) reset() {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.attempts = make(map[string][]time.Time)
}

func pruneTimestamps(timestamps []time.Time, cutoff time.Time) []time.Time {
	kept := timestamps[:0]
	for _, timestamp := range timestamps {
		if timestamp.After(cutoff) {
			kept = append(kept, timestamp)
		}
	}
	return kept
}

func newTokenVersionStore() *tokenVersionStore {
	return &tokenVersionStore{
		entries: make(map[*Server]tokenVersionEntry),
	}
}

func (store *tokenVersionStore) get(server *Server) (tokenVersionEntry, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	entry, ok := store.entries[server]
	return entry, ok
}

func (store *tokenVersionStore) set(server *Server, version int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.entries[server] = tokenVersionEntry{version: version, loaded: true}
}

func (store *tokenVersionStore) delete(server *Server) {
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.entries, server)
}

// Shared error for failed password-related reads. These handlers must not confuse
// a failed read with an unset password: that could allow an unauthenticated
// request to overwrite an existing administrator password.
const errDataSourceUnavailable = "Data source temporarily unavailable. Please try again later."

// validatePassword returns an empty string for valid passwords or an English error.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password cannot exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (outside the browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] New JWT key written to %s", path)
	return buf, nil
}

// signJWT issues a 7-day HS256 token for user IMTREX at token version 0.
func signJWT(key []byte) (string, error) {
	return signJWTForVersion(key, 0)
}

func signJWTForVersion(key []byte, version int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		ID:        strconv.Itoa(version),
		Subject:   "IMTREX",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
}

func verifyJWTForVersion(tokenStr string, key []byte, expectedVersion int) bool {
	var claims jwt.RegisteredClaims
	token, err := jwt.ParseWithClaims(tokenStr, &claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !token.Valid {
		return false
	}
	tokenVersion := 0
	if claims.ID != "" {
		parsed, parseErr := strconv.Atoi(claims.ID)
		if parseErr != nil {
			return false
		}
		tokenVersion = parsed
	}
	return tokenVersion == expectedVersion
}

func (server *Server) currentTokenVersion() int {
	if entry, ok := defaultTokenVersions.get(server); ok && entry.loaded {
		return entry.version
	}
	if server.m == nil || server.m.PG() == nil {
		return 0
	}
	raw, found, err := server.m.PG().GetSetting(authTokenVersionKey)
	if err != nil {
		log.Printf("[auth] read token version: %v", err)
		return 0
	}
	version := 0
	if found && strings.TrimSpace(raw) != "" {
		if parsed, parseErr := strconv.Atoi(strings.TrimSpace(raw)); parseErr == nil && parsed >= 0 {
			version = parsed
		}
	}
	defaultTokenVersions.set(server, version)
	return version
}

func (server *Server) bumpTokenVersion(pg *db.DB) {
	nextVersion := server.currentTokenVersion() + 1
	if err := pg.SetSetting(authTokenVersionKey, strconv.Itoa(nextVersion)); err != nil {
		log.Printf("[auth] update token version: %v", err)
	}
	defaultTokenVersions.set(server, nextVersion)
}

// VerifyToken validates a JWT against the server's signing key and current token version.
func (server *Server) VerifyToken(token string) bool {
	return verifyJWTForVersion(token, server.jwtKey, server.currentTokenVersion())
}
