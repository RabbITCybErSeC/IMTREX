package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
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
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	jwtKeyFilename      = "jwt.key"
	authPassKey         = "auth.password_hash"
	authTokenVersionKey = "auth.token_version"
	jwtTTL              = 7 * 24 * time.Hour
	jwtIssuer           = "imtrex"
	jwtAudience         = "imtrex-api"
	authMethodPassword  = "password"
	authMethodLegacy    = "legacy"
	keyChars            = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Match the minimum length checked by the setup UI, but enforce it on the server as well.
	// The maximum is bcrypt's hard limit of 72 bytes; reject longer values up front.
	// This produces a clear error rather than a password-hashing failure.
	minPasswordRunes = 12
	maxPasswordBytes = 72
	maxAuthBodyBytes = 4 << 10

	setupTokenBytes = 16
)

type Principal = api.Principal

type authTokenClaims struct {
	UserID          int64 `json:"uid,omitempty"`
	PasswordVersion int64 `json:"pv,omitempty"`
	jwt.RegisteredClaims
}

// tokenVersionEntry stores the cached token version for one server.
type tokenVersionEntry struct {
	version int
	loaded  bool
}

type cachedSession struct {
	principal Principal
	cachedAt  time.Time
}

type sessionCache struct {
	mu      sync.Mutex
	entries map[uuid.UUID]cachedSession
}

type tokenVersionStore struct {
	mu      sync.Mutex
	entries map[*Server]tokenVersionEntry
}

// setupTokenStore holds the one-time first-run setup token per server.
type setupTokenStore struct {
	mu     sync.Mutex
	tokens map[*Server]string
}

var (
	defaultSessionCacheTTL = 2 * time.Second
	defaultSessionCache    = newSessionCache()
	defaultTokenVersions   = newTokenVersionStore()
	defaultSetupTokens     = newSetupTokenStore()
)

func newSessionCache() *sessionCache {
	return &sessionCache{entries: make(map[uuid.UUID]cachedSession)}
}

func (cache *sessionCache) get(id uuid.UUID, now time.Time) (Principal, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, ok := cache.entries[id]
	if !ok {
		return Principal{}, false
	}
	if now.Sub(entry.cachedAt) >= defaultSessionCacheTTL || !now.Before(entry.principal.ExpiresAt) {
		delete(cache.entries, id)
		return Principal{}, false
	}
	return entry.principal, true
}

func (cache *sessionCache) set(id uuid.UUID, principal Principal, now time.Time) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.entries[id] = cachedSession{principal: principal, cachedAt: now}
}

func (cache *sessionCache) delete(id uuid.UUID) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	delete(cache.entries, id)
}

func (cache *sessionCache) deleteUser(userID int64) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for id, entry := range cache.entries {
		if entry.principal.UserID == userID {
			delete(cache.entries, id)
		}
	}
}

func (cache *sessionCache) clear() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.entries = make(map[uuid.UUID]cachedSession)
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

func newSetupTokenStore() *setupTokenStore {
	return &setupTokenStore{tokens: make(map[*Server]string)}
}

func (store *setupTokenStore) get(server *Server) string {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.tokens[server]
}

func (store *setupTokenStore) set(server *Server, token string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.tokens[server] = token
}

func (store *setupTokenStore) clear(server *Server) {
	store.mu.Lock()
	defer store.mu.Unlock()
	delete(store.tokens, server)
}

// ensureSetupToken generates and prints a one-time setup token when the server
// has not been initialized yet. It is a no-op once a token exists or a password
// hash is already stored.
func (server *Server) ensureSetupToken(pg *db.DB, initialized bool) {
	if initialized || pg == nil {
		return
	}
	defaultSetupTokens.mu.Lock()
	if defaultSetupTokens.tokens[server] != "" {
		defaultSetupTokens.mu.Unlock()
		return
	}
	buf := make([]byte, setupTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		defaultSetupTokens.mu.Unlock()
		log.Printf("[auth] generate setup token: %v", err)
		return
	}
	token := hex.EncodeToString(buf)
	defaultSetupTokens.tokens[server] = token
	defaultSetupTokens.mu.Unlock()
	fmt.Fprintf(os.Stderr, "Setup token: %s\n", token)
}

// VerifySetupToken reports whether token matches the active first-run setup
// token using a constant-time comparison. Missing or already-initialized state
// fails closed.
func (server *Server) VerifySetupToken(token string) bool {
	pg, err := server.requirePG()
	if err != nil {
		return false
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		return false
	}
	if ok && strings.TrimSpace(hash) != "" {
		defaultSetupTokens.clear(server)
		return false
	}
	server.ensureSetupToken(pg, false)
	expected := defaultSetupTokens.get(server)
	if expected == "" {
		return false
	}
	provided := strings.TrimSpace(token)
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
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

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir
// comes from IMTREX_JWT_KEY_DIR when set (otherwise the caller's key directory,
// outside the browsable dataDir). Legacy installs kept it at dataDir/jwt.key; if
// present there and not yet at the new location, it is migrated (key preserved,
// so sessions stay valid) and the old file removed. The key directory is enforced
// to 0700 and key files to 0600. On first run a random key is generated.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if envDir := strings.TrimSpace(os.Getenv("IMTREX_JWT_KEY_DIR")); envDir != "" {
		keyDir = envDir
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key directory: %w", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("tighten jwt key directory %s: %w", keyDir, err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink jwt key %s", path)
	}
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Chmod(path, 0o600)
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (outside the browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("tighten jwt key %s: %w", path, err)
		}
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
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("tighten jwt key %s: %w", path, err)
	}
	log.Printf("[auth] New JWT key written to %s", path)
	return buf, nil
}

// signJWT issues a 7-day legacy HS256 token for user IMTREX at token version 0.
func signJWT(key []byte) (string, error) {
	return signJWTForVersion(key, 0)
}

func signJWTForVersion(key []byte, version int) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		ID:        strconv.Itoa(version),
		Subject:   db.AdminUsername,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
}

func issueSessionToken(server *Server, pg *db.DB, user *db.User, authMethod string) (string, error) {
	if server == nil || user == nil || user.ID <= 0 {
		return "", errors.New("invalid user session request")
	}
	issuedAt := time.Now().UTC()
	expiresAt := issuedAt.Add(jwtTTL)
	sessionID := uuid.New()
	claims := authTokenClaims{
		UserID:          user.ID,
		PasswordVersion: user.PasswordVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        sessionID.String(),
			Subject:   user.Username,
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(server.jwtKey)
	if err != nil {
		return "", err
	}
	_, err = pg.CreateSession(db.UserSession{
		ID:         sessionID,
		UserID:     user.ID,
		AuthMethod: authMethod,
		IssuedAt:   issuedAt,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func parseAuthToken(tokenString string, key []byte) (*authTokenClaims, error) {
	tokenString = strings.TrimSpace(tokenString)
	if tokenString == "" || len(key) == 0 {
		return nil, errors.New("missing token")
	}
	claims := &authTokenClaims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("unexpected signing method")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || token == nil || !token.Valid || claims.ExpiresAt == nil {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

func verifyJWTForVersion(tokenStr string, key []byte, expectedVersion int) bool {
	claims, err := parseAuthToken(tokenStr, key)
	if err != nil || isSessionTokenClaims(claims) {
		return false
	}
	version, err := parseLegacyTokenVersion(claims)
	if err != nil {
		return false
	}
	return version == int64(expectedVersion)
}

func isSessionTokenClaims(claims *authTokenClaims) bool {
	return claims.UserID != 0 || claims.PasswordVersion != 0 || claims.Issuer != "" || len(claims.Audience) > 0
}

func parseLegacyTokenVersion(claims *authTokenClaims) (int64, error) {
	if claims.ID == "" {
		return 0, errors.New("missing legacy token version")
	}
	version, err := strconv.ParseInt(claims.ID, 10, 64)
	if err != nil || version < 0 {
		return 0, errors.New("invalid legacy token version")
	}
	return version, nil
}

func hasAudience(audience jwt.ClaimStrings, expected string) bool {
	for _, value := range audience {
		if value == expected {
			return true
		}
	}
	return false
}

func invalidTokenError() error {
	return &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Token is invalid or expired"}
}

func sessionCheckUnavailableError(err error) error {
	return &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
}

func (server *Server) pgDB() *db.DB {
	if server == nil || server.m == nil {
		return nil
	}
	return server.m.pg
}

// AuthenticateToken validates one JWT and its revocable session row, returning
// the request principal or a ServiceError (401 invalid, 503 database failure).
func (server *Server) AuthenticateToken(token string) (Principal, error) {
	if server == nil || len(server.jwtKey) == 0 {
		return Principal{}, invalidTokenError()
	}
	claims, err := parseAuthToken(token, server.jwtKey)
	if err != nil {
		return Principal{}, invalidTokenError()
	}
	if isSessionTokenClaims(claims) {
		return server.authenticateSessionToken(claims)
	}
	return server.authenticateLegacyToken(claims)
}

func (server *Server) authenticateSessionToken(claims *authTokenClaims) (Principal, error) {
	if claims.UserID <= 0 || claims.PasswordVersion <= 0 || claims.Issuer != jwtIssuer ||
		!hasAudience(claims.Audience, jwtAudience) || strings.TrimSpace(claims.Subject) == "" {
		return Principal{}, invalidTokenError()
	}
	sessionID, err := uuid.Parse(claims.ID)
	if err != nil || sessionID == uuid.Nil {
		return Principal{}, invalidTokenError()
	}
	now := time.Now()
	if principal, ok := defaultSessionCache.get(sessionID, now); ok {
		if principal.UserID == claims.UserID && principal.PasswordVersion == claims.PasswordVersion &&
			principal.Username == claims.Subject {
			return principal, nil
		}
		defaultSessionCache.delete(sessionID)
	}
	pg := server.pgDB()
	if pg == nil {
		return Principal{}, invalidTokenError()
	}
	session, user, err := pg.GetSession(sessionID)
	if err != nil {
		return Principal{}, sessionCheckUnavailableError(err)
	}
	if session == nil || user == nil || session.RevokedAt != nil || !now.Before(session.ExpiresAt) ||
		user.DisabledAt != nil || session.UserID != claims.UserID || user.ID != claims.UserID ||
		user.PasswordVersion != claims.PasswordVersion || user.Username != claims.Subject {
		return Principal{}, invalidTokenError()
	}
	principal := Principal{
		UserID:          user.ID,
		Username:        user.Username,
		AuthMethod:      session.AuthMethod,
		IssuedAt:        session.IssuedAt,
		ExpiresAt:       session.ExpiresAt,
		SessionID:       session.ID,
		PasswordVersion: user.PasswordVersion,
	}
	defaultSessionCache.set(sessionID, principal, now)
	return principal, nil
}

func (server *Server) authenticateLegacyToken(claims *authTokenClaims) (Principal, error) {
	if claims.UserID != 0 || claims.PasswordVersion != 0 || claims.Issuer != "" || len(claims.Audience) > 0 {
		return Principal{}, invalidTokenError()
	}
	if !strings.EqualFold(strings.TrimSpace(claims.Subject), db.AdminUsername) {
		return Principal{}, invalidTokenError()
	}
	tokenVersion, err := parseLegacyTokenVersion(claims)
	if err != nil {
		return Principal{}, invalidTokenError()
	}
	issuedAt := time.Time{}
	if claims.IssuedAt != nil {
		issuedAt = claims.IssuedAt.Time
	}
	expiresAt := claims.ExpiresAt.Time
	pg := server.pgDB()
	if pg == nil {
		if tokenVersion != int64(server.currentTokenVersion()) {
			return Principal{}, invalidTokenError()
		}
		return Principal{
			Username:        db.AdminUsername,
			AuthMethod:      authMethodLegacy,
			IssuedAt:        issuedAt,
			ExpiresAt:       expiresAt,
			PasswordVersion: tokenVersion,
			Legacy:          true,
		}, nil
	}
	user, err := pg.GetUserByUsername(db.AdminUsername)
	if err != nil {
		return Principal{}, sessionCheckUnavailableError(err)
	}
	if user == nil {
		if tokenVersion != int64(server.currentTokenVersion()) {
			return Principal{}, invalidTokenError()
		}
		return Principal{
			Username:        db.AdminUsername,
			AuthMethod:      authMethodLegacy,
			IssuedAt:        issuedAt,
			ExpiresAt:       expiresAt,
			PasswordVersion: tokenVersion,
			Legacy:          true,
		}, nil
	}
	if user.DisabledAt != nil {
		return Principal{}, invalidTokenError()
	}
	expectedVersion := user.PasswordVersion - 1
	if expectedVersion < 0 {
		expectedVersion = 0
	}
	if tokenVersion != expectedVersion {
		return Principal{}, invalidTokenError()
	}
	return Principal{
		UserID:          user.ID,
		Username:        user.Username,
		AuthMethod:      authMethodLegacy,
		IssuedAt:        issuedAt,
		ExpiresAt:       expiresAt,
		PasswordVersion: user.PasswordVersion,
		Legacy:          true,
	}, nil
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

// VerifyToken reports whether token is currently valid for an authenticated session.
func (server *Server) VerifyToken(token string) bool {
	_, err := server.AuthenticateToken(token)
	return err == nil
}
