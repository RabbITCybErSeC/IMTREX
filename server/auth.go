package server

import "github.com/RabbITCybErSeC/IMTREX/db"

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"math"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

const (
	minPasswordRunes = 12
	maxPasswordBytes = 72
	maxAuthBodyBytes = 4 << 10
	setupTokenBytes  = 16

	errDataSourceUnavailable = "Data source temporarily unavailable. Please try again later."
)

type Principal = api.Principal

type cachedSession struct {
	principal Principal
	cachedAt  time.Time
}

type sessionCache struct {
	mu      sync.Mutex
	entries map[string]cachedSession
}

func newSessionCache() *sessionCache {
	return &sessionCache{entries: map[string]cachedSession{}}
}

func (cache *sessionCache) clear() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.entries = map[string]cachedSession{}
}

type setupTokenStore struct {
	mu     sync.Mutex
	tokens map[*Server]string
}

var (
	defaultSessionCache = newSessionCache()
	defaultSetupTokens  = newSetupTokenStore()
)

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

func issueSetupToken(server *Server) {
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

func validatePassword(password string) string {
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(password) > maxPasswordBytes {
		return fmt.Sprintf("Password cannot exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

func checkAuthRateLimit(key string) error {
	allowed, retryAfter := defaultAuthLimiter.allow(key, time.Now())
	if allowed {
		return nil
	}
	retrySeconds := int(math.Ceil(retryAfter.Seconds()))
	if retrySeconds < 1 {
		retrySeconds = 1
	}
	return &api.ServiceError{
		Kind:              api.ErrRateLimited,
		Message:           "Too many authentication attempts. Please try again later.",
		RetryAfterSeconds: retrySeconds,
	}
}

func invalidTokenError() error {
	return &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Token is invalid or expired"}
}

func (server *Server) AuthenticateToken(token string) (Principal, error) {
	if server == nil || server.pb == nil {
		return Principal{}, invalidTokenError()
	}
	return server.pb.authenticateToken(token)
}

func (server *Server) VerifyToken(token string) bool {
	if server == nil || server.pb == nil {
		return false
	}
	_, err := server.pb.authenticateToken(token)
	return err == nil
}

func (server *Server) pgDB() *db.Store {
	if server == nil || server.m == nil {
		return nil
	}
	return server.m.pg
}

var _ = strings.TrimSpace
