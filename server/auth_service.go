package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"math"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type authService struct {
	server *Server
}

var dummyPasswordHash = func() []byte {
	hash, err := bcrypt.GenerateFromPassword([]byte("imtrex-dummy-password-hash"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return hash
}()

func newAuthService(server *Server) *authService {
	service := &authService{server: server}
	if pg, err := server.requirePG(); err == nil {
		if _, ensureErr := pg.EnsureAdminUser(); ensureErr != nil {
			log.Printf("[auth] ensure admin user: %v", ensureErr)
		}
		hash, _, readErr := pg.GetSetting(authPassKey)
		if readErr == nil {
			server.ensureSetupToken(pg, hash != "")
		}
	}
	return service
}

func (service *authService) Status() (bool, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return false, err
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		return false, &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	initialized := hash != ""
	if initialized {
		defaultSetupTokens.clear(service.server)
	} else {
		service.server.ensureSetupToken(pg, false)
	}
	return initialized, nil
}

func (service *authService) VerifySetupToken(token string) bool {
	return service.server.VerifySetupToken(token)
}

func (service *authService) CheckRateLimit(clientIP string) error {
	return checkAuthRateLimit(clientIP)
}

// CheckChangePasswordRateLimit bounds password changes by both client IP and
// the presented session token so one stolen session cannot rotate the password
// from many source addresses.
func (service *authService) CheckChangePasswordRateLimit(clientIP, sessionToken string) error {
	if err := checkAuthRateLimit(clientIP); err != nil {
		return err
	}
	sessionToken = strings.TrimSpace(sessionToken)
	if sessionToken == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(sessionToken))
	return checkAuthRateLimit("session:" + hex.EncodeToString(sum[:]))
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

func (service *authService) Init(password string) (string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return "", err
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	if existing != "" {
		defaultSetupTokens.clear(service.server)
		return "", &api.ServiceError{Kind: api.ErrForbidden, Message: "Password has already been set"}
	}
	if password == "" {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "Password cannot be empty"}
	}
	if msg := validatePassword(password); msg != "" {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: msg}
	}
	admin, err := pg.EnsureAdminUser()
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", &api.ServiceError{Message: "Password hashing failed", Cause: err}
	}
	// Primary-key insert resolves races between concurrent setup requests.
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		return "", &api.ServiceError{Message: "Failed to save password", Cause: err}
	}
	if !inserted {
		return "", &api.ServiceError{Kind: api.ErrForbidden, Message: "Password has already been set"}
	}
	if err := pg.SetUserPasswordHash(admin.ID, string(hash)); err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	defaultSetupTokens.clear(service.server)
	token, err := issueSessionToken(service.server, pg, admin, authMethodPassword)
	if err != nil {
		return "", &api.ServiceError{Message: "Failed to generate token", Cause: err}
	}
	return token, nil
}

func (service *authService) Login(username string, password string) (string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return "", err
	}
	user, err := pg.GetUserByUsername(username)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	compareHash := dummyPasswordHash
	hasPassword := user != nil && user.PasswordHash != ""
	if hasPassword {
		compareHash = []byte(user.PasswordHash)
	}
	compareErr := bcrypt.CompareHashAndPassword(compareHash, []byte(password))
	if user == nil || !hasPassword || compareErr != nil {
		return "", &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Incorrect username or password"}
	}
	if user.DisabledAt != nil {
		return "", &api.ServiceError{Kind: api.ErrForbidden, Message: "This account is disabled"}
	}
	token, err := issueSessionToken(service.server, pg, user, authMethodPassword)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	return token, nil
}

func (service *authService) Logout(principal api.Principal) error {
	if principal.SessionID == uuid.Nil || principal.Legacy {
		return nil
	}
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.RevokeSession(principal.SessionID); err != nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	defaultSessionCache.delete(principal.SessionID)
	api.CloseSessionStreams(principal.SessionID)
	return nil
}

func (service *authService) ChangePassword(oldPassword string, newPassword string) error {
	return service.ChangePasswordForPrincipal(Principal{}, oldPassword, newPassword)
}

func (service *authService) ChangePasswordForPrincipal(principal Principal, oldPassword string, newPassword string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if newPassword == "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "New password cannot be empty"}
	}
	if msg := validatePassword(newPassword); msg != "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: msg}
	}
	var user *db.User
	if principal.UserID > 0 {
		user, err = pg.GetUserByID(principal.UserID)
	} else {
		user, err = pg.GetUserByUsername(db.AdminUsername)
	}
	if err != nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	if user == nil || user.PasswordHash == "" {
		return &api.ServiceError{Kind: api.ErrForbidden, Message: "Password not initialized. Set a password first."}
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(oldPassword)); err != nil {
		return &api.ServiceError{Kind: api.ErrForbidden, Message: "Current password is incorrect"}
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return &api.ServiceError{Message: "Password hashing failed", Cause: err}
	}
	changed, err := pg.ChangeUserPassword(user.ID, string(newHash))
	if err != nil {
		return &api.ServiceError{Message: "Failed to save password", Cause: err}
	}
	if changed == nil {
		return &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Unauthorized"}
	}
	defaultSessionCache.deleteUser(user.ID)
	api.CloseUserStreams(user.ID)
	return nil
}
