package server

import (
	"math"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"golang.org/x/crypto/bcrypt"
)

type authService struct {
	server *Server
}

func newAuthService(server *Server) *authService {
	return &authService{server: server}
}

func (service *authService) Status() (bool, error) {
	pg, err := service.requirePG()
	if err != nil {
		return false, err
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		return false, &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	return hash != "", nil
}

func (service *authService) CheckRateLimit(clientIP string) error {
	allowed, retryAfter := defaultAuthLimiter.allow(clientIP, time.Now())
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
	pg, err := service.requirePG()
	if err != nil {
		return "", err
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	if existing != "" {
		return "", &api.ServiceError{Kind: api.ErrForbidden, Message: "Password has already been set"}
	}
	if password == "" {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "Password cannot be empty"}
	}
	if msg := validatePassword(password); msg != "" {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: msg}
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
	token, err := signJWTForVersion(service.server.jwtKey, service.server.currentTokenVersion())
	if err != nil {
		return "", &api.ServiceError{Message: "Failed to generate token", Cause: err}
	}
	return token, nil
}

func (service *authService) Login(username string, password string) (string, error) {
	pg, err := service.requirePG()
	if err != nil {
		return "", err
	}
	if username != "IMTREX" {
		return "", &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Incorrect username or password"}
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	if !ok || hash == "" {
		return "", &api.ServiceError{Kind: api.ErrForbidden, Message: "Password not initialized. Set a password first."}
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return "", &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Incorrect username or password"}
	}
	token, err := signJWTForVersion(service.server.jwtKey, service.server.currentTokenVersion())
	if err != nil {
		return "", &api.ServiceError{Message: "Failed to generate token", Cause: err}
	}
	return token, nil
}

func (service *authService) ChangePassword(oldPassword string, newPassword string) error {
	pg, err := service.requirePG()
	if err != nil {
		return err
	}
	if newPassword == "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "New password cannot be empty"}
	}
	if msg := validatePassword(newPassword); msg != "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: msg}
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err}
	}
	if !ok || hash == "" {
		return &api.ServiceError{Kind: api.ErrForbidden, Message: "Password not initialized. Set a password first."}
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(oldPassword)); err != nil {
		return &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Current password is incorrect"}
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return &api.ServiceError{Message: "Password hashing failed", Cause: err}
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		return &api.ServiceError{Message: "Failed to save password", Cause: err}
	}
	service.server.bumpTokenVersion(pg)
	return nil
}

func (service *authService) requirePG() (*db.DB, error) {
	if service.server == nil || service.server.m == nil || service.server.m.PG() == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable}
	}
	return service.server.m.PG(), nil
}
