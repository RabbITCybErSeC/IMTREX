package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
	"github.com/gin-gonic/gin"
)

const (
	pbUsersCollectionName    = "users"
	settingsCollectionName   = "settings"
	setupCompletedSettingKey = "auth.setup_completed"
	pbClientUserIDKey        = "imtrexUserId"
)

var (
	ErrPBSuperuserToken      = errors.New("superuser tokens are not allowed on the primary listener")
	ErrPBDisabledUser        = errors.New("user account is disabled")
	ErrPBTokenInvalid        = errors.New("invalid pocketbase token")
	errSetupAlreadyCompleted = errors.New("setup is already completed")
	pbRealtimeSweepInterval  = 10 * time.Second
)

type pbAuthInitRequest struct {
	Username   string `json:"username"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	SetupToken string `json:"setup_token"`
}

type pbAuthRateLimitContextKey struct{}

func (runtime *pbRuntime) registerHooks() {
	app := runtime.store

	app.OnRecordAuthWithPasswordRequest().BindFunc(func(event *core.RecordAuthWithPasswordRequestEvent) error {
		if err := enforcePBAuthRateLimit(event.RequestEvent); err != nil {
			return err
		}
		if isPBUserDisabled(event.Record) && event.Record.ValidatePassword(event.Password) {
			return event.ForbiddenError("This account is disabled", nil)
		}
		return event.Next()
	})

	app.OnRecordAuthRefreshRequest().BindFunc(func(event *core.RecordAuthRefreshRequestEvent) error {
		if err := enforcePBAuthRateLimit(event.RequestEvent); err != nil {
			return err
		}
		if isPBUserDisabled(event.Record) {
			return event.ForbiddenError("This account is disabled", nil)
		}
		return event.Next()
	})

	app.OnRecordAuthRequest().BindFunc(func(event *core.RecordAuthRequestEvent) error {
		if err := enforcePBAuthRateLimit(event.RequestEvent); err != nil {
			return err
		}
		if isPBUserDisabled(event.Record) {
			return event.ForbiddenError("This account is disabled", nil)
		}
		return event.Next()
	})

	app.OnRealtimeConnectRequest().BindFunc(func(event *core.RealtimeConnectRequestEvent) error {
		if event.Auth != nil && event.Auth.Collection().Name == pbUsersCollectionName && event.Client != nil {
			event.Client.Set(pbClientUserIDKey, event.Auth.Id)
		}
		return event.Next()
	})

	app.OnRecordUpdate(pbUsersCollectionName).BindFunc(func(event *core.RecordEvent) error {
		original := event.Record.Original()
		if original.GetString("disabled_at") != event.Record.GetString("disabled_at") &&
			original.TokenKey() == event.Record.TokenKey() {
			event.Record.RefreshTokenKey()
		}
		return event.Next()
	})

	app.OnRecordAfterUpdateSuccess(pbUsersCollectionName).BindFunc(func(event *core.RecordEvent) error {
		runtime.revokeIfUserChanged(event.Record)
		return event.Next()
	})

	app.OnRecordAfterDeleteSuccess(pbUsersCollectionName).BindFunc(func(event *core.RecordEvent) error {
		runtime.revokeClientState(event.Record.Id)
		return event.Next()
	})
}

func (runtime *pbRuntime) revokeIfUserChanged(record *core.Record) {
	if record == nil {
		return
	}
	original := record.Original()
	changed := original.TokenKey() != record.TokenKey() ||
		original.GetString("disabled_at") != record.GetString("disabled_at") ||
		original.GetString("password:hash") != record.GetString("password:hash")
	if changed {
		runtime.revokeClientState(record.Id)
	}
}

func (runtime *pbRuntime) verifyUsersToken(token string) (*core.Record, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, ErrPBTokenInvalid
	}
	record, err := runtime.store.FindAuthRecordByToken(token, core.TokenTypeAuth)
	if err != nil || record == nil {
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPBTokenInvalid, err)
		}
		return nil, ErrPBTokenInvalid
	}
	if record.IsSuperuser() || record.Collection().Name == core.CollectionNameSuperusers {
		return nil, ErrPBSuperuserToken
	}
	if record.Collection().Name != pbUsersCollectionName {
		return nil, ErrPBTokenInvalid
	}
	if isPBUserDisabled(record) {
		return nil, ErrPBDisabledUser
	}
	return record, nil
}

func (runtime *pbRuntime) verifySuperuserToken(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	record, err := runtime.store.FindAuthRecordByToken(token, core.TokenTypeAuth)
	return err == nil && record != nil && record.IsSuperuser()
}

func (runtime *pbRuntime) authenticateToken(token string) (Principal, error) {
	record, err := runtime.verifyUsersToken(token)
	if err != nil {
		if errors.Is(err, ErrPBSuperuserToken) {
			return Principal{}, &api.ServiceError{Kind: api.ErrForbidden, Message: "superuser tokens are not allowed"}
		}
		return Principal{}, invalidTokenError()
	}
	now := time.Now().UTC()
	return Principal{
		UserID:     record.Id,
		Username:   record.GetString("username"),
		AuthMethod: "pocketbase",
		IssuedAt:   now,
		ExpiresAt:  now.Add(record.Collection().AuthToken.DurationTime()),
	}, nil
}

func (runtime *pbRuntime) rejectSuperuserMiddleware() gin.HandlerFunc {
	return func(ginCtx *gin.Context) {
		request := ginCtx.Request
		if request == nil || request.URL == nil {
			ginCtx.Next()
			return
		}
		location := request.URL.Path
		if !strings.HasPrefix(location, "/api/") && !strings.HasPrefix(location, "/pb/api/") {
			ginCtx.Next()
			return
		}
		token := pbRequestToken(request)
		if token == "" || !runtime.verifySuperuserToken(token) {
			ginCtx.Next()
			return
		}
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrForbidden, Message: ErrPBSuperuserToken.Error()})
		ginCtx.Abort()
	}
}

func (runtime *pbRuntime) registerAuthRoutes(engine *gin.Engine) {
	engine.GET("/api/auth/status", runtime.authStatus)
	engine.POST("/api/auth/init", runtime.authInit)
	engine.POST("/api/auth/change-password", runtime.authChangePassword)
	engine.POST("/api/auth/logout", runtime.authLogout)
	engine.GET("/api/me", runtime.me)
}

func (runtime *pbRuntime) authStatus(ginCtx *gin.Context) {
	initialized, err := runtime.initialized()
	if err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err})
		return
	}
	if initialized {
		defaultSetupTokens.clear(runtime.server)
	} else {
		issueSetupToken(runtime.server)
	}
	api.WriteJSON(ginCtx, http.StatusOK, map[string]any{"initialized": initialized})
}

func (runtime *pbRuntime) authInit(ginCtx *gin.Context) {
	if err := checkAuthRateLimit(api.RemoteClientIP(ginCtx.Request)); err != nil {
		api.WriteError(ginCtx, err)
		return
	}
	initialized, err := runtime.initialized()
	if err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnavailable, Message: errDataSourceUnavailable, Cause: err})
		return
	}
	if initialized {
		defaultSetupTokens.clear(runtime.server)
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrForbidden, Message: "Setup has already been completed"})
		return
	}
	issueSetupToken(runtime.server)

	var request pbAuthInitRequest
	if err := api.BindJSON(ginCtx, maxAuthBodyBytes, &request); err != nil {
		if errors.Is(err, api.ErrTooLarge) {
			api.WriteError(ginCtx, err)
			return
		}
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrValidation, Message: "Invalid request format", Cause: err})
		return
	}
	if !runtime.verifySetupToken(request.SetupToken) {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrForbidden, Message: "a valid setup token is required"})
		return
	}
	username := strings.TrimSpace(request.Username)
	if username == "" {
		username = db.AdminUsername
	}
	if message := validatePassword(request.Password); message != "" {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrValidation, Message: message})
		return
	}
	token, err := runtime.completeSetup(username, strings.TrimSpace(request.Email), request.Password)
	if err != nil {
		if errors.Is(err, errSetupAlreadyCompleted) {
			api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrForbidden, Message: "Setup has already been completed"})
			return
		}
		var serviceErr *api.ServiceError
		if errors.As(err, &serviceErr) {
			api.WriteError(ginCtx, serviceErr)
			return
		}
		api.WriteError(ginCtx, &api.ServiceError{Message: "Failed to initialize setup", Cause: err})
		return
	}
	defaultSetupTokens.clear(runtime.server)
	api.WriteJSON(ginCtx, http.StatusOK, map[string]any{"token": token})
}

func (runtime *pbRuntime) completeSetup(username, email, password string) (string, error) {
	usersCollection, err := runtime.store.FindCachedCollectionByNameOrId(pbUsersCollectionName)
	if err != nil {
		return "", fmt.Errorf("find %s collection: %w", pbUsersCollectionName, err)
	}
	user := core.NewRecord(usersCollection)
	user.Set("username", username)
	user.Set("password", password)
	user.Set("source", "local")
	user.Set("break_glass", true)
	if email != "" {
		user.Set("email", email)
	}
	if err := runtime.store.Validate(user); err != nil {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "Invalid setup data", Cause: err}
	}

	var token string
	err = runtime.store.RunInTransaction(func(txApp core.App) error {
		settingsCollection, err := txApp.FindCachedCollectionByNameOrId(settingsCollectionName)
		if err != nil {
			return err
		}
		sentinel := core.NewRecord(settingsCollection)
		sentinel.Set("key", setupCompletedSettingKey)
		sentinel.Set("value", time.Now().UTC().Format(time.RFC3339Nano))
		if err := txApp.Save(sentinel); err != nil {
			completed, countErr := pbSetupCompleted(txApp)
			if countErr == nil && completed {
				return errSetupAlreadyCompleted
			}
			return err
		}
		if err := txApp.Save(user); err != nil {
			return err
		}
		createdToken, err := user.NewAuthToken()
		if err != nil {
			return err
		}
		token = createdToken
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (runtime *pbRuntime) authChangePassword(ginCtx *gin.Context) {
	clientIP := api.RemoteClientIP(ginCtx.Request)
	if err := checkAuthRateLimit(clientIP); err != nil {
		api.WriteError(ginCtx, err)
		return
	}
	token := pbRequestToken(ginCtx.Request)
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		if err := checkAuthRateLimit("session:" + hex.EncodeToString(sum[:])); err != nil {
			api.WriteError(ginCtx, err)
			return
		}
	}
	var request struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := api.BindJSON(ginCtx, 4<<10, &request); err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrValidation, Message: "Invalid request format", Cause: err})
		return
	}
	if request.NewPassword == "" {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrValidation, Message: "New password cannot be empty"})
		return
	}
	if message := validatePassword(request.NewPassword); message != "" {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrValidation, Message: message})
		return
	}
	record, err := runtime.verifyUsersToken(pbRequestToken(ginCtx.Request))
	if err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Unauthorized", Cause: err})
		return
	}
	if !record.ValidatePassword(request.OldPassword) {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrForbidden, Message: "Current password is incorrect"})
		return
	}
	if err := runtime.store.RunInTransaction(func(txApp core.App) error {
		current, err := txApp.FindRecordById(pbUsersCollectionName, record.Id)
		if err != nil {
			return err
		}
		current.Set("password", request.NewPassword)
		current.RefreshTokenKey()
		return txApp.Save(current)
	}); err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Message: "Failed to save password", Cause: err})
		return
	}
	runtime.revokeClientState(record.Id)
	api.WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (runtime *pbRuntime) authLogout(ginCtx *gin.Context) {
	if _, ok := api.PrincipalFromContext(ginCtx); !ok {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Unauthorized"})
		return
	}
	record, err := runtime.verifyUsersToken(pbRequestToken(ginCtx.Request))
	if err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Unauthorized"})
		return
	}
	if err := runtime.revokeUserSessions(record.Id); err != nil {
		api.WriteError(ginCtx, &api.ServiceError{Message: "Failed to revoke session", Cause: err})
		return
	}
	ginCtx.Status(http.StatusNoContent)
}

func (runtime *pbRuntime) me(ginCtx *gin.Context) {
	principal, ok := api.PrincipalFromContext(ginCtx)
	if !ok {
		api.WriteError(ginCtx, &api.ServiceError{Kind: api.ErrUnauthorized, Message: "Unauthorized"})
		return
	}
	api.WriteJSON(ginCtx, http.StatusOK, principal)
}

func (runtime *pbRuntime) initialized() (bool, error) {
	return pbSetupCompleted(runtime.store)
}

func pbSetupCompleted(app core.App) (bool, error) {
	collection, err := app.FindCachedCollectionByNameOrId(settingsCollectionName)
	if err != nil {
		return false, err
	}
	count, err := app.CountRecords(collection, dbx.HashExp{"key": setupCompletedSettingKey})
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (runtime *pbRuntime) ensurePBSetupToken() error {
	initialized, err := runtime.initialized()
	if err != nil {
		return fmt.Errorf("check setup state: %w", err)
	}
	if initialized {
		defaultSetupTokens.clear(runtime.server)
		return nil
	}
	issueSetupToken(runtime.server)
	return nil
}

func (runtime *pbRuntime) verifySetupToken(token string) bool {
	expected := defaultSetupTokens.get(runtime.server)
	provided := strings.TrimSpace(token)
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

func (runtime *pbRuntime) applyPBAuthGuards(ginCtx *gin.Context) error {
	request := ginCtx.Request
	if request == nil {
		return nil
	}
	if request.ContentLength > maxAuthBodyBytes {
		return &api.ServiceError{Kind: api.ErrTooLarge, Message: "the request body is too large"}
	}
	if !pbAuthRateLimitChecked(request.Context()) {
		if err := checkAuthRateLimit(api.RemoteClientIP(request)); err != nil {
			return err
		}
		request = request.WithContext(context.WithValue(request.Context(), pbAuthRateLimitContextKey{}, true))
	}
	if request.Body != nil {
		request.Body = http.MaxBytesReader(ginCtx.Writer, request.Body, maxAuthBodyBytes)
	}
	ginCtx.Request = request
	return nil
}

func enforcePBAuthRateLimit(event *core.RequestEvent) error {
	if event == nil || event.Request == nil || pbAuthRateLimitChecked(event.Request.Context()) {
		return nil
	}
	if err := checkAuthRateLimit(api.RemoteClientIP(event.Request)); err != nil {
		message := "Too many authentication attempts. Please try again later."
		var serviceErr *api.ServiceError
		if errors.As(err, &serviceErr) {
			if serviceErr.Message != "" {
				message = serviceErr.Message
			}
			if event.Response != nil && serviceErr.RetryAfterSeconds > 0 {
				event.Response.Header().Set("Retry-After", strconv.Itoa(serviceErr.RetryAfterSeconds))
			}
		}
		return event.TooManyRequestsError(message, nil)
	}
	event.Request = event.Request.WithContext(context.WithValue(event.Request.Context(), pbAuthRateLimitContextKey{}, true))
	return nil
}

func pbAuthRateLimitChecked(ctx context.Context) bool {
	checked, _ := ctx.Value(pbAuthRateLimitContextKey{}).(bool)
	return checked
}

func (server *Server) RevokePBUserSessions(userID string) error {
	if server == nil || server.pb == nil {
		return errors.New("pocketbase is not attached")
	}
	return server.pb.revokeUserSessions(userID)
}

func (runtime *pbRuntime) revokeUserSessions(userID string) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return errors.New("user id is required")
	}
	record, err := runtime.store.FindRecordById(pbUsersCollectionName, userID)
	if err == nil {
		record.RefreshTokenKey()
		if err := runtime.store.Save(record); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	runtime.revokeClientState(userID)
	return nil
}

func (runtime *pbRuntime) revokeClientState(userID string) {
	defaultSessionCache.clear()
	api.CloseUserStreams(userID)
	runtime.unregisterRealtimeClients(userID)
}

func (runtime *pbRuntime) unregisterRealtimeClients(userID string) {
	broker := runtime.store.SubscriptionsBroker()
	if broker == nil {
		return
	}
	for clientID, client := range broker.Clients() {
		if pbClientMatchesUser(client, userID) {
			broker.Unregister(clientID)
		}
	}
}

func pbClientMatchesUser(client subscriptions.Client, userID string) bool {
	if client == nil {
		return false
	}
	if value, ok := client.Get(pbClientUserIDKey).(string); ok && value == userID {
		return true
	}
	authRecord, _ := client.Get(apis.RealtimeClientAuthKey).(*core.Record)
	return authRecord != nil && authRecord.Collection().Name == pbUsersCollectionName && authRecord.Id == userID
}

func pbClientUserID(client subscriptions.Client) string {
	if client == nil {
		return ""
	}
	if value, ok := client.Get(pbClientUserIDKey).(string); ok && value != "" {
		return value
	}
	authRecord, _ := client.Get(apis.RealtimeClientAuthKey).(*core.Record)
	if authRecord != nil && authRecord.Collection().Name == pbUsersCollectionName {
		return authRecord.Id
	}
	return ""
}

func (runtime *pbRuntime) runRealtimeSweep(ctx context.Context) {
	if pbRealtimeSweepInterval <= 0 {
		return
	}
	ticker := time.NewTicker(pbRealtimeSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runtime.sweepRealtimeClients()
		}
	}
}

func (runtime *pbRuntime) sweepRealtimeClients() {
	broker := runtime.store.SubscriptionsBroker()
	if broker == nil {
		return
	}
	for clientID, client := range broker.Clients() {
		userID := pbClientUserID(client)
		if userID == "" {
			continue
		}
		fresh, err := runtime.store.FindRecordById(pbUsersCollectionName, userID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				broker.Unregister(clientID)
			}
			continue
		}
		authRecord, _ := client.Get(apis.RealtimeClientAuthKey).(*core.Record)
		tokenChanged := authRecord != nil && authRecord.TokenKey() != fresh.TokenKey()
		if isPBUserDisabled(fresh) || tokenChanged {
			broker.Unregister(clientID)
		}
	}
}

func isPBUserDisabled(record *core.Record) bool {
	if record == nil || record.Collection() == nil || record.Collection().Name != pbUsersCollectionName {
		return false
	}
	return strings.TrimSpace(record.GetString("disabled_at")) != ""
}
