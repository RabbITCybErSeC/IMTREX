package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type mockNotifyService struct {
	metaFn           func(ctx context.Context) (map[string]any, error)
	listChannelsFn   func(ctx context.Context) (any, error)
	createChannelFn  func(ctx context.Context, req NotifyChannelRequest) (int64, error)
	updateChannelFn  func(ctx context.Context, id int64, req NotifyChannelRequest) (int64, error)
	deleteChannelFn  func(ctx context.Context, id int64) error
	testChannelFn    func(ctx context.Context, id int64) (int64, error)
	listDeliveriesFn func(ctx context.Context, state, eventKind string, channelID int64, page, pageSize int) (any, int64, error)
	retryDeliveryFn  func(ctx context.Context, id int64) error
}

func (mock *mockNotifyService) Meta(ctx context.Context) (map[string]any, error) {
	if mock.metaFn != nil {
		return mock.metaFn(ctx)
	}
	return map[string]any{"enabled": true}, nil
}

func (mock *mockNotifyService) ListChannels(ctx context.Context) (any, error) {
	if mock.listChannelsFn != nil {
		return mock.listChannelsFn(ctx)
	}
	return []string{}, nil
}

func (mock *mockNotifyService) CreateChannel(ctx context.Context, req NotifyChannelRequest) (int64, error) {
	if mock.createChannelFn != nil {
		return mock.createChannelFn(ctx, req)
	}
	return 1, nil
}

func (mock *mockNotifyService) UpdateChannel(ctx context.Context, id int64, req NotifyChannelRequest) (int64, error) {
	if mock.updateChannelFn != nil {
		return mock.updateChannelFn(ctx, id, req)
	}
	return id, nil
}

func (mock *mockNotifyService) DeleteChannel(ctx context.Context, id int64) error {
	if mock.deleteChannelFn != nil {
		return mock.deleteChannelFn(ctx, id)
	}
	return nil
}

func (mock *mockNotifyService) TestChannel(ctx context.Context, id int64) (int64, error) {
	if mock.testChannelFn != nil {
		return mock.testChannelFn(ctx, id)
	}
	return 42, nil
}

func (mock *mockNotifyService) ListDeliveries(ctx context.Context, state, eventKind string, channelID int64, page, pageSize int) (any, int64, error) {
	if mock.listDeliveriesFn != nil {
		return mock.listDeliveriesFn(ctx, state, eventKind, channelID, page, pageSize)
	}
	return []string{}, 0, nil
}

func (mock *mockNotifyService) RetryDelivery(ctx context.Context, id int64) error {
	if mock.retryDeliveryFn != nil {
		return mock.retryDeliveryFn(ctx, id)
	}
	return nil
}

func TestNotifyRoutes(t *testing.T) {
	service := &mockNotifyService{
		testChannelFn: func(_ context.Context, id int64) (int64, error) {
			if id == 99 {
				return 0, &ServiceError{Kind: ErrUpstream, Message: "webhook returned 500"}
			}
			return 25, nil
		},
		listDeliveriesFn: func(_ context.Context, state, eventKind string, channelID int64, page, pageSize int) (any, int64, error) {
			if state != "failed" || eventKind != "finding" || channelID != 7 || page != 2 || pageSize != 10 {
				t.Fatalf("unexpected ListDeliveries args: state=%q event=%q channel=%d page=%d size=%d", state, eventKind, channelID, page, pageSize)
			}
			return []map[string]any{{"id": 1, "finding_id": "42"}}, 1, nil
		},
		deleteChannelFn: func(_ context.Context, id int64) error {
			if id == 404 {
				return &ServiceError{Kind: ErrNotFound, Message: "the notification channel does not exist"}
			}
			return nil
		},
	}
	engine := NewRouter(RouterConfig{AuthVerifier: alwaysAllowAuth{}})
	NewNotifyHandler(service).RegisterRoutes(engine)

	cases := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantField  string
	}{
		{name: "meta", method: http.MethodGet, target: "/api/notify/meta", wantStatus: http.StatusOK, wantField: "enabled"},
		{name: "list channels", method: http.MethodGet, target: "/api/notify/channels", wantStatus: http.StatusOK, wantField: "channels"},
		{name: "create channel", method: http.MethodPost, target: "/api/notify/channels", body: `{"name":"ops","kind":"webhook"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "patch channel", method: http.MethodPatch, target: "/api/notify/channels/5", body: `{"name":"ops2"}`, wantStatus: http.StatusOK, wantField: "id"},
		{name: "delete channel ok", method: http.MethodDelete, target: "/api/notify/channels/5", wantStatus: http.StatusOK, wantField: "ok"},
		{name: "delete channel not found", method: http.MethodDelete, target: "/api/notify/channels/404", wantStatus: http.StatusNotFound, wantField: "error"},
		{name: "test channel ok", method: http.MethodPost, target: "/api/notify/channels/5/test", wantStatus: http.StatusOK, wantField: "latency_ms"},
		{name: "test channel upstream 502", method: http.MethodPost, target: "/api/notify/channels/99/test", wantStatus: http.StatusBadGateway, wantField: "error"},
		{name: "list deliveries", method: http.MethodGet, target: "/api/notify/deliveries?state=failed&event_kind=finding&channel_id=7&page=2&page_size=10", wantStatus: http.StatusOK, wantField: "deliveries"},
		{name: "retry delivery", method: http.MethodPost, target: "/api/notify/deliveries/8/retry", wantStatus: http.StatusOK, wantField: "ok"},
		{name: "retry delivery invalid id", method: http.MethodPost, target: "/api/notify/deliveries/bad/retry", wantStatus: http.StatusBadRequest, wantField: "error"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var bodyReader *bytes.Buffer
			if testCase.body != "" {
				bodyReader = bytes.NewBufferString(testCase.body)
			} else {
				bodyReader = &bytes.Buffer{}
			}
			req := httptest.NewRequest(testCase.method, testCase.target, bodyReader)
			req.Header.Set("Authorization", "Bearer valid")
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, req)

			if recorder.Code != testCase.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, testCase.wantStatus, recorder.Body.String())
			}
			var decoded map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode json: %v", err)
			}
			if _, ok := decoded[testCase.wantField]; !ok {
				t.Fatalf("missing field %q in %v", testCase.wantField, decoded)
			}
		})
	}
}
