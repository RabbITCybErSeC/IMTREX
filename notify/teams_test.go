package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type teamsCaptureRT struct {
	body []byte
}

func (rt *teamsCaptureRT) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	rt.body = raw
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func withTeamsTransport(t *testing.T, rt http.RoundTripper) {
	t.Helper()
	old := httpClient
	httpClient = &http.Client{Transport: rt}
	t.Cleanup(func() { httpClient = old })
}

func TestTeamsValidateWorkflowsHostOnly(t *testing.T) {
	valid := []string{
		"https://env123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=secret",
		"https://default-123.europe.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/abc",
	}
	for _, raw := range valid {
		if err := (teamsChannel{}).Validate(map[string]any{"webhook": raw}); err != nil {
			t.Errorf("%s should be accepted: %v", raw, err)
		}
	}

	legacy := []string{
		"https://outlook.office.com/webhook/abc@tenant/IncomingWebhook/def/secret",
		"https://outlook.office365.com/webhook/abc/secret",
		"https://tenant.webhook.office.com/webhookb2/abc/secret",
		"https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual?api-version=1&sig=secret",
	}
	for _, raw := range legacy {
		err := (teamsChannel{}).Validate(map[string]any{"webhook": raw})
		if err == nil {
			t.Errorf("%s should be rejected as legacy", raw)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), "workflows") || !strings.Contains(err.Error(), "Office 365") {
			t.Errorf("legacy error should explain Workflows setup, got %v", err)
		}
		assertNoSecret(t, err.Error(), "secret")
	}

	invalid := []string{
		"http://env.environment.api.powerplatform.com/workflows/abc",
		"https://evil.example/workflows/abc?sig=secret",
		"https://environment.api.powerplatform.com/workflows/abc?sig=secret",
		"https://env.environment.api.powerplatform.com.evil.example/workflows/abc?sig=secret",
		"https://user:pass@env.environment.api.powerplatform.com/workflows/abc?sig=secret",
		"https://env.environment.api.powerplatform.com:8443/workflows/abc?sig=secret",
	}
	for _, raw := range invalid {
		err := (teamsChannel{}).Validate(map[string]any{"webhook": raw})
		if err == nil {
			t.Errorf("%s should be rejected", raw)
			continue
		}
		assertNoSecret(t, err.Error(), "secret")
	}
}

func TestTeamsSendRendersAdaptiveCardTextRuns(t *testing.T) {
	rt := &teamsCaptureRT{}
	withTeamsTransport(t, rt)
	m := Message{Items: []Item{{
		Severity:  "high",
		Name:      `[click](http://evil) <!channel>`,
		Summary:   "a & b < c",
		Assets:    []string{"a.example.com"},
		DetailURL: "https://imtrex.example.com/function/findings/detail?id=1",
	}}}
	kept, err := (teamsChannel{}).Send(context.Background(),
		map[string]any{"webhook": "https://env.environment.api.powerplatform.com/workflows/abc?sig=SECRETSIG"}, m)
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if kept != 1 {
		t.Fatalf("expected 1 kept item, got %d", kept)
	}
	raw := string(rt.body)
	if strings.Contains(raw, `"TextBlock"`) {
		t.Fatalf("Markdown-capable TextBlock must not be used: %s", raw)
	}
	if !strings.Contains(raw, `"TextRun"`) || !strings.Contains(raw, `"RichTextBlock"`) {
		t.Fatalf("the card should render with TextRun elements: %s", raw)
	}
	if !strings.Contains(raw, `"Action.OpenUrl"`) || !strings.Contains(raw, "https://imtrex.example.com/function/findings/detail?id=1") {
		t.Fatalf("the detail link should be an explicit Action.OpenUrl: %s", raw)
	}
	// TextRun text is plain text, so untrusted markdown remains literal rather than becoming a link.
	if !strings.Contains(raw, `[click](http://evil)`) {
		t.Fatalf("title text was unexpectedly interpreted: %s", raw)
	}
	var payload map[string]any
	if err := json.Unmarshal(rt.body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["type"] != "message" {
		t.Fatalf("expected a Workflows message envelope, got %v", payload["type"])
	}
	attachments, _ := payload["attachments"].([]any)
	if len(attachments) != 1 {
		t.Fatalf("expected one attachment, got %v", payload["attachments"])
	}
	att, _ := attachments[0].(map[string]any)
	if att["contentType"] != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("wrong attachment content type: %v", att["contentType"])
	}
}

func TestTeamsDigestPacksUnder28KB(t *testing.T) {
	rt := &teamsCaptureRT{}
	withTeamsTransport(t, rt)
	m := batchMsg(500)
	kept, err := (teamsChannel{}).Send(context.Background(),
		map[string]any{"webhook": "https://env.environment.api.powerplatform.com/workflows/abc?sig=SECRETSIG"}, m)
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("only part should fit, got kept=%d of %d", kept, len(m.Items))
	}
	if len(rt.body) > teamsMaxPayloadBytes {
		t.Fatalf("serialized payload is %d bytes, over the 28 KB cap", len(rt.body))
	}
	raw := string(rt.body)
	if !strings.Contains(raw, "remaining") || !strings.Contains(raw, "next message") {
		t.Fatalf("digest should report the remaining items")
	}
	if !strings.Contains(raw, "Finding1") {
		t.Fatalf("first item should be present")
	}
}

func TestTeamsErrorsRedactSignature(t *testing.T) {
	const secret = "SECRETSIG123456"
	hook := "https://env.environment.api.powerplatform.com/workflows/abc?sig=" + secret
	withTeamsTransport(t, slackTeamsTestFailingRT{})
	_, err := (teamsChannel{}).Send(context.Background(), map[string]any{"webhook": hook},
		Message{Items: []Item{{Severity: "high", Name: "x"}}})
	if err == nil {
		t.Fatal("a failing transport should error")
	}
	assertNoSecret(t, err.Error(), secret)
	if !strings.Contains(err.Error(), "environment.api.powerplatform.com") {
		t.Errorf("the redacted host should stay for diagnosis: %v", err)
	}
}

func TestTeamsAppliesConfiguredRenderLimits(t *testing.T) {
	defer SetRenderLimits(DefaultSummaryMaxRunes, DefaultAssetsMaxShown)
	SetRenderLimits(10, 1)
	raw, _ := json.Marshal(teamsItemBlock(Item{
		Severity: "high",
		Name:     "title",
		Summary:  "0123456789abcdefghij",
		Assets:   []string{"a", "b", "c"},
	}, 1, false))
	text := string(raw)
	if strings.Contains(text, "abcdefghij") || !strings.Contains(text, "012345678…") {
		t.Fatalf("summary should be truncated to 10 runes: %s", text)
	}
	if !strings.Contains(text, "and 2 more") {
		t.Fatalf("assets should show the hidden count: %s", text)
	}
}
