package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

type slackCaptureRT struct {
	body []byte
}

func (rt *slackCaptureRT) RoundTrip(req *http.Request) (*http.Response, error) {
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	rt.body = raw
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ok")),
		Request:    req,
	}, nil
}

func withSlackTransport(t *testing.T, rt http.RoundTripper) {
	t.Helper()
	old := httpClient
	httpClient = &http.Client{Transport: rt}
	t.Cleanup(func() { httpClient = old })
}

func TestSlackValidateAcceptsOnlyOfficialHosts(t *testing.T) {
	valid := []string{
		"https://hooks.slack.com/services/T000/B000/example-token",
		"https://hooks.slack.com:443/services/T000/B000/abc",
		"https://hooks.slack-gov.com/services/T000/B000/abc",
	}
	for _, raw := range valid {
		if err := (slackChannel{}).Validate(map[string]any{"webhook": raw}); err != nil {
			t.Errorf("%s should be accepted: %v", raw, err)
		}
	}
	invalid := []string{
		"http://hooks.slack.com/services/T/B/secret",
		"https://evil.example/services/T/B/secret",
		"https://hooks.slack.com.evil.example/services/T/B/secret",
		"https://hooks.slack.com/other/T/B/secret",
		"https://hooks.slack.com/services/",
		"https://user:pass@hooks.slack.com/services/T/B/secret",
		"https://hooks.slack.com:8443/services/T/B/secret",
		"ftp://hooks.slack.com/services/T/B/secret",
	}
	for _, raw := range invalid {
		err := (slackChannel{}).Validate(map[string]any{"webhook": raw})
		if err == nil {
			t.Errorf("%s should be rejected", raw)
			continue
		}
		assertNoSecret(t, err.Error(), "secret")
	}
}

func TestSlackSendEscapesAndDisablesUnfurling(t *testing.T) {
	rt := &slackCaptureRT{}
	withSlackTransport(t, rt)
	m := Message{Items: []Item{{
		Severity:  "high",
		Name:      `<!channel> & [click](http://evil)`,
		Summary:   "a < b & c > d",
		Assets:    []string{"a.example.com"},
		DetailURL: "https://imtrex.example.com/function/findings/detail?id=1",
	}}}
	kept, err := (slackChannel{}).Send(context.Background(),
		map[string]any{"webhook": "https://hooks.slack.com/services/T000/B000/SECRETPATH"}, m)
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if kept != 1 {
		t.Fatalf("expected 1 kept item, got %d", kept)
	}
	body := string(rt.body)
	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(rt.body, &payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(payload.Text, "<!channel>") {
		t.Fatalf("raw mention survived: %s", payload.Text)
	}
	for _, want := range []string{"&lt;!channel&gt;", "&amp;", "&lt; b", "&gt; d"} {
		if !strings.Contains(payload.Text, want) {
			t.Errorf("escaped text %q missing from body: %s", want, payload.Text)
		}
	}
	if strings.Contains(body, `"unfurl_links":true`) || strings.Contains(body, `"unfurl_media":true`) {
		t.Fatalf("link unfurling should be disabled: %s", body)
	}
	if !strings.Contains(body, `"unfurl_links":false`) || !strings.Contains(body, `"unfurl_media":false`) {
		t.Fatalf("unfurl flags should be explicitly false: %s", body)
	}
	if !strings.Contains(payload.Text, "https://imtrex.example.com/function/findings/detail?id=1") {
		t.Fatalf("the detail link is missing: %s", payload.Text)
	}
}

func TestSlackDigestPacksUnder3900Characters(t *testing.T) {
	rt := &slackCaptureRT{}
	withSlackTransport(t, rt)
	m := batchMsg(200)
	kept, err := (slackChannel{}).Send(context.Background(),
		map[string]any{"webhook": "https://hooks.slack.com/services/T000/B000/SECRETPATH"}, m)
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("only part should fit, got kept=%d of %d", kept, len(m.Items))
	}
	var payload struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(rt.body, &payload); err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCountInString(payload.Text); n > 3900 {
		t.Fatalf("digest is %d characters, over the 3900 cap", n)
	}
	if !strings.Contains(payload.Text, "remaining") || !strings.Contains(payload.Text, "next message") {
		t.Fatalf("digest should report the remaining items:\n%s", payload.Text)
	}
	if !strings.Contains(payload.Text, "Finding1") {
		t.Fatalf("first item should be present:\n%s", payload.Text)
	}
}

func TestSlackErrorsRedactWebhookPath(t *testing.T) {
	const secret = "SECRETPATH123"
	hook := "https://hooks.slack.com/services/T000/B000/" + secret
	withSlackTransport(t, slackTeamsTestFailingRT{})
	_, err := (slackChannel{}).Send(context.Background(), map[string]any{"webhook": hook},
		Message{Items: []Item{{Severity: "high", Name: "x"}}})
	if err == nil {
		t.Fatal("a failing transport should error")
	}
	assertNoSecret(t, err.Error(), secret)
	if !strings.Contains(err.Error(), "hooks.slack.com") {
		t.Errorf("the redacted host should stay for diagnosis: %v", err)
	}
}

type slackTeamsTestFailingRT struct{}

func (slackTeamsTestFailingRT) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

func TestSlackAppliesConfiguredRenderLimits(t *testing.T) {
	defer SetRenderLimits(DefaultSummaryMaxRunes, DefaultAssetsMaxShown)
	SetRenderLimits(12, 2)
	text := slackItemText(Item{
		Severity: "high",
		Name:     "title",
		Summary:  "0123456789abcdefghij",
		Assets:   []string{"a", "b", "c", "d"},
	})
	if !strings.Contains(text, "0123456789a…") || strings.Contains(text, "abcdefghij") {
		t.Fatalf("summary should be truncated to 12 runes: %s", text)
	}
	if !strings.Contains(text, "and 2 more") {
		t.Fatalf("assets should show the hidden count: %s", text)
	}
}
