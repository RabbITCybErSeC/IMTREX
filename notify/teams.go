package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// teamsMaxPayloadBytes caps the serialized Teams request body below 28 KB, packing digests
	// whole-item by whole-item.
	teamsMaxPayloadBytes = 28000
	teamsHeaderReserve   = 64
)

// teamsChannel implements Microsoft Teams Workflows webhooks using Adaptive Cards.
//
// Workflows URLs live on *.environment.api.powerplatform.com and carry the secret in the sig query
// parameter. Legacy Office 365 connectors and logic.azure.com are rejected; the URL is masked in
// the API and redacted from errors.
type teamsChannel struct{}

func (teamsChannel) Kind() string { return KindTeams }

// Teams Workflows enforces connector rate limits; one message per second is a safe default.
func (teamsChannel) DefaultRatePerMin() int { return 60 }

func (teamsChannel) SecretKeys() []string { return []string{"webhook"} }

func (teamsChannel) DestinationKeys() []string { return []string{"webhook"} }

func (teamsChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("the Microsoft Teams Workflow URL is missing")
	}
	return validateTeamsWorkflowURL(hook)
}

func validateTeamsWorkflowURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid Microsoft Teams Workflow URL: %s", redactRequestTarget(raw))
	}
	host := strings.ToLower(u.Hostname())
	if isLegacyTeamsHost(host) {
		return errors.New("legacy Office 365 connector and logic.azure.com webhook URLs are no longer supported; create a Microsoft Teams Workflow (Workflows -> Post card in a chat or channel) and paste its https://*.environment.api.powerplatform.com/... URL")
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return fmt.Errorf("invalid Microsoft Teams Workflow URL: only https://*.environment.api.powerplatform.com/... is accepted, got %s", redactRequestTarget(raw))
	}
	if !strings.HasSuffix(host, ".environment.api.powerplatform.com") || strings.HasPrefix(host, ".") {
		return fmt.Errorf("invalid Microsoft Teams Workflow URL: only https://*.environment.api.powerplatform.com/... is accepted, got %s", redactRequestTarget(raw))
	}
	return nil
}

func isLegacyTeamsHost(host string) bool {
	return host == "outlook.office.com" ||
		host == "outlook.office365.com" ||
		host == "webhook.office.com" ||
		strings.HasSuffix(host, ".webhook.office.com") ||
		host == "logic.azure.com" ||
		strings.HasSuffix(host, ".logic.azure.com")
}

func (c teamsChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	payload, kept := teamsPayload(m)
	if _, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload); err != nil {
		return 0, err
	}
	return kept, nil
}

// teamsPayload builds the Workflows message envelope and returns the number of whole items packed.
func teamsPayload(m Message) (map[string]any, int) {
	if len(m.Items) == 0 {
		return teamsEnvelope(teamsCard([]any{teamsRichText(teamsRun("Finding notification", true))}, nil)), 0
	}
	if !m.Batch {
		it := m.Items[0]
		body := []any{teamsItemBlock(it, 1, false)}
		var actions []any
		if it.DetailURL != "" {
			actions = append(actions, teamsOpenURL("View details", it.DetailURL))
		}
		return teamsEnvelope(teamsCard(body, actions)), 1
	}

	var actions []any
	if m.HomeURL != "" {
		actions = append(actions, teamsOpenURL("View all in the platform", m.HomeURL))
	}
	build := func(items []Item) map[string]any {
		body := []any{teamsIntroBlock(m, items)}
		for i, it := range items {
			body = append(body, teamsItemBlock(it, i+1, true))
		}
		return teamsEnvelope(teamsCard(body, actions))
	}

	target := teamsMaxPayloadBytes - teamsHeaderReserve
	kept := packJSONItems(m.Items, target, jsonByteLen(build(nil)), func(it Item, idx int) []byte {
		raw, _ := json.Marshal(teamsItemBlock(it, idx+1, true))
		return raw
	})
	payload := build(m.Items[:kept])
	for kept > 1 && jsonByteLen(payload) > target {
		kept--
		payload = build(m.Items[:kept])
	}
	return payload, kept
}

func teamsCard(body []any, actions []any) map[string]any {
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
	}
	if len(actions) > 0 {
		card["actions"] = actions
	}
	return card
}

func teamsEnvelope(card map[string]any) map[string]any {
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     card,
		}},
	}
}

func teamsOpenURL(title, url string) map[string]any {
	return map[string]any{
		"type":  "Action.OpenUrl",
		"title": title,
		"url":   url,
	}
}

func teamsRun(text string, bold bool) map[string]any {
	run := map[string]any{"type": "TextRun", "text": text}
	if bold {
		run["weight"] = "Bolder"
	}
	return run
}

func teamsRichText(runs ...map[string]any) map[string]any {
	inlines := make([]any, 0, len(runs))
	for _, run := range runs {
		inlines = append(inlines, run)
	}
	return map[string]any{"type": "RichTextBlock", "inlines": inlines}
}

func teamsIntroBlock(m Message, items []Item) map[string]any {
	title := fmt.Sprintf("%d new findings", len(m.Items))
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("%d new findings in the last %d minutes", len(m.Items), m.WindowMinutes)
	}
	if extra := len(m.Items) - len(items); extra > 0 {
		title += fmt.Sprintf(" (this message shows the first %d; the remaining %d follow in the next message)", len(items), extra)
	}
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	text := title
	if len(parts) > 0 {
		text += "\n" + strings.Join(parts, " - ")
	}
	return teamsRichText(teamsRun(text, true))
}

// teamsItemBlock renders one finding as TextRun elements only: Teams does not parse Markdown in
// TextRuns, so untrusted titles/summaries cannot become links or spoofed fields. Detail links are
// explicit Action.OpenUrl buttons instead.
func teamsItemBlock(it Item, idx int, digest bool) map[string]any {
	runs := []map[string]any{}
	if digest {
		runs = append(runs, teamsRun(fmt.Sprintf("%d. %s - %s", idx, SeverityLabel(it.Severity), OneLine(it.Title(), 0)), true))
		var extras []string
		if a := assetLine(it.Assets, assetsMaxShown()); a != "" {
			extras = append(extras, a)
		}
		if it.Summary != "" {
			if s := OneLine(it.Summary, summaryMaxRunes()); s != "" {
				extras = append(extras, s)
			}
		}
		if len(extras) > 0 {
			runs = append(runs, teamsRun("\n"+strings.Join(extras, " - "), false))
		}
		return teamsRichText(runs...)
	}

	runs = append(runs, teamsRun(fmt.Sprintf("%s - %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0)), true))
	if it.IsStatusChange() {
		runs = append(runs, teamsRun(fmt.Sprintf("\nStatus change: %s -> %s",
			StatusLabel(it.FromStatus), StatusLabel(it.ToStatus)), false))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		runs = append(runs, teamsRun("\nClass: "+OneLine(it.VulnClass, 0), false))
	}
	if a := assetLine(it.Assets, assetsMaxShown()); a != "" {
		runs = append(runs, teamsRun("\nAssets: "+a, false))
	}
	if it.Summary != "" {
		if s := OneLine(it.Summary, summaryMaxRunes()); s != "" {
			runs = append(runs, teamsRun("\nSummary: "+s, false))
		}
	}
	return teamsRichText(runs...)
}
