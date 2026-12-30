package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// slackMaxMessageChars keeps a Slack message under the platform's 4,000-character text cap,
	// packing digests by whole finding item.
	slackMaxMessageChars = 3900
	slackReservedRunes   = 320
)

// slackChannel implements the Slack Incoming Webhook.
//
// The webhook URL is itself the credential, so only the official Slack and GovSlack hosts are
// accepted and the URL is masked in the API and redacted from error messages.
type slackChannel struct{}

func (slackChannel) Kind() string { return KindSlack }

// Slack recommends at most one message per second per webhook.
func (slackChannel) DefaultRatePerMin() int { return 60 }

func (slackChannel) SecretKeys() []string { return []string{"webhook"} }

func (slackChannel) DestinationKeys() []string { return []string{"webhook"} }

func (slackChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("the Slack Webhook URL is missing")
	}
	return validateSlackWebhookURL(hook)
}

func validateSlackWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid Slack Webhook URL: %s", redactRequestTarget(raw))
	}
	if !strings.EqualFold(u.Scheme, "https") || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return fmt.Errorf("invalid Slack Webhook URL: only https://hooks.slack.com/services/... (or https://hooks.slack-gov.com/services/...) is accepted, got %s", redactRequestTarget(raw))
	}
	host := strings.ToLower(u.Hostname())
	if host != "hooks.slack.com" && host != "hooks.slack-gov.com" {
		return fmt.Errorf("invalid Slack Webhook URL: only https://hooks.slack.com/services/... (or https://hooks.slack-gov.com/services/...) is accepted, got %s", redactRequestTarget(raw))
	}
	if !strings.HasPrefix(u.Path, "/services/") || strings.TrimPrefix(u.Path, "/services/") == "" {
		return fmt.Errorf("invalid Slack Webhook URL: the path must start with /services/, got %s", redactRequestTarget(raw))
	}
	return nil
}

func (c slackChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	text, kept := slackBody(m)
	payload := map[string]any{
		"text":         text,
		"unfurl_links": false,
		"unfurl_media": false,
	}
	if _, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload); err != nil {
		return 0, err
	}
	return kept, nil
}

// slackBody renders the Slack mrkdwn body and returns it plus the number of whole items actually packed.
func slackBody(m Message) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		return TruncateRunes(slackItemText(m.Items[0]), slackMaxMessageChars), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n<%s|View all in the platform>", slackEscape(m.HomeURL))
	}
	kept := packItemCount(m.Items, slackMaxMessageChars, slackReservedRunes, footer, runeSize, func(it Item, idx int) string {
		return slackBatchLine(it, idx+1) + "\n"
	})
	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(slackBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		b.WriteString(slackBatchLine(it, i+1))
		b.WriteString("\n")
	}
	b.WriteString(footer)
	return TruncateRunes(b.String(), slackMaxMessageChars), kept
}

func slackItemText(it Item) string {
	line := fmt.Sprintf("*%s - %s*", slackEscape(SeverityLabel(it.Severity)), slackEscape(OneLine(it.Title(), 0)))
	if it.IsStatusChange() {
		line += fmt.Sprintf("\n*Status change*: %s -> %s",
			slackEscape(StatusLabel(it.FromStatus)), slackEscape(StatusLabel(it.ToStatus)))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		line += "\n*Class*: " + slackEscape(OneLine(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, assetsMaxShown()); a != "" {
		line += "\n*Assets*: " + slackEscape(a)
	}
	if it.Summary != "" {
		if s := slackEscape(OneLine(it.Summary, summaryMaxRunes())); s != "" {
			line += "\n*Summary*: " + s
		}
	}
	if it.DetailURL != "" {
		line += fmt.Sprintf("\n<%s|View details>", slackEscape(it.DetailURL))
	}
	return line
}

func slackBatchLine(it Item, idx int) string {
	line := fmt.Sprintf("%d. *%s - %s*", idx, slackEscape(SeverityLabel(it.Severity)), slackEscape(OneLine(it.Title(), 0)))
	var extras []string
	if a := assetLine(it.Assets, assetsMaxShown()); a != "" {
		extras = append(extras, slackEscape(a))
	}
	if it.Summary != "" {
		if s := slackEscape(OneLine(it.Summary, summaryMaxRunes())); s != "" {
			extras = append(extras, s)
		}
	}
	if len(extras) > 0 {
		line += " - " + strings.Join(extras, " - ")
	}
	return line
}

func slackBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "*%d new findings in the last %d minutes*", total, m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, "*%d new findings*", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, " (this message shows the first %d; the remaining %d follow in the next message)", len(items), extra)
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
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " - "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// slackEscape escapes the three characters Slack treats as mrkdwn control syntax, preventing
// untrusted text from triggering mentions such as <!channel> or spoofing <url|label> links.
func slackEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
