package egress

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// CheckBotCheckpoint inspects a 403/429/503 response for Cloudflare, Vercel, or
// AWS WAF JavaScript challenge markers. On a checkpoint it closes the response
// body immediately and returns *BotCheckpointError; otherwise it restores the
// body so the caller can read it normally.
func CheckBotCheckpoint(response *http.Response) error {
	if response == nil {
		return nil
	}
	if response.StatusCode != http.StatusForbidden && response.StatusCode != http.StatusTooManyRequests && response.StatusCode != http.StatusServiceUnavailable {
		return nil
	}
	marker := checkpointHeaderMarker(response.Header)
	if marker == "" && response.Body != nil {
		original := response.Body
		head, readErr := io.ReadAll(io.LimitReader(original, checkpointProbeBytes))
		if readErr != nil && len(head) == 0 {
			response.Body = original
			return nil
		}
		marker = checkpointBodyMarker(head)
		if marker != "" {
			_ = original.Close()
			response.Body = http.NoBody
		} else {
			response.Body = &replayBody{reader: io.MultiReader(bytes.NewReader(head), original), closer: original}
		}
	}
	if marker == "" {
		return nil
	}
	if response.Body != nil && response.Body != http.NoBody {
		_ = response.Body.Close()
		response.Body = http.NoBody
	}
	targetURL := ""
	targetHost := ""
	if response.Request != nil && response.Request.URL != nil {
		targetURL = response.Request.URL.String()
		targetHost = response.Request.URL.Hostname()
	}
	return &BotCheckpointError{
		URL:        targetURL,
		Host:       targetHost,
		StatusCode: response.StatusCode,
		Marker:     marker,
	}
}

func checkpointHeaderMarker(header http.Header) string {
	if header == nil {
		return ""
	}
	if strings.Contains(strings.ToLower(header.Get("cf-mitigated")), "challenge") {
		return "cf-mitigated"
	}
	if vercel := strings.TrimSpace(strings.ToLower(header.Get("x-vercel-mitigated"))); vercel != "" && vercel != "false" && vercel != "0" {
		return "x-vercel-mitigated"
	}
	if action := strings.TrimSpace(strings.ToLower(header.Get("x-amzn-waf-action"))); action != "" {
		if strings.Contains(action, "challenge") || strings.Contains(action, "captcha") {
			return "x-amzn-waf-action"
		}
	}
	return ""
}

func checkpointBodyMarker(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	lower := bytes.ToLower(body)
	markers := []struct {
		name    string
		needles []string
	}{
		{
			name: "vercel-js-challenge",
			needles: []string{
				"vercel security checkpoint",
				"vercel-security-checkpoint",
				"x-vercel-mitigated",
				"vercel_challenge",
				"vercel-challenge",
				"__vercel_challenge",
				"challenge-host",
				"vercel-waf",
				"vercel waf",
			},
		},
		{
			name: "cloudflare-js-challenge",
			needles: []string{
				"cf-browser-verification",
				"cf_chl_opt",
				"/cdn-cgi/challenge-platform/",
				"just a moment...",
				"enable javascript and cookies to continue",
			},
		},
		{
			name: "aws-waf-challenge",
			needles: []string{
				"aws-waf-token",
				"awswaf",
				"aws waf challenge",
				"challenge.js",
			},
		},
	}
	for _, marker := range markers {
		for _, needle := range marker.needles {
			if bytes.Contains(lower, []byte(needle)) {
				return marker.name
			}
		}
	}
	if bytes.Contains(lower, []byte("vercel")) && bytes.Contains(lower, []byte("challenge")) {
		return "vercel-js-challenge"
	}
	return ""
}
