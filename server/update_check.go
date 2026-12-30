package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

const (
	updateCheckEnv      = "IMTREX_UPDATE_CHECK"
	updateCheckInterval = 24 * time.Hour
	updateCheckTimeout  = 10 * time.Second
	updateReleaseURL    = "https://api.github.com/repos/RabbITCybErSeC/IMTREX/releases/latest"
)

var allowedReleaseHosts = map[string]struct{}{
	"api.github.com": {},
	"github.com":     {},
}

type githubReleaseInfo struct {
	TagName     string    `json:"tag_name"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt time.Time `json:"published_at"`
}

type updateStatusSnapshot struct {
	release githubReleaseInfo
	err     error
}

type updateStatusCache struct {
	mu        sync.Mutex
	fetchedAt time.Time
	snapshot  updateStatusSnapshot
}

func updateCheckEnabled() bool {
	return strings.TrimSpace(os.Getenv(updateCheckEnv)) == "1"
}

func (cache *updateStatusCache) status(ctx context.Context, currentVersion, proxy string) api.UpdateStatusResponse {
	response := api.UpdateStatusResponse{
		Enabled: updateCheckEnabled(),
		Current: currentVersion,
	}
	if !response.Enabled {
		return response
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.fetchedAt.IsZero() || time.Since(cache.fetchedAt) >= updateCheckInterval {
		fetchContext, cancel := context.WithTimeout(ctx, updateCheckTimeout)
		release, err := fetchLatestGitHubRelease(fetchContext, proxy)
		cancel()
		if err != nil && errors.Is(ctx.Err(), context.Canceled) {
			response.Error = err.Error()
			return response
		}
		cache.fetchedAt = time.Now()
		cache.snapshot = updateStatusSnapshot{release: release, err: err}
	}

	snapshot := cache.snapshot
	if snapshot.err != nil {
		response.Error = snapshot.err.Error()
	}
	if snapshot.release.TagName == "" {
		return response
	}
	response.Latest = snapshot.release.TagName
	response.HTMLURL = snapshot.release.HTMLURL
	if !snapshot.release.PublishedAt.IsZero() {
		response.PublishedAt = snapshot.release.PublishedAt.Format(time.RFC3339)
	}
	comparable := versionsComparable(currentVersion, snapshot.release.TagName)
	response.Comparable = &comparable
	response.HasUpdate = comparable && compareReleaseVersions(currentVersion, snapshot.release.TagName) < 0
	return response
}

func checkReleaseURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS release URL: %s", parsed.Scheme)
	}
	if _, ok := allowedReleaseHosts[strings.ToLower(parsed.Hostname())]; !ok {
		return fmt.Errorf("refusing non-GitHub release host: %s", parsed.Hostname())
	}
	return nil
}

func updateCheckHTTPClient(proxy string) *http.Client {
	client := &http.Client{Timeout: updateCheckTimeout}
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return client
	}
	parsed, err := url.Parse(proxy)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return client
	}
	if baseTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		transport := baseTransport.Clone()
		transport.Proxy = http.ProxyURL(parsed)
		client.Transport = transport
		return client
	}
	client.Transport = &http.Transport{Proxy: http.ProxyURL(parsed)}
	return client
}

func fetchLatestGitHubRelease(ctx context.Context, proxy string) (githubReleaseInfo, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, updateReleaseURL, nil)
	if err != nil {
		return githubReleaseInfo{}, err
	}
	if err := checkReleaseURL(request.URL.String()); err != nil {
		return githubReleaseInfo{}, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", "imtrex-update-check")

	client := updateCheckHTTPClient(proxy)
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return checkReleaseURL(next.URL.String())
	}
	response, err := client.Do(request)
	if err != nil {
		return githubReleaseInfo{}, fmt.Errorf("reach GitHub releases: %w", err)
	}
	defer response.Body.Close()

	switch {
	case response.StatusCode == http.StatusForbidden, response.StatusCode == http.StatusTooManyRequests:
		return githubReleaseInfo{}, errors.New("the GitHub release API is rate-limited")
	case response.StatusCode != http.StatusOK:
		return githubReleaseInfo{}, fmt.Errorf("GitHub returned %d", response.StatusCode)
	}
	var release githubReleaseInfo
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&release); err != nil {
		return githubReleaseInfo{}, fmt.Errorf("decode GitHub release: %w", err)
	}
	if strings.TrimSpace(release.TagName) == "" {
		return githubReleaseInfo{}, errors.New("the GitHub release has no tag")
	}
	return release, nil
}

func parseReleaseVersion(value string) ([3]int, bool) {
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "v"))
	if value == "" {
		return [3]int{}, false
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var parsed [3]int
	for index, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return [3]int{}, false
		}
		parsed[index] = number
	}
	return parsed, true
}

func versionsComparable(current, latest string) bool {
	_, currentOK := parseReleaseVersion(current)
	_, latestOK := parseReleaseVersion(latest)
	return currentOK && latestOK
}

func compareReleaseVersions(current, latest string) int {
	currentParts, currentOK := parseReleaseVersion(current)
	latestParts, latestOK := parseReleaseVersion(latest)
	if !currentOK || !latestOK {
		return 0
	}
	for index := range 3 {
		if currentParts[index] == latestParts[index] {
			continue
		}
		if currentParts[index] < latestParts[index] {
			return -1
		}
		return 1
	}
	return 0
}
