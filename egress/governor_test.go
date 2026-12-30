package egress_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/egress"
	"github.com/RabbITCybErSeC/IMTREX/traffic"
)

func TestNoiseProfilesAndOffPassthrough(t *testing.T) {
	t.Cleanup(egress.ClearActiveProfile)
	t.Setenv(egress.EnvNoiseProfile, "quiet")
	egress.ClearActiveProfile()
	if got := egress.ActiveProfile().Name; got != egress.ProfileQuiet {
		t.Fatalf("env profile = %q, want quiet", got)
	}
	egress.SetActiveProfile("off")
	if got := egress.ActiveProfile().Name; got != egress.ProfileOff {
		t.Fatalf("runtime override = %q, want off", got)
	}
	egress.ClearActiveProfile()
	if got := egress.ActiveProfile().Name; got != egress.ProfileQuiet {
		t.Fatalf("cleared profile = %q, want env quiet", got)
	}

	profiles := egress.ProfileList()
	if len(profiles) != 4 {
		t.Fatalf("profile count = %d, want 4", len(profiles))
	}
	byName := map[string]egress.Profile{}
	for _, profile := range profiles {
		byName[profile.Name] = profile
	}
	if !(byName[egress.ProfileQuiet].PerHostRPS < byName[egress.ProfileBalanced].PerHostRPS &&
		byName[egress.ProfileBalanced].PerHostRPS < byName[egress.ProfileAggressive].PerHostRPS) {
		t.Fatalf("profiles are not ordered quiet < balanced < aggressive: %+v", profiles)
	}

	t.Setenv(egress.EnvNoiseProfile, "")
	egress.SetActiveProfile("off")
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(writer, "ok")
	}))
	defer server.Close()
	client := server.Client()
	governor := egress.NewGovernor(egress.ProfileByName("off"))
	for index := 0; index < 2; index++ {
		request, _ := http.NewRequest(http.MethodGet, server.URL+"/same", nil)
		response, err := governor.Do(context.Background(), client, request)
		if err != nil {
			t.Fatalf("off Do: %v", err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("body = %q, want ok", body)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("off profile deduplicated or blocked requests: hits=%d, want 2", hits.Load())
	}
	if stats := governor.Stats(); len(stats) != 0 {
		t.Fatalf("off profile recorded stats: %+v", stats)
	}
}

func TestGovernorCanonicalKey(t *testing.T) {
	cases := [][2]string{
		{"http://Example.COM:80/path?q=1", "http://example.com/"},
		{"http://example.com:080/", "http://example.com/"},
		{"https://Example.COM/", "https://example.com:443/"},
		{"http://[::ffff:192.0.2.1]:80/", "http://192.0.2.1/"},
		{"http://bücher.example/", "http://xn--bcher-kva.example/"},
	}
	for _, pair := range cases {
		left, right := egress.CanonicalKey(pair[0]), egress.CanonicalKey(pair[1])
		if left == "" || left != right {
			t.Errorf("CanonicalKey(%q)=%q, CanonicalKey(%q)=%q; want equal", pair[0], left, pair[1], right)
		}
	}
	if got := egress.CanonicalKey("http://Example.COM:80/path"); got != "http://example.com:80" {
		t.Fatalf("CanonicalKey = %q, want http://example.com:80", got)
	}

	governor := egress.NewGovernor(egress.Profile{Name: "test", PerHostRPS: 10})
	release, err := governor.Acquire(context.Background(), "http://Example.COM:80/one")
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if release == nil {
		t.Fatal("first Acquire returned nil release")
	}
	release()
	started := time.Now()
	release, err = governor.Acquire(context.Background(), "http://example.com/two")
	if err != nil {
		t.Fatalf("second Acquire: %v", err)
	}
	elapsed := time.Since(started)
	release()
	if elapsed < 70*time.Millisecond {
		t.Fatalf("canonical hosts did not share a bucket: elapsed=%v, want ~100ms", elapsed)
	}
	stats := governor.Stats()
	if len(stats) != 1 || stats[0].Host != "http://example.com:80" {
		t.Fatalf("stats = %+v, want one http://example.com:80 bucket", stats)
	}
}

func TestGovernorInflightCaps(t *testing.T) {
	governor := egress.NewGovernor(egress.Profile{
		Name:            "capped",
		PerHostInflight: 1,
		GlobalInflight:  1,
	})
	release, err := governor.Acquire(context.Background(), "http://one.example/")
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	timeoutContext, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := governor.Acquire(timeoutContext, "http://one.example/"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("per-host cap error = %v, want deadline exceeded", err)
	}
	if _, err := governor.Acquire(timeoutContext, "http://two.example/"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("global cap error = %v, want deadline exceeded", err)
	}
	release()
	release()
	releaseAgain, err := governor.Acquire(context.Background(), "http://two.example/")
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	releaseAgain()
	stats := governor.Stats()
	for _, stat := range stats {
		if stat.Inflight != 0 {
			t.Fatalf("inflight leaked for %s: %d", stat.Host, stat.Inflight)
		}
	}
}

func TestGovernorGetDedupAndUserAgent(t *testing.T) {
	t.Setenv(egress.EnvTargetUserAgent, "ImtrexTarget/9")
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		count := hits.Add(1)
		writer.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(writer, "payload-"+string(rune('0'+count))+"-"+request.Header.Get("User-Agent"))
	}))
	defer server.Close()
	governor := egress.NewGovernor(egress.Profile{Name: "fast", PerHostRPS: 1000})
	client := server.Client()

	firstRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/item", nil)
	first, err := governor.Do(context.Background(), client, firstRequest)
	if err != nil {
		t.Fatalf("first GET: %v", err)
	}
	firstBody, _ := io.ReadAll(first.Body)
	first.Body.Close()
	if !strings.Contains(string(firstBody), "ImtrexTarget/9") {
		t.Fatalf("target user-agent override missing from upstream request: %q", firstBody)
	}

	secondRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/item", nil)
	second, err := governor.Do(context.Background(), client, secondRequest)
	if err != nil {
		t.Fatalf("second GET: %v", err)
	}
	secondBody, _ := io.ReadAll(second.Body)
	second.Body.Close()
	if string(firstBody) != string(secondBody) {
		t.Fatalf("dedup bodies differ: %q vs %q", firstBody, secondBody)
	}
	if hits.Load() != 1 {
		t.Fatalf("short GET dedup missed: hits=%d, want 1", hits.Load())
	}
	stats := governor.Stats()
	if len(stats) != 1 || stats[0].Requests != 1 || stats[0].DedupHits != 1 {
		t.Fatalf("dedup stats = %+v, want requests=1 dedup_hits=1", stats)
	}

	thirdRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/other", nil)
	third, err := governor.Do(context.Background(), client, thirdRequest)
	if err != nil {
		t.Fatalf("third GET: %v", err)
	}
	third.Body.Close()
	if hits.Load() != 2 {
		t.Fatalf("different URL hit count = %d, want 2", hits.Load())
	}
}

func TestCheckpointDetection(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		headers    map[string]string
		body       string
		wantMarker string
	}{
		{
			name:       "cloudflare header",
			status:     http.StatusForbidden,
			headers:    map[string]string{"cf-mitigated": "challenge"},
			body:       "blocked",
			wantMarker: "cf-mitigated",
		},
		{
			name:       "vercel header",
			status:     http.StatusTooManyRequests,
			headers:    map[string]string{"x-vercel-mitigated": "challenge"},
			body:       "blocked",
			wantMarker: "x-vercel-mitigated",
		},
		{
			name:       "aws header",
			status:     http.StatusServiceUnavailable,
			headers:    map[string]string{"x-amzn-waf-action": "challenge"},
			body:       "blocked",
			wantMarker: "x-amzn-waf-action",
		},
		{
			name:       "vercel js body marker",
			status:     http.StatusForbidden,
			body:       `<html><script>window.vercel_challenge = { token: 1 };</script></html>`,
			wantMarker: "vercel-js-challenge",
		},
		{
			name:       "cloudflare js body marker",
			status:     http.StatusForbidden,
			body:       `<html><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></html>`,
			wantMarker: "cloudflare-js-challenge",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				attempts.Add(1)
				for key, value := range testCase.headers {
					writer.Header().Set(key, value)
				}
				writer.WriteHeader(testCase.status)
				_, _ = io.WriteString(writer, testCase.body)
			}))
			defer server.Close()
			governor := egress.NewGovernor(egress.Profile{Name: "fast", PerHostRPS: 1000})
			request, _ := http.NewRequest(http.MethodGet, server.URL+"/challenge", nil)
			response, err := governor.Do(context.Background(), server.Client(), request)
			if response != nil {
				t.Fatalf("checkpoint returned response %v, want nil", response)
			}
			var checkpoint *egress.BotCheckpointError
			if !errors.As(err, &checkpoint) {
				t.Fatalf("error = %v, want *BotCheckpointError", err)
			}
			if checkpoint.Marker != testCase.wantMarker {
				t.Fatalf("marker = %q, want %q", checkpoint.Marker, testCase.wantMarker)
			}
			if attempts.Load() != 1 {
				t.Fatalf("checkpoint attempts = %d, want 1 (zero retries)", attempts.Load())
			}
		})
	}

	t.Run("marker beyond 8 KiB is not a checkpoint", func(t *testing.T) {
		body := strings.Repeat("a", 9000) + "vercel_challenge"
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(writer, body)
		}))
		defer server.Close()
		governor := egress.NewGovernor(egress.Profile{Name: "fast", PerHostRPS: 1000})
		request, _ := http.NewRequest(http.MethodGet, server.URL+"/late", nil)
		response, err := governor.Do(context.Background(), server.Client(), request)
		if err != nil {
			t.Fatalf("late marker returned error: %v", err)
		}
		defer response.Body.Close()
		restored, _ := io.ReadAll(response.Body)
		if string(restored) != body {
			t.Fatalf("response body not restored after checkpoint probe: len=%d, want %d", len(restored), len(body))
		}
	})
}

func TestCheckpointRetryBehavior(t *testing.T) {
	t.Run("ordinary 429 retries with backoff", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if attempts.Add(1) == 1 {
				writer.Header().Set("Retry-After", "0")
				writer.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(writer, "slow down")
				return
			}
			_, _ = io.WriteString(writer, "ok")
		}))
		defer server.Close()
		governor := egress.NewGovernor(egress.Profile{Name: "fast", PerHostRPS: 1000})
		request, _ := http.NewRequest(http.MethodGet, server.URL+"/retry", nil)
		response, err := governor.Do(context.Background(), server.Client(), request)
		if err != nil {
			t.Fatalf("retry Do: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", response.StatusCode)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts = %d, want 2", attempts.Load())
		}
	})

	t.Run("huge Retry-After does not sleep or overflow", func(t *testing.T) {
		var attempts atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			attempts.Add(1)
			writer.Header().Set("Retry-After", "999999999999")
			writer.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(writer, "wait forever")
		}))
		defer server.Close()
		governor := egress.NewGovernor(egress.Profile{Name: "fast", PerHostRPS: 1000})
		request, _ := http.NewRequest(http.MethodGet, server.URL+"/overflow", nil)
		started := time.Now()
		response, err := governor.Do(context.Background(), server.Client(), request)
		elapsed := time.Since(started)
		if err != nil {
			t.Fatalf("overflow Do: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", response.StatusCode)
		}
		if attempts.Load() != 1 || elapsed > time.Second {
			t.Fatalf("huge Retry-After retried or slept: attempts=%d elapsed=%v", attempts.Load(), elapsed)
		}
	})
}

func TestRetryAfterSafeParsing(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	if delay, ok := egress.ParseRetryAfter("999999999999", now); ok || delay != 0 {
		t.Fatalf("huge Retry-After = (%v,%v), want (0,false)", delay, ok)
	}
	if delay, ok := egress.ParseRetryAfter("2", now); !ok || delay != 2*time.Second {
		t.Fatalf("Retry-After 2 = (%v,%v), want 2s,true", delay, ok)
	}
	if delay, ok := egress.ParseRetryAfter("0", now); !ok || delay != 0 {
		t.Fatalf("Retry-After 0 = (%v,%v), want 0,true", delay, ok)
	}
	if delay, ok := egress.ParseRetryAfter("-5", now); ok || delay != 0 {
		t.Fatalf("negative Retry-After = (%v,%v), want (0,false)", delay, ok)
	}
	if _, ok := egress.ParseRetryAfter("not-a-date", now); ok {
		t.Fatal("garbage Retry-After accepted")
	}
	httpDate := now.Add(10 * time.Second).Format(http.TimeFormat)
	if delay, ok := egress.ParseRetryAfter(httpDate, now); !ok || delay != 10*time.Second {
		t.Fatalf("HTTP-date Retry-After = (%v,%v), want 10s,true", delay, ok)
	}
	farDate := now.Add(2 * time.Hour).Format(http.TimeFormat)
	if delay, ok := egress.ParseRetryAfter(farDate, now); ok || delay != 0 {
		t.Fatalf("far HTTP-date Retry-After = (%v,%v), want (0,false)", delay, ok)
	}
}

func TestProxyAuthStripsAndPacesMarkedConnections(t *testing.T) {
	t.Cleanup(egress.ClearActiveProfile)
	egress.SetActiveProfile("off")

	var unauthorized atomic.Int32
	var markerSeen atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Proxy-Authorization") != "" {
			unauthorized.Add(1)
		}
		if request.Header.Get(egress.PaceMarkerHeader) != "" {
			markerSeen.Add(1)
		}
		_, _ = io.WriteString(writer, "upstream-ok")
	}))
	defer upstream.Close()

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick proxy port: %v", err)
	}
	proxyAddress := probe.Addr().String()
	_ = probe.Close()

	recorder, err := traffic.Open(t.TempDir(), proxyAddress)
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	defer recorder.Close()
	go func() { _ = recorder.Start() }()
	waitForListener(t, proxyAddress)

	proxyURL, _ := url.Parse("http://" + proxyAddress)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	send := func(path string, userAgent string) error {
		request, _ := http.NewRequest(http.MethodGet, upstream.URL+path, nil)
		request.Header.Set("Proxy-Authorization", "Basic aW10cmV4OnBhY2U=")
		request.Header.Set(egress.PaceMarkerHeader, egress.PaceMarkerValue)
		if userAgent != "" {
			request.Header.Set("User-Agent", userAgent)
		}
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		_, _ = io.ReadAll(response.Body)
		return nil
	}
	if err := send("/strip", "curl/8.0"); err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	if unauthorized.Load() != 0 {
		t.Fatalf("Proxy-Authorization reached upstream %d times", unauthorized.Load())
	}
	if markerSeen.Load() != 0 {
		t.Fatalf("pace marker reached upstream %d times", markerSeen.Load())
	}

	// The recorded request must be scrubbed as well.
	deadline := time.Now().Add(2 * time.Second)
	for {
		records, searchErr := recorder.Search("", 0, 10)
		if searchErr == nil && len(records) > 0 {
			requestText, _, getErr := recorder.Get(records[0].ID)
			if getErr != nil {
				t.Fatalf("Get recorded exchange: %v", getErr)
			}
			if strings.Contains(requestText, "Proxy-Authorization") || strings.Contains(requestText, egress.PaceMarkerHeader) {
				t.Fatalf("recording leaked proxy headers: %q", requestText)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded exchange not found: %v", searchErr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	egress.SetActiveProfile("quiet")
	started := time.Now()
	if err := send("/paced-1", "curl/8.0"); err != nil {
		t.Fatalf("first paced request: %v", err)
	}
	if err := send("/paced-2", "curl/8.0"); err != nil {
		t.Fatalf("second paced request: %v", err)
	}
	if elapsed := time.Since(started); elapsed < 500*time.Millisecond {
		t.Fatalf("marked Bash connections were not paced: elapsed=%v", elapsed)
	}
}

func waitForListener(t *testing.T, address string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp", address, 50*time.Millisecond)
		if err == nil {
			_ = connection.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener %s did not start: %v", address, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
