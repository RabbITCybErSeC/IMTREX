package server

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeLogLineRedactsURLCredentials(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "http proxy credentials",
			input:    "[proxy] dialing http://user:pass@proxy:8080",
			expected: "[proxy] dialing http://***@proxy:8080",
		},
		{
			name:     "https credentials",
			input:    "[http] request to https://alice:s3cr3t@api.example.com/v1",
			expected: "[http] request to https://***@api.example.com/v1",
		},
		{
			name:     "postgres dsn credentials",
			input:    "[pg] connecting postgres://imtrex:secret@db:5432/imtrex?sslmode=disable",
			expected: "[pg] connecting postgres://***@db:5432/imtrex?sslmode=disable",
		},
		{
			name:     "postgresql dsn with colon in password",
			input:    "[pg] dsn=postgresql://admin:p:w@localhost:5432/app",
			expected: "[pg] dsn=postgresql://***@localhost:5432/app",
		},
		{
			name:     "socks5 and socks5h credentials",
			input:    "[proxy] primary=socks5://u:p@127.0.0.1:1080 fallback=socks5h://u2:p2@127.0.0.1:1081",
			expected: "[proxy] primary=socks5://***@127.0.0.1:1080 fallback=socks5h://***@127.0.0.1:1081",
		},
		{
			name:     "url without credentials unchanged",
			input:    "[http] fetching https://example.com:8443/path/a:b@c",
			expected: "[http] fetching https://example.com:8443/path/a:b@c",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			actual := sanitizeLogLine(testCase.input)
			if actual != testCase.expected {
				t.Fatalf("sanitizeLogLine(%q) = %q, want %q", testCase.input, actual, testCase.expected)
			}
		})
	}
}

func TestSanitizeLogLineRedactsHostPaths(t *testing.T) {
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	workingDir = filepath.Clean(workingDir)

	homeDir, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("user home dir: %v", err)
	}
	homeDir = filepath.Clean(homeDir)

	if len(workingDir) > 1 {
		configPath := filepath.Join(workingDir, "config.json")
		actual := sanitizeLogLine("[boot] loaded " + configPath)
		expected := "[boot] loaded " + filepath.Join("<app>", "config.json")
		if actual != expected {
			t.Fatalf("working dir redaction: got %q, want %q", actual, expected)
		}
	}

	if len(homeDir) > 1 && homeDir != workingDir {
		keyPath := filepath.Join(homeDir, ".imtrex", "jwt.key")
		actual := sanitizeLogLine("[auth] key=" + keyPath)
		expected := "[auth] key=" + filepath.Join("~", ".imtrex", "jwt.key")
		if actual != expected {
			t.Fatalf("home dir redaction: got %q, want %q", actual, expected)
		}
	}
}

func TestSanitizeLogLinePreservesNormalLines(t *testing.T) {
	testCases := []struct {
		name  string
		input string
	}{
		{
			name:  "plain operational log",
			input: "[planner] started cycle 42 (3 hosts, 12 tasks)",
		},
		{
			name:  "email address without scheme",
			input: "[auth] login succeeded for admin@example.com",
		},
		{
			name:  "relative path",
			input: "[config] using ./config.json",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			actual := sanitizeLogLine(testCase.input)
			if actual != testCase.input {
				t.Fatalf("sanitizeLogLine(%q) = %q, want unchanged", testCase.input, actual)
			}
		})
	}
}

func TestLogSinkRedactsRingAndSubscribers(t *testing.T) {
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	workingDir = filepath.Clean(workingDir)

	var rawOutput bytes.Buffer
	sink := &logSinkT{
		cap:  10,
		subs: map[chan LogLine]struct{}{},
		out:  &rawOutput,
	}

	subCh, unsubscribe := sink.subscribe()
	defer unsubscribe()

	rawLine := "2026/12/01 10:00:00 [pg] dsn=postgres://imtrex:secret@db:5432/imtrex config=" + filepath.Join(workingDir, "config.json") + "\n"
	if _, err := sink.Write([]byte(rawLine)); err != nil {
		t.Fatalf("sink write: %v", err)
	}

	if rawOutput.String() != rawLine {
		t.Fatalf("passthrough output changed: got %q, want %q", rawOutput.String(), rawLine)
	}

	lines, _ := sink.recent(0, 10)
	if len(lines) != 1 {
		t.Fatalf("recent returned %d lines, want 1", len(lines))
	}
	ringText := lines[0].Text
	if strings.Contains(ringText, "secret") {
		t.Fatalf("ring buffer leaked password: %q", ringText)
	}
	if len(workingDir) > 1 && strings.Contains(ringText, workingDir) {
		t.Fatalf("ring buffer leaked working dir: %q", ringText)
	}
	if !strings.Contains(ringText, "postgres://***@db:5432/imtrex") {
		t.Fatalf("ring buffer missing redacted dsn: %q", ringText)
	}
	if len(workingDir) > 1 && !strings.Contains(ringText, filepath.Join("<app>", "config.json")) {
		t.Fatalf("ring buffer missing redacted config path: %q", ringText)
	}

	select {
	case subLine := <-subCh:
		if subLine.Text != ringText {
			t.Fatalf("subscriber line = %q, want %q", subLine.Text, ringText)
		}
	default:
		t.Fatal("expected sanitized log line on subscriber channel")
	}
}
