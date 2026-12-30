package imtrex_test

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var fromDirective = regexp.MustCompile(`(?i)^FROM\s`)

func TestDockerfileFromPins(t *testing.T) {
	paths, err := filepath.Glob("Dockerfile*")
	if err != nil {
		t.Fatalf("glob Dockerfile*: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no Dockerfile found")
	}
	for _, path := range paths {
		checkDockerfilePins(t, path)
	}
}

func checkDockerfilePins(t *testing.T, path string) {
	t.Helper()

	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if !fromDirective.MatchString(line) {
			continue
		}
		if !strings.Contains(line, "@sha256:") {
			t.Errorf("%s:%d: FROM must pin an @sha256 digest: %s", path, lineNo, line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
}
