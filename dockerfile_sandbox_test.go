package imtrex_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const imtrexModulePath = "github.com/RabbITCybErSeC/IMTREX"

var (
	dockerfileFromLine = regexp.MustCompile(`(?i)^FROM\s+\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$`)
	goBuildTarget      = regexp.MustCompile(`go\s+build[^\n]*\s(\./[A-Za-z0-9_./-]+)`)
)

func TestDockerfileSandboxImages(t *testing.T) {
	for _, name := range []string{"Dockerfile.runner", "Dockerfile.worker", "Dockerfile.egress-proxy"} {
		t.Run(name, func(t *testing.T) {
			lines := readDockerfileLines(t, name)
			fromCount := 0
			for lineNumber, line := range lines {
				trimmed := strings.TrimSpace(line)
				if !strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
					continue
				}
				fromCount++
				if !dockerfileFromLine.MatchString(trimmed) {
					t.Errorf("%s:%d: FROM must pin a full sha256 digest: %s", name, lineNumber+1, trimmed)
				}
			}
			if fromCount == 0 {
				t.Fatalf("%s has no FROM instruction", name)
			}
			copiedPaths := dockerfileCopiedSources(lines)
			for _, command := range dockerfileGoBuildCommands(lines) {
				for _, packagePath := range importedInternalPackages(t, command) {
					if !dockerfileCopiesPackage(copiedPaths, packagePath) {
						t.Errorf("%s builds %s but does not COPY internal package %s", name, command, packagePath)
					}
				}
			}
		})
	}
}

func readDockerfileLines(t *testing.T, path string) []string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Split(string(content), "\n")
}

func dockerfileCopiedSources(lines []string) []string {
	var sources []string
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 || !strings.EqualFold(fields[0], "COPY") {
			continue
		}
		arguments := fields[1:]
		if strings.HasPrefix(arguments[0], "--") {
			continue // COPY --from=build only copies within the image build.
		}
		for _, source := range arguments[:len(arguments)-1] {
			source = strings.TrimPrefix(strings.TrimSpace(source), "./")
			source = strings.TrimSuffix(source, "/")
			if source == "" {
				source = "."
			}
			sources = append(sources, source)
		}
	}
	return sources
}

func dockerfileGoBuildCommands(lines []string) []string {
	joined := strings.ReplaceAll(strings.Join(lines, "\n"), "\\\n", " ")
	matches := goBuildTarget.FindAllStringSubmatch(joined, -1)
	commands := make([]string, 0, len(matches))
	for _, match := range matches {
		command := strings.Trim(strings.TrimSpace(match[1]), `"'`)
		if command != "" {
			commands = append(commands, command)
		}
	}
	return commands
}

func importedInternalPackages(t *testing.T, command string) []string {
	t.Helper()
	directory := strings.TrimPrefix(command, "./")
	seen := map[string]bool{}
	queue := []string{directory}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if seen[current] {
			continue
		}
		seen[current] = true
		for _, importPath := range packageImports(t, current) {
			if importPath == imtrexModulePath || strings.HasPrefix(importPath, imtrexModulePath+"/") {
				relative := strings.TrimPrefix(strings.TrimPrefix(importPath, imtrexModulePath), "/")
				if relative != "" {
					queue = append(queue, relative)
				}
			}
		}
	}
	packages := make([]string, 0, len(seen))
	for packagePath := range seen {
		if packagePath != directory {
			packages = append(packages, packagePath)
		}
	}
	return packages
}

func packageImports(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read Go package %s: %v", directory, err)
	}
	var imports []string
	fileSet := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		parsed, parseErr := parser.ParseFile(fileSet, filepath.Join(directory, entry.Name()), nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", filepath.Join(directory, entry.Name()), parseErr)
		}
		for _, imported := range parsed.Imports {
			importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr != nil {
				t.Fatalf("unquote import %s: %v", imported.Path.Value, unquoteErr)
			}
			imports = append(imports, importPath)
		}
	}
	return imports
}

func dockerfileCopiesPackage(copiedSources []string, packagePath string) bool {
	for _, source := range copiedSources {
		if source == "." || source == packagePath || strings.HasPrefix(packagePath, source+"/") {
			return true
		}
	}
	return false
}
