package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultMaxSnapshotBytes int64 = 64 << 20
	maxSnapshotEntries            = 60000
	maxEntryBytes           int64 = 256 << 10
	defaultHTTPTimeout            = 15 * time.Second
	maxRedirects                  = 3
)

var (
	digestPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	templateIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	revisionPattern   = regexp.MustCompile(`^[a-f0-9]{40}$`)
	pathPartPattern   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

	errMalformedYAML   = errors.New("malformed YAML")
	errInvalidMetadata = errors.New("invalid Nuclei metadata")
)

type SnapshotFile struct {
	Path          string  `json:"path"`
	Name          string  `json:"name"`
	SHA256        string  `json:"sha256"`
	Digest        string  `json:"digest"`
	Content       *string `json:"content"`
	ContentBase64 *string `json:"content_base64"`
}

type SnapshotDocument struct {
	Revision string         `json:"revision"`
	Commit   string         `json:"commit"`
	Source   string         `json:"source"`
	Files    []SnapshotFile `json:"files"`
	Entries  []SnapshotFile `json:"entries"`
	Catalog  []SnapshotFile `json:"catalog"`
}

type CatalogEntry struct {
	Source              string   `json:"source"`
	Revision            string   `json:"revision,omitempty"`
	Path                string   `json:"path"`
	SHA256              string   `json:"sha256"`
	Kind                string   `json:"kind"`
	TemplateID          string   `json:"template_id,omitempty"`
	TemplateName        string   `json:"template_name,omitempty"`
	Author              string   `json:"author,omitempty"`
	Severity            string   `json:"source_severity,omitempty"`
	Tags                []string `json:"tags,omitempty"`
	Validation          string   `json:"validation"`
	DuplicateTemplateID bool     `json:"duplicate_template_id,omitempty"`
	CollisionCount      int      `json:"collision_count,omitempty"`
}

type TemplateCollision struct {
	TemplateID string   `json:"template_id"`
	Count      int      `json:"count"`
	Paths      []string `json:"paths"`
}

type CatalogReport struct {
	Source           string              `json:"source"`
	SourceSHA256     string              `json:"source_sha256"`
	ExpectedSHA256   string              `json:"expected_sha256,omitempty"`
	SourceValidation string              `json:"source_validation"`
	Revision         string              `json:"revision,omitempty"`
	Total            int                 `json:"total"`
	Count            int                 `json:"count"`
	Offset           int                 `json:"offset"`
	Limit            int                 `json:"limit,omitempty"`
	NextOffset       *int                `json:"next_offset,omitempty"`
	Valid            bool                `json:"valid"`
	Collisions       []TemplateCollision `json:"collisions"`
	Items            []CatalogEntry      `json:"items"`
	Errors           []string            `json:"errors,omitempty"`
}

type loadedCatalog struct {
	sourceName  string
	sourceBytes []byte
	revision    string
	files       []SnapshotFile
}

type nucleiMetadata struct {
	ID       string
	Name     string
	Severity string
	Author   string
	Tags     []string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet("imtrex-vedas-sync", flag.ContinueOnError)
	flags.SetOutput(stderr)
	source := flags.String("source", "", "VEDAS snapshot source: local JSON file, staged catalog directory, or http(s) URL")
	expectedSHA256 := flags.String("sha256", "", "expected SHA-256 digest of the snapshot source")
	query := flags.String("query", "", "case-insensitive filter on path or template metadata")
	limit := flags.Int("limit", 0, "maximum entries to return (0 means all)")
	offset := flags.Int("offset", 0, "number of entries to skip")
	timeout := flags.Duration("timeout", defaultHTTPTimeout, "HTTP timeout for remote snapshot sources")
	maxBytes := flags.Int64("max-bytes", defaultMaxSnapshotBytes, "maximum snapshot source size in bytes")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: imtrex-vedas-sync [-source <file|dir|url>] [-sha256 <hex>] [-query <text>] [-limit <n>] [-offset <n>] [-timeout <duration>] [-max-bytes <n>]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	positional := flags.Args()
	if len(positional) > 1 {
		fmt.Fprintln(stderr, "error: expected at most one snapshot source")
		flags.Usage()
		return 2
	}
	sourceValue := strings.TrimSpace(*source)
	if len(positional) == 1 {
		if sourceValue != "" {
			fmt.Fprintln(stderr, "error: source given both by flag and positional argument")
			flags.Usage()
			return 2
		}
		sourceValue = strings.TrimSpace(positional[0])
	}
	if sourceValue == "" {
		fmt.Fprintln(stderr, "error: snapshot source is required")
		flags.Usage()
		return 2
	}
	if *limit < 0 || *offset < 0 {
		fmt.Fprintln(stderr, "error: limit and offset must not be negative")
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "error: timeout must be positive")
		return 2
	}
	if *maxBytes <= 0 {
		fmt.Fprintln(stderr, "error: max-bytes must be positive")
		return 2
	}
	expected := strings.ToLower(strings.TrimSpace(*expectedSHA256))
	if expected != "" && !digestPattern.MatchString(expected) {
		fmt.Fprintln(stderr, "error: expected sha256 must be 64 hex characters")
		return 2
	}
	loaded, isDirectory, err := loadCatalogSource(sourceValue, *timeout, *maxBytes)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if isDirectory && expected != "" {
		fmt.Fprintln(stderr, "error: sha256 verification is only supported for file and HTTP snapshots")
		return 1
	}
	report, err := buildCatalogReport(loaded, sourceValue, expected, *query, *offset, *limit)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		fmt.Fprintf(stderr, "error: write report: %v\n", err)
		return 1
	}
	if report.Valid {
		return 0
	}
	return 1
}

func loadCatalogSource(source string, timeout time.Duration, maxBytes int64) (loadedCatalog, bool, error) {
	trimmed := strings.TrimSpace(source)
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		data, err := loadHTTPSnapshot(trimmed, timeout, maxBytes)
		if err != nil {
			return loadedCatalog{}, false, err
		}
		loaded, err := decodeSnapshotBytes(data, trimmed)
		return loaded, false, err
	}
	localPath := trimmed
	if strings.HasPrefix(trimmed, "file://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return loadedCatalog{}, false, fmt.Errorf("parse file URL: %w", err)
		}
		if parsed.Host != "" && parsed.Host != "localhost" {
			return loadedCatalog{}, false, errors.New("file URL must not include a remote host")
		}
		localPath = parsed.Path
		if localPath == "" {
			return loadedCatalog{}, false, errors.New("file URL path is required")
		}
	}
	info, err := os.Stat(localPath)
	if err != nil {
		return loadedCatalog{}, false, fmt.Errorf("stat snapshot source: %w", err)
	}
	if info.IsDir() {
		loaded, err := loadStagedDirectory(localPath, maxBytes)
		return loaded, true, err
	}
	data, err := readLocalSnapshotFile(localPath, maxBytes)
	if err != nil {
		return loadedCatalog{}, false, err
	}
	loaded, err := decodeSnapshotBytes(data, localPath)
	return loaded, false, err
}

func readLocalSnapshotFile(filePath string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open snapshot file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat snapshot file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("snapshot source is not a regular file: %s", filePath)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("snapshot source exceeds %d bytes", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read snapshot file: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("snapshot source exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func loadHTTPSnapshot(rawURL string, timeout time.Duration, maxBytes int64) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse snapshot URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("snapshot URL scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return nil, errors.New("snapshot URL host is required")
	}
	if parsed.User != nil {
		return nil, errors.New("snapshot URL must not contain credentials")
	}
	origin := parsed.Scheme + "://" + parsed.Host
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:              http.ProxyFromEnvironment,
			DisableCompression: true,
		},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many snapshot redirects")
			}
			redirectOrigin := request.URL.Scheme + "://" + request.URL.Host
			if !strings.EqualFold(redirectOrigin, origin) {
				return errors.New("refusing cross-origin snapshot redirect")
			}
			return nil
		},
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build snapshot request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "imtrex-vedas-sync/1")
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("fetch snapshot: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("snapshot server returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maxBytes {
		return nil, fmt.Errorf("snapshot response exceeds %d bytes", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read snapshot response: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("snapshot response exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func decodeSnapshotBytes(data []byte, sourceName string) (loadedCatalog, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return loadedCatalog{}, errors.New("snapshot source is empty")
	}
	if int64(len(data)) > defaultMaxSnapshotBytes {
		return loadedCatalog{}, fmt.Errorf("snapshot source exceeds %d bytes", defaultMaxSnapshotBytes)
	}
	loaded := loadedCatalog{sourceName: sourceName, sourceBytes: data}
	if trimmed[0] == '[' {
		var files []SnapshotFile
		if err := json.Unmarshal(trimmed, &files); err != nil {
			return loadedCatalog{}, fmt.Errorf("decode snapshot JSON: %w", err)
		}
		loaded.files = files
		return loaded, nil
	}
	var document SnapshotDocument
	if err := json.Unmarshal(trimmed, &document); err != nil {
		return loadedCatalog{}, fmt.Errorf("decode snapshot JSON: %w", err)
	}
	loaded.revision = strings.TrimSpace(document.Revision)
	if loaded.revision == "" {
		loaded.revision = strings.TrimSpace(document.Commit)
	}
	loaded.files = append(loaded.files, document.Files...)
	loaded.files = append(loaded.files, document.Entries...)
	loaded.files = append(loaded.files, document.Catalog...)
	return loaded, nil
}

func loadStagedDirectory(directory string, maxBytes int64) (loadedCatalog, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return loadedCatalog{}, fmt.Errorf("open staged catalog directory: %w", err)
	}
	defer root.Close()
	manifestBytes, err := readRootRegularFile(root, "SHA256SUMS", maxBytes)
	if err != nil {
		return loadedCatalog{}, fmt.Errorf("read SHA256SUMS: %w", err)
	}
	revision := ""
	if markerBytes, markerErr := readRootRegularFile(root, ".revision", 256); markerErr == nil {
		revision = strings.TrimSpace(string(markerBytes))
	} else if !os.IsNotExist(markerErr) {
		return loadedCatalog{}, fmt.Errorf("read .revision: %w", markerErr)
	}
	if revision == "" {
		candidate := filepath.Base(filepath.Clean(directory))
		if revisionPattern.MatchString(candidate) {
			revision = candidate
		}
	}
	manifestText := strings.TrimRight(string(manifestBytes), "\r\n")
	if manifestText == "" {
		return loadedCatalog{}, errors.New("SHA256SUMS is empty")
	}
	lines := strings.Split(manifestText, "\n")
	if len(lines) > maxSnapshotEntries {
		return loadedCatalog{}, fmt.Errorf("SHA256SUMS has more than %d entries", maxSnapshotEntries)
	}
	files := make([]SnapshotFile, 0, len(lines))
	seenPaths := map[string]bool{}
	for lineNumber, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		digest, relativePath, ok := strings.Cut(line, "  ")
		if !ok || !digestPattern.MatchString(strings.ToLower(strings.TrimSpace(digest))) {
			return loadedCatalog{}, fmt.Errorf("SHA256SUMS line %d is malformed", lineNumber+1)
		}
		cleanedPath, _, err := validateCatalogPath(relativePath)
		if err != nil {
			return loadedCatalog{}, fmt.Errorf("SHA256SUMS line %d: %w", lineNumber+1, err)
		}
		if seenPaths[cleanedPath] {
			return loadedCatalog{}, fmt.Errorf("SHA256SUMS repeats path %s", cleanedPath)
		}
		seenPaths[cleanedPath] = true
		file := SnapshotFile{Path: cleanedPath, SHA256: strings.ToLower(strings.TrimSpace(digest))}
		if contentBytes, readErr := readRootRegularFile(root, cleanedPath, maxEntryBytes); readErr == nil {
			content := string(contentBytes)
			file.Content = &content
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		return loadedCatalog{}, errors.New("SHA256SUMS has no entries")
	}
	return loadedCatalog{
		sourceName:  directory,
		sourceBytes: manifestBytes,
		revision:    revision,
		files:       files,
	}, nil
}

func readRootRegularFile(root *os.Root, relativePath string, maxBytes int64) ([]byte, error) {
	parts := strings.Split(relativePath, "/")
	current := ""
	for index, part := range parts {
		if current == "" {
			current = part
		} else {
			current += "/" + part
		}
		info, err := root.Lstat(current)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink is not allowed: %s", current)
		}
		if index < len(parts)-1 && !info.IsDir() {
			return nil, fmt.Errorf("path component is not a directory: %s", current)
		}
	}
	listed, err := root.Lstat(relativePath)
	if err != nil {
		return nil, err
	}
	if !listed.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", relativePath)
	}
	if listed.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes: %s", maxBytes, relativePath)
	}
	file, err := root.OpenFile(relativePath, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		return nil, fmt.Errorf("file changed while opening: %s", relativePath)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes: %s", maxBytes, relativePath)
	}
	return data, nil
}

func buildCatalogReport(loaded loadedCatalog, sourceName string, expectedSHA256 string, query string, offset int, limit int) (CatalogReport, error) {
	report := CatalogReport{
		Source:           sourceName,
		ExpectedSHA256:   expectedSHA256,
		SourceValidation: "unchecked",
		Revision:         loaded.revision,
		Offset:           offset,
		Limit:            limit,
		Collisions:       []TemplateCollision{},
		Items:            []CatalogEntry{},
	}
	if len(loaded.files) == 0 {
		return report, errors.New("snapshot contains no catalog entries")
	}
	if len(loaded.files) > maxSnapshotEntries {
		return report, fmt.Errorf("snapshot contains more than %d entries", maxSnapshotEntries)
	}
	sourceSum := sha256.Sum256(loaded.sourceBytes)
	report.SourceSHA256 = hex.EncodeToString(sourceSum[:])
	if expectedSHA256 != "" {
		if strings.EqualFold(expectedSHA256, report.SourceSHA256) {
			report.SourceValidation = "verified"
		} else {
			report.SourceValidation = "mismatch"
			report.Errors = append(report.Errors, fmt.Sprintf("source SHA-256 mismatch: expected %s, got %s", expectedSHA256, report.SourceSHA256))
		}
	}
	entries := make([]CatalogEntry, 0, len(loaded.files))
	seenPaths := map[string]bool{}
	allEntriesValid := true
	for _, file := range loaded.files {
		entry, err := processCatalogFile(file, loaded.revision)
		if err != nil {
			return report, err
		}
		if seenPaths[entry.Path] {
			return report, fmt.Errorf("snapshot repeats path %s", entry.Path)
		}
		seenPaths[entry.Path] = true
		if !entryIsValid(entry.Validation) {
			allEntriesValid = false
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(left, right int) bool { return entries[left].Path < entries[right].Path })
	report.Collisions = markDuplicateTemplateIDs(entries)
	lowerQuery := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]CatalogEntry, 0, len(entries))
	for _, entry := range entries {
		if lowerQuery != "" {
			haystack := strings.ToLower(entry.Path + " " + entry.TemplateID + " " + entry.TemplateName)
			if !strings.Contains(haystack, lowerQuery) {
				continue
			}
		}
		filtered = append(filtered, entry)
	}
	report.Total = len(filtered)
	start := offset
	if start > len(filtered) {
		start = len(filtered)
	}
	end := len(filtered)
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	if start < end {
		report.Items = append(report.Items, filtered[start:end]...)
	}
	report.Count = len(report.Items)
	if end < len(filtered) {
		next := end
		report.NextOffset = &next
	}
	report.Valid = allEntriesValid && report.SourceValidation != "mismatch" && len(report.Errors) == 0
	return report, nil
}

func processCatalogFile(file SnapshotFile, revision string) (CatalogEntry, error) {
	rawPath := strings.TrimSpace(file.Path)
	if rawPath == "" {
		rawPath = strings.TrimSpace(file.Name)
	}
	cleanedPath, kind, err := validateCatalogPath(rawPath)
	if err != nil {
		return CatalogEntry{}, err
	}
	digest := strings.ToLower(strings.TrimSpace(file.SHA256))
	if digest == "" {
		digest = strings.ToLower(strings.TrimSpace(file.Digest))
	}
	entry := CatalogEntry{
		Source:     "vedas",
		Revision:   revision,
		Path:       cleanedPath,
		SHA256:     digest,
		Kind:       kind,
		Validation: "unavailable",
	}
	content, hasContent, contentErr := snapshotFileContent(file)
	if contentErr != nil {
		entry.Validation = "invalid_content"
		return entry, nil
	}
	if !hasContent {
		return entry, nil
	}
	if !digestPattern.MatchString(digest) {
		entry.Validation = "invalid_digest"
		return entry, nil
	}
	actualSum := sha256.Sum256(content)
	actualDigest := hex.EncodeToString(actualSum[:])
	if actualDigest != digest {
		entry.Validation = "digest_mismatch"
		return entry, nil
	}
	if kind == "suricata" {
		entry.Validation = "digest_verified"
		return entry, nil
	}
	metadata, err := parseNucleiMetadata(content)
	if err != nil {
		if errors.Is(err, errInvalidMetadata) {
			entry.Validation = "invalid_metadata"
		} else {
			entry.Validation = "malformed_yaml"
		}
		return entry, nil
	}
	entry.TemplateID = metadata.ID
	entry.TemplateName = metadata.Name
	entry.Severity = metadata.Severity
	entry.Author = metadata.Author
	entry.Tags = metadata.Tags
	entry.Validation = "metadata_parsed"
	return entry, nil
}

func validateCatalogPath(rawPath string) (string, string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", "", errors.New("snapshot entry path is empty")
	}
	if strings.IndexByte(rawPath, 0) >= 0 {
		return "", "", errors.New("snapshot entry path contains a NUL byte")
	}
	if strings.Contains(rawPath, `\`) {
		return "", "", fmt.Errorf("snapshot entry path must use forward slashes: %s", rawPath)
	}
	if strings.HasPrefix(rawPath, "/") || len(rawPath) > 256 {
		return "", "", fmt.Errorf("snapshot entry path is invalid: %s", rawPath)
	}
	parts := strings.Split(rawPath, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("snapshot entry path must include kind and file name: %s", rawPath)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || !pathPartPattern.MatchString(part) {
			return "", "", fmt.Errorf("snapshot entry path has an illegal component: %s", rawPath)
		}
	}
	cleaned := path.Clean(rawPath)
	if cleaned != rawPath {
		return "", "", fmt.Errorf("snapshot entry path is not clean: %s", rawPath)
	}
	kind := parts[0]
	extension := strings.ToLower(path.Ext(parts[len(parts)-1]))
	switch kind {
	case "nuclei":
		if extension != ".yaml" && extension != ".yml" {
			return "", "", fmt.Errorf("nuclei entry must be a .yaml or .yml file: %s", rawPath)
		}
	case "suricata":
		if extension != ".rules" {
			return "", "", fmt.Errorf("suricata entry must be a .rules file: %s", rawPath)
		}
	default:
		return "", "", fmt.Errorf("snapshot entry must be under nuclei/ or suricata/: %s", rawPath)
	}
	return cleaned, kind, nil
}

func snapshotFileContent(file SnapshotFile) ([]byte, bool, error) {
	if file.Content != nil {
		return []byte(*file.Content), true, nil
	}
	if file.ContentBase64 != nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*file.ContentBase64))
		if err != nil {
			return nil, true, err
		}
		return decoded, true, nil
	}
	return nil, false, nil
}

func entryIsValid(validation string) bool {
	return validation == "metadata_parsed" || validation == "digest_verified"
}

func markDuplicateTemplateIDs(entries []CatalogEntry) []TemplateCollision {
	counts := map[string]int{}
	for _, entry := range entries {
		if entry.TemplateID == "" {
			continue
		}
		counts[strings.ToLower(entry.TemplateID)]++
	}
	collisions := []TemplateCollision{}
	for index := range entries {
		if entries[index].TemplateID == "" {
			continue
		}
		key := strings.ToLower(entries[index].TemplateID)
		if counts[key] > 1 {
			entries[index].DuplicateTemplateID = true
			entries[index].CollisionCount = counts[key]
		}
	}
	keys := make([]string, 0, len(counts))
	for key, count := range counts {
		if count > 1 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		collision := TemplateCollision{TemplateID: key, Count: counts[key]}
		for _, entry := range entries {
			if strings.ToLower(entry.TemplateID) == key {
				collision.Paths = append(collision.Paths, entry.Path)
			}
		}
		sort.Strings(collision.Paths)
		collisions = append(collisions, collision)
	}
	return collisions
}

func parseNucleiMetadata(content []byte) (nucleiMetadata, error) {
	var metadata nucleiMetadata
	if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		return metadata, fmt.Errorf("%w: template is not valid UTF-8 YAML", errMalformedYAML)
	}
	text := strings.TrimPrefix(string(content), "\ufeff")
	lines := strings.Split(text, "\n")
	section := ""
	infoIndent := -1
	topKeys := map[string]bool{}
	infoKeys := map[string]bool{}
	for lineNumber, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		if strings.HasPrefix(line, "\t") {
			return metadata, fmt.Errorf("%w: tab indentation on line %d", errMalformedYAML, lineNumber+1)
		}
		leading := len(line) - len(strings.TrimLeft(line, " "))
		if leading == 0 {
			key, rawValue, ok := splitYAMLKeyValue(trimmed)
			if !ok {
				return metadata, fmt.Errorf("%w: expected mapping key on line %d", errMalformedYAML, lineNumber+1)
			}
			if topKeys[key] {
				return metadata, fmt.Errorf("%w: duplicate top-level key %q", errMalformedYAML, key)
			}
			topKeys[key] = true
			section = key
			infoIndent = -1
			if key == "id" {
				value := parseYAMLScalar(rawValue)
				if !templateIDPattern.MatchString(value) {
					return metadata, fmt.Errorf("%w: template id is missing or invalid", errInvalidMetadata)
				}
				metadata.ID = value
			}
			continue
		}
		if section != "info" {
			continue
		}
		if infoIndent == -1 {
			infoIndent = leading
		}
		if leading != infoIndent {
			continue
		}
		key, rawValue, ok := splitYAMLKeyValue(trimmed)
		if !ok {
			return metadata, fmt.Errorf("%w: expected info mapping key on line %d", errMalformedYAML, lineNumber+1)
		}
		if infoKeys[key] {
			return metadata, fmt.Errorf("%w: duplicate info key %q", errMalformedYAML, key)
		}
		infoKeys[key] = true
		switch key {
		case "name":
			metadata.Name = parseYAMLScalar(rawValue)
		case "severity":
			severity := strings.ToLower(parseYAMLScalar(rawValue))
			if severity != "" {
				metadata.Severity = severity
			}
		case "author":
			metadata.Author = parseYAMLScalar(rawValue)
		case "tags":
			metadata.Tags = parseYAMLTags(rawValue)
		}
	}
	if metadata.ID == "" {
		return metadata, fmt.Errorf("%w: template id is required", errInvalidMetadata)
	}
	return metadata, nil
}

func splitYAMLKeyValue(line string) (string, string, bool) {
	colon := strings.IndexByte(line, ':')
	if colon <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:colon])
	if key == "" || strings.ContainsAny(key, " \t\"'[]{}") {
		return "", "", false
	}
	return key, strings.TrimSpace(line[colon+1:]), true
}

func parseYAMLScalar(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, "|") || strings.HasPrefix(value, ">") {
		return ""
	}
	if value[0] == '"' {
		for index := 1; index < len(value); index++ {
			if value[index] == '\\' {
				index++
				continue
			}
			if value[index] == '"' {
				candidate := value[:index+1]
				if decoded, err := strconv.Unquote(candidate); err == nil {
					return decoded
				}
				return strings.Trim(candidate, `"`)
			}
		}
		return strings.Trim(value, `"`)
	}
	if value[0] == '\'' {
		var builder strings.Builder
		for index := 1; index < len(value); index++ {
			if value[index] == '\'' {
				if index+1 < len(value) && value[index+1] == '\'' {
					builder.WriteByte('\'')
					index++
					continue
				}
				return builder.String()
			}
			builder.WriteByte(value[index])
		}
		return builder.String()
	}
	if commentIndex := strings.Index(value, " #"); commentIndex >= 0 {
		value = value[:commentIndex]
	}
	return strings.TrimSpace(value)
}

func parseYAMLTags(raw string) []string {
	value := strings.TrimSpace(parseYAMLScalar(raw))
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	}
	if strings.TrimSpace(value) == "" {
		return nil
	}
	fields := strings.FieldsFunc(value, func(character rune) bool {
		return character == ',' || unicode.IsSpace(character)
	})
	tags := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, field := range fields {
		tag := strings.TrimSpace(parseYAMLScalar(field))
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		tags = append(tags, tag)
	}
	return tags
}
