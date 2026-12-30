package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

const testRevision = "3a39c1dc807a3330fb3f2748fe734d0527304bc1"

func testDigest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func testStringPointer(value string) *string {
	return &value
}

func testNucleiTemplate(id string, name string, severity string, tags string) string {
	return "id: " + id + "\n" +
		"info:\n" +
		"  name: " + name + "\n" +
		"  author: vedas-arpsyndicate\n" +
		"  severity: " + severity + "\n" +
		"  description: |\n" +
		"    Multiline description text.\n" +
		"  tags: " + tags + "\n" +
		"http:\n" +
		"  - method: GET\n" +
		"    path: [\"{{BaseURL}}/test\"]\n"
}

func testSnapshotFile(path string, content string) SnapshotFile {
	return SnapshotFile{
		Path:    path,
		SHA256:  testDigest(content),
		Content: testStringPointer(content),
	}
}

func writeTestSnapshot(t *testing.T, files []SnapshotFile) string {
	t.Helper()
	document := SnapshotDocument{Revision: testRevision, Files: files}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(t.TempDir(), "vedas-snapshot.json")
	if err := os.WriteFile(snapshotPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return snapshotPath
}

func runVEDAS(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func decodeCatalogReport(t *testing.T, output string) CatalogReport {
	t.Helper()
	var report CatalogReport
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatalf("decode report %q: %v", output, err)
	}
	return report
}

func TestVEDASReportVerifiesDigestsParsesMetadataAndMarksCollisions(t *testing.T) {
	firstTemplate := testNucleiTemplate("CVE-2026-0001", "\"First template\"", "high", "[cve, rce, test]")
	duplicateTemplate := "id: 'CVE-2026-0001'\ninfo:\n  severity: high\n  tags: cve, test\n"
	thirdTemplate := testNucleiTemplate("CVE-2026-0002", "\"Second template #1\"", "low", "[cve]")
	rulesContent := "alert http any any -> $HOME_NET any (msg:\"VEDAS CVE-2026-0001\"; sid:1000001; rev:1;)\n"
	snapshotPath := writeTestSnapshot(t, []SnapshotFile{
		testSnapshotFile("suricata/2026/CVE-2026-0001.rules", rulesContent),
		testSnapshotFile("nuclei/2026/CVE-2026-0001.yaml", firstTemplate),
		testSnapshotFile("nuclei/2026/CVE-2026-0001-dup.yaml", duplicateTemplate),
		testSnapshotFile("nuclei/2026/CVE-2026-0002.yml", thirdTemplate),
	})

	code, stdout, stderr := runVEDAS(t, "-source", snapshotPath)
	if code != 0 {
		t.Fatalf("run exit code = %d, stderr = %s", code, stderr)
	}
	report := decodeCatalogReport(t, stdout)
	if !report.Valid || report.SourceValidation != "unchecked" || report.Total != 4 || report.Count != 4 {
		t.Fatalf("report summary = %+v", report)
	}
	if report.Revision != testRevision || report.SourceSHA256 == "" {
		t.Fatalf("report provenance = revision %q source_sha256 %q", report.Revision, report.SourceSHA256)
	}
	if len(report.Items) != 4 {
		t.Fatalf("item count = %d", len(report.Items))
	}
	if !sort.SliceIsSorted(report.Items, func(left, right int) bool {
		return report.Items[left].Path < report.Items[right].Path
	}) {
		t.Fatalf("items are not sorted by path: %+v", report.Items)
	}
	entriesByPath := map[string]CatalogEntry{}
	for _, entry := range report.Items {
		entriesByPath[entry.Path] = entry
		if entry.Source != "vedas" || entry.Revision != testRevision {
			t.Fatalf("entry provenance = %+v", entry)
		}
	}
	first := entriesByPath["nuclei/2026/CVE-2026-0001.yaml"]
	if first.Validation != "metadata_parsed" || first.TemplateID != "CVE-2026-0001" || first.TemplateName != "First template" ||
		first.Severity != "high" || first.Author != "vedas-arpsyndicate" {
		t.Fatalf("first entry = %+v", first)
	}
	if strings.Join(first.Tags, ",") != "cve,rce,test" {
		t.Fatalf("first tags = %v", first.Tags)
	}
	if !first.DuplicateTemplateID || first.CollisionCount != 2 {
		t.Fatalf("first duplicate flags = %+v", first)
	}
	duplicate := entriesByPath["nuclei/2026/CVE-2026-0001-dup.yaml"]
	if !duplicate.DuplicateTemplateID || duplicate.CollisionCount != 2 || duplicate.Severity != "high" {
		t.Fatalf("duplicate entry = %+v", duplicate)
	}
	third := entriesByPath["nuclei/2026/CVE-2026-0002.yml"]
	if third.Validation != "metadata_parsed" || third.TemplateID != "CVE-2026-0002" ||
		third.TemplateName != "Second template #1" || third.Severity != "low" || third.DuplicateTemplateID {
		t.Fatalf("third entry = %+v", third)
	}
	rules := entriesByPath["suricata/2026/CVE-2026-0001.rules"]
	if rules.Validation != "digest_verified" || rules.Kind != "suricata" || rules.TemplateID != "" {
		t.Fatalf("rules entry = %+v", rules)
	}
	if len(report.Collisions) != 1 || report.Collisions[0].TemplateID != "cve-2026-0001" ||
		report.Collisions[0].Count != 2 || len(report.Collisions[0].Paths) != 2 {
		t.Fatalf("collisions = %+v", report.Collisions)
	}
	if report.Collisions[0].Paths[0] != "nuclei/2026/CVE-2026-0001-dup.yaml" ||
		report.Collisions[0].Paths[1] != "nuclei/2026/CVE-2026-0001.yaml" {
		t.Fatalf("collision paths = %+v", report.Collisions[0].Paths)
	}

	_, secondOutput, secondError := runVEDAS(t, "-source", snapshotPath)
	if secondError != "" {
		t.Fatalf("second run stderr = %s", secondError)
	}
	if stdout != secondOutput {
		t.Fatal("output is not deterministic across runs")
	}
}

func TestVEDASQueryAndPagination(t *testing.T) {
	files := []SnapshotFile{
		testSnapshotFile("nuclei/2026/CVE-2026-0101.yaml", testNucleiTemplate("CVE-2026-0101", "Alpha", "medium", "[cve]")),
		testSnapshotFile("nuclei/2026/CVE-2026-0102.yaml", testNucleiTemplate("CVE-2026-0102", "Beta", "medium", "[cve]")),
		testSnapshotFile("nuclei/2026/CVE-2026-0103.yaml", testNucleiTemplate("CVE-2026-0103", "Gamma", "high", "[cve]")),
	}
	snapshotPath := writeTestSnapshot(t, files)
	code, stdout, stderr := runVEDAS(t, "-source", snapshotPath, "-query", "gamma")
	if code != 0 {
		t.Fatalf("query exit code = %d, stderr = %s", code, stderr)
	}
	report := decodeCatalogReport(t, stdout)
	if report.Total != 1 || report.Count != 1 || report.Items[0].TemplateID != "CVE-2026-0103" {
		t.Fatalf("query report = %+v", report)
	}
	code, stdout, stderr = runVEDAS(t, "-source", snapshotPath, "-limit", "1", "-offset", "1")
	if code != 0 {
		t.Fatalf("pagination exit code = %d, stderr = %s", code, stderr)
	}
	page := decodeCatalogReport(t, stdout)
	if page.Total != 3 || page.Count != 1 || page.Offset != 1 || page.Limit != 1 {
		t.Fatalf("page report = %+v", page)
	}
	if page.NextOffset == nil || *page.NextOffset != 2 {
		t.Fatalf("next_offset = %v", page.NextOffset)
	}
	if page.Items[0].TemplateID != "CVE-2026-0102" {
		t.Fatalf("page items = %+v", page.Items)
	}
}

func TestVEDASFlagsDigestMismatchAndMalformedMetadata(t *testing.T) {
	tamperedContent := "tampered rules content\n"
	invalidTemplate := "id: invalid id with spaces\ninfo:\n  severity: high\n"
	malformedTemplate := "id: CVE-2026-0203\ninfo:\n\tseverity: high\n"
	files := []SnapshotFile{
		{
			Path:    "suricata/2026/CVE-2026-0201.rules",
			SHA256:  testDigest("original rules content\n"),
			Content: testStringPointer(tamperedContent),
		},
		testSnapshotFile("nuclei/2026/CVE-2026-0202.yaml", invalidTemplate),
		testSnapshotFile("nuclei/2026/CVE-2026-0203.yml", malformedTemplate),
	}
	snapshotPath := writeTestSnapshot(t, files)
	code, stdout, stderr := runVEDAS(t, "-source", snapshotPath)
	if code != 1 {
		t.Fatalf("mismatch exit code = %d, want 1, stderr = %s", code, stderr)
	}
	report := decodeCatalogReport(t, stdout)
	if report.Valid {
		t.Fatalf("mismatched report must be invalid: %+v", report)
	}
	byPath := map[string]CatalogEntry{}
	for _, entry := range report.Items {
		byPath[entry.Path] = entry
	}
	if byPath["suricata/2026/CVE-2026-0201.rules"].Validation != "digest_mismatch" {
		t.Fatalf("suricata validation = %+v", byPath["suricata/2026/CVE-2026-0201.rules"])
	}
	if byPath["nuclei/2026/CVE-2026-0202.yaml"].Validation != "invalid_metadata" {
		t.Fatalf("invalid metadata validation = %+v", byPath["nuclei/2026/CVE-2026-0202.yaml"])
	}
	if byPath["nuclei/2026/CVE-2026-0203.yml"].Validation != "malformed_yaml" {
		t.Fatalf("malformed yaml validation = %+v", byPath["nuclei/2026/CVE-2026-0203.yml"])
	}
	if byPath["suricata/2026/CVE-2026-0201.rules"].SHA256 != testDigest("original rules content\n") {
		t.Fatalf("entry sha256 = %q", byPath["suricata/2026/CVE-2026-0201.rules"].SHA256)
	}

	validSnapshot := writeTestSnapshot(t, []SnapshotFile{
		testSnapshotFile("nuclei/2026/CVE-2026-0301.yaml", testNucleiTemplate("CVE-2026-0301", "Valid", "info", "[cve]")),
	})
	snapshotBytes, err := os.ReadFile(validSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	expectedSource := testDigest(string(snapshotBytes))
	code, stdout, stderr = runVEDAS(t, "-source", validSnapshot, "-sha256", expectedSource)
	if code != 0 {
		t.Fatalf("verified source exit code = %d, stderr = %s", code, stderr)
	}
	verified := decodeCatalogReport(t, stdout)
	if verified.SourceValidation != "verified" || verified.ExpectedSHA256 != expectedSource {
		t.Fatalf("verified report = %+v", verified)
	}
	wrongDigest := strings.Repeat("0", 64)
	code, stdout, stderr = runVEDAS(t, "-source", validSnapshot, "-sha256", wrongDigest)
	if code != 1 {
		t.Fatalf("source mismatch exit code = %d, want 1, stderr = %s", code, stderr)
	}
	mismatched := decodeCatalogReport(t, stdout)
	if mismatched.Valid || mismatched.SourceValidation != "mismatch" || len(mismatched.Errors) != 1 ||
		!strings.Contains(mismatched.Errors[0], "source SHA-256 mismatch") {
		t.Fatalf("source mismatch report = %+v", mismatched)
	}
}

func TestVEDASHTTPSnapshotIsBounded(t *testing.T) {
	files := []SnapshotFile{
		testSnapshotFile("nuclei/2026/CVE-2026-0401.yaml", testNucleiTemplate("CVE-2026-0401", "Remote", "critical", "[cve]")),
	}
	document, err := json.Marshal(SnapshotDocument{Revision: testRevision, Files: files})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/catalog.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(document)
	}))
	defer server.Close()
	code, stdout, stderr := runVEDAS(t, "-source", server.URL+"/catalog.json", "-sha256", testDigest(string(document)))
	if code != 0 {
		t.Fatalf("HTTP exit code = %d, stderr = %s", code, stderr)
	}
	report := decodeCatalogReport(t, stdout)
	if !report.Valid || report.SourceValidation != "verified" || report.Count != 1 || report.Items[0].TemplateID != "CVE-2026-0401" {
		t.Fatalf("HTTP report = %+v", report)
	}

	oversizedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
	}))
	defer oversizedServer.Close()
	code, _, stderr = runVEDAS(t, "-source", oversizedServer.URL, "-max-bytes", "256")
	if code != 1 || !strings.Contains(stderr, "exceeds 256 bytes") {
		t.Fatalf("oversized HTTP code = %d, stderr = %s", code, stderr)
	}

	slowServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer slowServer.Close()
	code, _, stderr = runVEDAS(t, "-source", slowServer.URL, "-timeout", "25ms")
	if code != 1 || !strings.Contains(stderr, "fetch snapshot") {
		t.Fatalf("slow HTTP code = %d, stderr = %s", code, stderr)
	}
}

func TestVEDASStagedDirectoryAndMissingContent(t *testing.T) {
	directory := t.TempDir()
	nucleiPath := "nuclei/2026/CVE-2026-0501.yaml"
	suricataPath := "suricata/2026/CVE-2026-0501.rules"
	nucleiContent := testNucleiTemplate("CVE-2026-0501", "Staged", "medium", "[cve, staged]")
	rulesContent := "alert http any any -> $HOME_NET any (msg:\"Staged\"; sid:1000501; rev:1;)\n"
	for relativePath, content := range map[string]string{nucleiPath: nucleiContent, suricataPath: rulesContent} {
		fullPath := filepath.Join(directory, filepath.FromSlash(relativePath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := testDigest(nucleiContent) + "  " + nucleiPath + "\n" + testDigest(rulesContent) + "  " + suricataPath + "\n"
	if err := os.WriteFile(filepath.Join(directory, "SHA256SUMS"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, ".revision"), []byte(testRevision+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runVEDAS(t, "-source", directory)
	if code != 0 {
		t.Fatalf("staged directory exit code = %d, stderr = %s", code, stderr)
	}
	report := decodeCatalogReport(t, stdout)
	if !report.Valid || report.Revision != testRevision || report.Count != 2 {
		t.Fatalf("staged report = %+v", report)
	}
	for _, entry := range report.Items {
		if entry.Kind == "nuclei" && (entry.Validation != "metadata_parsed" || entry.TemplateID != "CVE-2026-0501") {
			t.Fatalf("staged nuclei entry = %+v", entry)
		}
		if entry.Kind == "suricata" && entry.Validation != "digest_verified" {
			t.Fatalf("staged suricata entry = %+v", entry)
		}
	}
	if err := os.Remove(filepath.Join(directory, filepath.FromSlash(suricataPath))); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runVEDAS(t, "-source", directory)
	if code != 1 {
		t.Fatalf("missing content exit code = %d, want 1, stderr = %s", code, stderr)
	}
	missingReport := decodeCatalogReport(t, stdout)
	if missingReport.Valid {
		t.Fatalf("missing content report must be invalid: %+v", missingReport)
	}
	for _, entry := range missingReport.Items {
		if entry.Kind == "suricata" && entry.Validation != "unavailable" {
			t.Fatalf("missing suricata validation = %q", entry.Validation)
		}
	}
}
