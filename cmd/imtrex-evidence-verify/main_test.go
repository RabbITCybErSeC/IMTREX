package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/report"
)

type testZipEntry struct {
	name string
	data []byte
}

type testExportFixture struct {
	archivePath   string
	archiveSHA256 string
	entries       []testZipEntry
	findingID     string
	bindingID     string
	snapshotID    string
	requestBody   []byte
	responseBody  []byte
}

func testSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func writeTestArchive(t *testing.T, entries []testZipEntry) string {
	t.Helper()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, entry := range entries {
		output, err := writer.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := output.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "findings-evidence.zip")
	if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return archivePath
}

func writeDeclaredSizeArchive(t *testing.T, entryName string, declaredSize uint64) string {
	t.Helper()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	header := &zip.FileHeader{
		Name:               entryName,
		Method:             zip.Store,
		UncompressedSize64: declaredSize,
		CompressedSize64:   1,
	}
	output, err := writer.CreateRaw(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := output.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "oversized.zip")
	if err := os.WriteFile(archivePath, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return archivePath
}

func buildIMTREXExport(t *testing.T, requestBody, responseBody []byte) testExportFixture {
	t.Helper()
	snapshot := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "traffic-1",
		CapturedAt:      1700000000,
		URL:             "https://evidence.test/login",
		Method:          "POST",
		Status:          200,
		ContentType:     "text/plain",
		ReqHead:         "POST /login HTTP/1.1\r\nHost: evidence.test\r\nContent-Type: application/json",
		RespHead:        "HTTP/1.1 200 OK\r\nContent-Type: text/plain",
		ReqHash:         testSHA256(requestBody),
		RespHash:        testSHA256(responseBody),
		ReqLen:          int64(len(requestBody)),
		RespLen:         int64(len(responseBody)),
		CreatedAt:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	snapshot = snapshot.Normalize()
	snapshot.ID = db.TrafficSnapshotID(snapshot)
	binding := db.FindingTrafficBinding{
		ID:         "b00000000000042",
		FindingID:  "f00000000000007",
		SnapshotID: snapshot.ID,
		Role:       "proof",
		Note:       "verified request and response",
		Position:   0,
		CreatedAt:  time.Date(2026, 12, 20, 12, 0, 1, 0, time.UTC),
		Snapshot:   snapshot,
	}
	finding := &db.DBFinding{
		ID:              "f00000000000007",
		VulnClass:       "TEST",
		Name:            "Evidence export",
		Severity:        "high",
		Summary:         "Export fixture",
		Evidence:        "captured request and response",
		Status:          db.FindingConfirmed,
		CreatedAt:       time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		TrafficBindings: []db.FindingTrafficBinding{binding},
	}
	entries := []testZipEntry{{
		name: report.FindingFilename(finding),
		data: []byte(report.SingleFindingMarkdown(finding, time.Date(2026, 12, 20, 12, 0, 2, 0, time.UTC))),
	}}
	prefix := fmt.Sprintf("evidence/%s/%s/", finding.ID, binding.ID)
	var manifest bytes.Buffer
	if err := json.NewEncoder(&manifest).Encode(binding); err != nil {
		t.Fatal(err)
	}
	entries = append(entries, testZipEntry{name: prefix + "manifest.json", data: manifest.Bytes()})
	for _, side := range []struct {
		name string
		head string
		body []byte
	}{
		{name: "request", head: snapshot.ReqHead, body: requestBody},
		{name: "response", head: snapshot.RespHead, body: responseBody},
	} {
		header := strings.TrimRight(side.head, "\r\n") + "\n\n"
		message := make([]byte, 0, len(header)+len(side.body))
		message = append(message, header...)
		message = append(message, side.body...)
		entries = append(entries, testZipEntry{name: prefix + side.name + ".http", data: message})
		entries = append(entries, testZipEntry{name: prefix + side.name + ".bin", data: append([]byte(nil), side.body...)})
	}
	archivePath := writeTestArchive(t, entries)
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	return testExportFixture{
		archivePath:   archivePath,
		archiveSHA256: testSHA256(archiveBytes),
		entries:       entries,
		findingID:     finding.ID,
		bindingID:     binding.ID,
		snapshotID:    snapshot.ID,
		requestBody:   requestBody,
		responseBody:  responseBody,
	}
}

func cloneTestEntries(entries []testZipEntry) []testZipEntry {
	cloned := make([]testZipEntry, len(entries))
	for index, entry := range entries {
		cloned[index] = testZipEntry{name: entry.name, data: append([]byte(nil), entry.data...)}
	}
	return cloned
}

func modifyTestEntry(t *testing.T, entries []testZipEntry, name string, mutate func([]byte) []byte) []testZipEntry {
	t.Helper()
	cloned := cloneTestEntries(entries)
	for index := range cloned {
		if cloned[index].name == name {
			cloned[index].data = mutate(cloned[index].data)
			return cloned
		}
	}
	t.Fatalf("missing test archive entry %s", name)
	return nil
}

func removeTestEntry(t *testing.T, entries []testZipEntry, name string) []testZipEntry {
	t.Helper()
	kept := make([]testZipEntry, 0, len(entries))
	found := false
	for _, entry := range entries {
		if entry.name == name {
			found = true
			continue
		}
		kept = append(kept, testZipEntry{name: entry.name, data: append([]byte(nil), entry.data...)})
	}
	if !found {
		t.Fatalf("missing test archive entry %s", name)
	}
	return kept
}

func runTestCLI(args ...string) (int, string, string) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestValidIMTREXExportVerifies(t *testing.T) {
	requestBody := append([]byte("{\"user\":\"admin\"}\n"), 0x00, 0xff)
	responseBody := bytes.Repeat([]byte{0x00, 0x80, 0xff, 'o', 'k'}, 257)
	fixture := buildIMTREXExport(t, requestBody, responseBody)

	t.Run("human report without archive hash", func(t *testing.T) {
		code, stdout, stderr := runTestCLI(fixture.archivePath)
		if code != 0 {
			t.Fatalf("exit code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
		for _, expectedText := range []string{
			"Archive SHA-256 check: absent",
			fmt.Sprintf("Binding %s (finding %s): PASS", fixture.bindingID, fixture.findingID),
			"Result: PASS",
		} {
			if !strings.Contains(stdout, expectedText) {
				t.Fatalf("missing %q in %s", expectedText, stdout)
			}
		}
	})

	t.Run("human report with matching archive hash", func(t *testing.T) {
		code, stdout, stderr := runTestCLI("-sha256", fixture.archiveSHA256, fixture.archivePath)
		if code != 0 {
			t.Fatalf("exit code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
		for _, expectedText := range []string{
			"Archive SHA-256 check: matched",
			fixture.archiveSHA256,
			"Result: PASS",
		} {
			if !strings.Contains(stdout, expectedText) {
				t.Fatalf("missing %q in %s", expectedText, stdout)
			}
		}
	})

	t.Run("json report with matching archive hash", func(t *testing.T) {
		code, stdout, stderr := runTestCLI("-json", "-sha256", fixture.archiveSHA256, fixture.archivePath)
		if code != 0 {
			t.Fatalf("exit code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
		var report VerificationReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("invalid JSON report: %v\n%s", err, stdout)
		}
		if !report.Passed || report.Archive != fixture.archivePath || report.ArchiveSHA256 != fixture.archiveSHA256 || report.ExpectedSHA256 != fixture.archiveSHA256 || report.ArchiveHashStatus != "matched" {
			t.Fatalf("unexpected report: %+v", report)
		}
		if len(report.Bindings) != 1 {
			t.Fatalf("expected one binding, got %d", len(report.Bindings))
		}
		binding := report.Bindings[0]
		if binding.BindingID != fixture.bindingID || binding.FindingID != fixture.findingID || binding.SnapshotID != fixture.snapshotID || !binding.Passed || len(binding.Problems) != 0 {
			t.Fatalf("unexpected binding check: %+v", binding)
		}
	})
}

func TestTamperingReportsExactBindingID(t *testing.T) {
	requestBody := append([]byte("request-proof-body"), 0x00, 0xfe, 0xff)
	responseBody := append([]byte("response-proof-body"), 0x00, 0x01, 0xff)
	fixture := buildIMTREXExport(t, requestBody, responseBody)
	prefix := fmt.Sprintf("evidence/%s/%s/", fixture.findingID, fixture.bindingID)
	manifestName := prefix + "manifest.json"
	requestBinaryName := prefix + "request.bin"
	responseBinaryName := prefix + "response.bin"
	requestMessageName := prefix + "request.http"
	responseMessageName := prefix + "response.http"

	cases := []struct {
		name    string
		entries func(t *testing.T) []testZipEntry
	}{
		{
			name: "request binary byte",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, requestBinaryName, func(data []byte) []byte {
					data[0] ^= 0x01
					return data
				})
			},
		},
		{
			name: "response binary byte",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, responseBinaryName, func(data []byte) []byte {
					data[len(data)-1] ^= 0x01
					return data
				})
			},
		},
		{
			name: "request message byte",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, requestMessageName, func(data []byte) []byte {
					data[len(data)-1] ^= 0x01
					return data
				})
			},
		},
		{
			name: "response message byte",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, responseMessageName, func(data []byte) []byte {
					data[len(data)-1] ^= 0x01
					return data
				})
			},
		},
		{
			name: "manifest metadata byte",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, manifestName, func(data []byte) []byte {
					replaced := bytes.Replace(data, []byte("evidence.test/login"), []byte("evidence.test/logon"), 1)
					if bytes.Equal(replaced, data) {
						t.Fatal("manifest replacement did not change data")
					}
					return replaced
				})
			},
		},
		{
			name: "manifest invalid json",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, manifestName, func(data []byte) []byte {
					data[len(data)-2] ^= 0x01
					return data
				})
			},
		},
		{
			name: "manifest binding id mismatch",
			entries: func(t *testing.T) []testZipEntry {
				return modifyTestEntry(t, fixture.entries, manifestName, func(data []byte) []byte {
					original := []byte(fmt.Sprintf(`"id":"%s"`, fixture.bindingID))
					replacement := []byte(fmt.Sprintf(`"id":"%s"`, fixture.bindingID+"tampered"))
					replaced := bytes.Replace(data, original, replacement, 1)
					if bytes.Equal(replaced, data) {
						t.Fatal("manifest id replacement did not change data")
					}
					return replaced
				})
			},
		},
		{
			name: "missing manifest",
			entries: func(t *testing.T) []testZipEntry {
				return removeTestEntry(t, fixture.entries, manifestName)
			},
		},
		{
			name: "missing request binary",
			entries: func(t *testing.T) []testZipEntry {
				return removeTestEntry(t, fixture.entries, requestBinaryName)
			},
		},
		{
			name: "missing response message",
			entries: func(t *testing.T) []testZipEntry {
				return removeTestEntry(t, fixture.entries, responseMessageName)
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			archivePath := writeTestArchive(t, testCase.entries(t))
			code, stdout, stderr := runTestCLI(archivePath)
			if code == 0 {
				t.Fatalf("expected non-zero exit, stdout %s, stderr %s", stdout, stderr)
			}
			diagnostic := stdout + stderr
			expectedBinding := fmt.Sprintf("Binding %s (finding %s): FAIL", fixture.bindingID, fixture.findingID)
			if !strings.Contains(diagnostic, expectedBinding) {
				t.Fatalf("missing binding diagnostic %q in %s", expectedBinding, diagnostic)
			}
			if !strings.Contains(stdout, "Result: FAIL") {
				t.Fatalf("missing failure result in %s", stdout)
			}
		})
	}

	t.Run("json report reports failing binding", func(t *testing.T) {
		entries := modifyTestEntry(t, fixture.entries, requestBinaryName, func(data []byte) []byte {
			data[0] ^= 0x01
			return data
		})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI("-json", archivePath)
		if code == 0 {
			t.Fatalf("expected non-zero exit, stdout %s, stderr %s", stdout, stderr)
		}
		var report VerificationReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("invalid JSON report: %v\n%s", err, stdout)
		}
		if report.Passed || len(report.Bindings) != 1 {
			t.Fatalf("unexpected report: %+v", report)
		}
		binding := report.Bindings[0]
		if binding.BindingID != fixture.bindingID || binding.Passed || len(binding.Problems) == 0 {
			t.Fatalf("unexpected binding check: %+v", binding)
		}
	})
}

func TestArchiveHashMismatchFails(t *testing.T) {
	fixture := buildIMTREXExport(t, []byte("request body"), []byte("response body"))
	wrongHash := strings.Repeat("0", 64)
	if wrongHash == fixture.archiveSHA256 {
		t.Fatal("unexpected hash collision with test fixture")
	}

	code, stdout, stderr := runTestCLI("-sha256", wrongHash, fixture.archivePath)
	if code == 0 {
		t.Fatalf("expected non-zero exit, stdout %s, stderr %s", stdout, stderr)
	}
	for _, expectedText := range []string{
		"Archive SHA-256 check: mismatched",
		wrongHash,
		fmt.Sprintf("Binding %s (finding %s): PASS", fixture.bindingID, fixture.findingID),
		"Result: FAIL",
	} {
		if !strings.Contains(stdout, expectedText) {
			t.Fatalf("missing %q in %s", expectedText, stdout)
		}
	}

	t.Run("json mismatch status", func(t *testing.T) {
		code, stdout, stderr := runTestCLI("-json", "-sha256", wrongHash, fixture.archivePath)
		if code == 0 {
			t.Fatalf("expected non-zero exit, stdout %s, stderr %s", stdout, stderr)
		}
		var report VerificationReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("invalid JSON report: %v\n%s", err, stdout)
		}
		if report.Passed || report.ArchiveHashStatus != "mismatched" || report.ExpectedSHA256 != wrongHash || len(report.Bindings) != 1 || !report.Bindings[0].Passed {
			t.Fatalf("unexpected report: %+v", report)
		}
	})

	t.Run("json absent status", func(t *testing.T) {
		code, stdout, stderr := runTestCLI("-json", fixture.archivePath)
		if code != 0 {
			t.Fatalf("exit code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
		var report VerificationReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("invalid JSON report: %v\n%s", err, stdout)
		}
		if !report.Passed || report.ArchiveHashStatus != "absent" || report.ExpectedSHA256 != "" {
			t.Fatalf("unexpected report: %+v", report)
		}
	})
}

func TestRejectsUnsafeZIPArchives(t *testing.T) {
	fixture := buildIMTREXExport(t, []byte("request body"), []byte("response body"))

	t.Run("path traversal", func(t *testing.T) {
		entries := append(cloneTestEntries(fixture.entries), testZipEntry{name: "../escape.txt", data: []byte("escape")})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "unsafe archive path") {
			t.Fatalf("expected unsafe path rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("absolute path", func(t *testing.T) {
		entries := append(cloneTestEntries(fixture.entries), testZipEntry{name: "/tmp/escape.txt", data: []byte("escape")})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "unsafe archive path") {
			t.Fatalf("expected absolute path rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("backslash path", func(t *testing.T) {
		entries := append(cloneTestEntries(fixture.entries), testZipEntry{name: `evidence\7\42\request.bin`, data: []byte("escape")})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "unsafe archive path") {
			t.Fatalf("expected backslash path rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("duplicate entry", func(t *testing.T) {
		entries := append(cloneTestEntries(fixture.entries), testZipEntry{name: fmt.Sprintf("evidence/%s/%s/request.bin", fixture.findingID, fixture.bindingID), data: []byte("duplicate")})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "duplicate archive entry") {
			t.Fatalf("expected duplicate rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("unexpected entry", func(t *testing.T) {
		entries := append(cloneTestEntries(fixture.entries), testZipEntry{name: "notes.txt", data: []byte("unexpected")})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "unexpected archive entry") {
			t.Fatalf("expected unexpected entry rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("invalid evidence attachment path", func(t *testing.T) {
		entries := append(cloneTestEntries(fixture.entries), testZipEntry{name: fmt.Sprintf("evidence/%s/%s/extra.txt", fixture.findingID, fixture.bindingID), data: []byte("unexpected")})
		archivePath := writeTestArchive(t, entries)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "invalid evidence attachment path") {
			t.Fatalf("expected invalid evidence path rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("oversized attachment declaration", func(t *testing.T) {
		archivePath := writeDeclaredSizeArchive(t, fmt.Sprintf("evidence/%s/%s/response.bin", fixture.findingID, fixture.bindingID), uint64(maxEntryBytes)+1)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "exceeds the size limit") {
			t.Fatalf("expected oversized entry rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})

	t.Run("oversized manifest declaration", func(t *testing.T) {
		archivePath := writeDeclaredSizeArchive(t, fmt.Sprintf("evidence/%s/%s/manifest.json", fixture.findingID, fixture.bindingID), uint64(maxManifestBytes)+1)
		code, stdout, stderr := runTestCLI(archivePath)
		if code == 0 || !strings.Contains(stdout+stderr, "exceeds the size limit") {
			t.Fatalf("expected oversized manifest rejection, code %d, stdout %s, stderr %s", code, stdout, stderr)
		}
	})
}

func TestUsageErrorsAndMissingArchive(t *testing.T) {
	if code, _, stderr := runTestCLI(); code != 2 || !strings.Contains(stderr, "expected exactly one archive path") {
		t.Fatalf("expected usage error, code %d, stderr %s", code, stderr)
	}
	if code, _, _ := runTestCLI("-unknown"); code != 2 {
		t.Fatalf("expected unknown flag usage error, code %d", code)
	}
	if code, _, _ := runTestCLI("first.zip", "second.zip"); code != 2 {
		t.Fatalf("expected extra argument usage error, code %d", code)
	}
	missingPath := filepath.Join(t.TempDir(), "missing.zip")
	code, stdout, stderr := runTestCLI(missingPath)
	if code == 0 || !strings.Contains(stdout, "cannot read archive") || !strings.Contains(stdout, "Result: FAIL") {
		t.Fatalf("expected missing archive failure, code %d, stdout %s, stderr %s", code, stdout, stderr)
	}
}
