package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type VerificationReport struct {
	Archive           string         `json:"archive"`
	ArchiveSHA256     string         `json:"archive_sha256,omitempty"`
	ExpectedSHA256    string         `json:"expected_sha256,omitempty"`
	ArchiveHashStatus string         `json:"archive_hash_status"`
	Bindings          []BindingCheck `json:"bindings"`
	Errors            []string       `json:"errors,omitempty"`
	Passed            bool           `json:"passed"`
}

type BindingCheck struct {
	BindingID    string   `json:"binding_id"`
	FindingID    string   `json:"finding_id"`
	ManifestPath string   `json:"manifest_path"`
	SnapshotID   string   `json:"snapshot_id,omitempty"`
	Passed       bool     `json:"passed"`
	Problems     []string `json:"problems,omitempty"`
}

type evidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type evidenceBinding struct {
	ID         int64            `json:"id,string"`
	FindingID  int64            `json:"finding_id,string"`
	SnapshotID string           `json:"snapshot_id"`
	Role       string           `json:"role"`
	Note       string           `json:"note"`
	Position   int              `json:"position"`
	CreatedAt  time.Time        `json:"created_at"`
	Snapshot   evidenceSnapshot `json:"snapshot"`
}

type evidenceAttachments struct {
	findingID    string
	bindingID    string
	manifestPath string
	files        map[string][]byte
}

const (
	maxArchiveEntries = 4096
	maxEntryBytes     = 64 << 20
	maxManifestBytes  = 4 << 20
	maxTotalBytes     = 256 << 20
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet("imtrex-evidence-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	expectedSHA256 := flags.String("sha256", "", "expected SHA-256 digest of the archive file")
	asJSON := flags.Bool("json", false, "print the verification report as JSON")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: imtrex-evidence-verify [-sha256 <hex>] [-json] <archive.zip>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	positional := flags.Args()
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "error: expected exactly one archive path")
		flags.Usage()
		return 2
	}
	archivePath := positional[0]
	expected := strings.TrimSpace(*expectedSHA256)
	report := verifyArchive(archivePath, expected)
	if err := writeReport(stdout, report, *asJSON); err != nil {
		fmt.Fprintf(stderr, "error: cannot write report: %v\n", err)
		return 1
	}
	if report.Passed {
		return 0
	}
	return 1
}

func verifyArchive(archivePath string, expectedSHA256 string) VerificationReport {
	report := VerificationReport{
		Archive:           archivePath,
		ExpectedSHA256:    expectedSHA256,
		ArchiveHashStatus: "absent",
		Bindings:          []BindingCheck{},
	}
	if expectedSHA256 != "" {
		report.ArchiveHashStatus = "mismatched"
	}
	archiveDigest, err := fileSHA256(archivePath)
	if err != nil {
		report.Errors = append(report.Errors, fmt.Sprintf("cannot read archive: %v", err))
		return report
	}
	report.ArchiveSHA256 = archiveDigest
	if expectedSHA256 != "" {
		if strings.EqualFold(expectedSHA256, archiveDigest) {
			report.ArchiveHashStatus = "matched"
		} else {
			report.Errors = append(report.Errors, fmt.Sprintf("archive SHA-256 mismatch: expected %s, got %s", expectedSHA256, archiveDigest))
		}
	}
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		report.Errors = append(report.Errors, fmt.Sprintf("not a readable ZIP archive: %v", err))
		return report
	}
	defer reader.Close()
	entries, entryProblems := readZipEntries(reader)
	if len(entryProblems) > 0 {
		report.Errors = append(report.Errors, entryProblems...)
		return report
	}
	attachments, structuralProblems := collectEvidenceBindings(entries)
	if len(structuralProblems) > 0 {
		report.Errors = append(report.Errors, structuralProblems...)
		return report
	}
	for _, bindingAttachments := range attachments {
		report.Bindings = append(report.Bindings, checkEvidenceBinding(bindingAttachments))
	}
	report.Passed = reportPassed(report)
	return report
}

func fileSHA256(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func readZipEntries(reader *zip.ReadCloser) (map[string][]byte, []string) {
	if len(reader.File) > maxArchiveEntries {
		return nil, []string{fmt.Sprintf("archive has %d entries, exceeding the limit of %d", len(reader.File), maxArchiveEntries)}
	}
	entries := make(map[string][]byte, len(reader.File))
	seenNames := make(map[string]bool, len(reader.File))
	var totalBytes int64
	for _, zipEntry := range reader.File {
		if problem := validateArchivePath(zipEntry.Name); problem != "" {
			return nil, []string{problem}
		}
		if seenNames[zipEntry.Name] {
			return nil, []string{fmt.Sprintf("duplicate archive entry: %s", zipEntry.Name)}
		}
		seenNames[zipEntry.Name] = true
		if zipEntry.FileInfo().IsDir() {
			continue
		}
		entryLimit := int64(maxEntryBytes)
		if path.Base(zipEntry.Name) == "manifest.json" {
			entryLimit = maxManifestBytes
		}
		if zipEntry.UncompressedSize64 > uint64(entryLimit) {
			return nil, []string{fmt.Sprintf("archive entry %s exceeds the size limit of %d bytes", zipEntry.Name, entryLimit)}
		}
		content, err := readZipEntry(zipEntry, entryLimit)
		if err != nil {
			return nil, []string{err.Error()}
		}
		totalBytes += int64(len(content))
		if totalBytes > maxTotalBytes {
			return nil, []string{fmt.Sprintf("archive uncompressed content exceeds the limit of %d bytes", maxTotalBytes)}
		}
		entries[zipEntry.Name] = content
	}
	return entries, nil
}

func readZipEntry(zipEntry *zip.File, limit int64) ([]byte, error) {
	stream, err := zipEntry.Open()
	if err != nil {
		return nil, fmt.Errorf("cannot open archive entry %s: %w", zipEntry.Name, err)
	}
	defer stream.Close()
	content, err := io.ReadAll(io.LimitReader(stream, limit+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read archive entry %s: %w", zipEntry.Name, err)
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("archive entry %s exceeds the size limit of %d bytes", zipEntry.Name, limit)
	}
	return content, nil
}

func validateArchivePath(entryName string) string {
	if entryName == "" {
		return "archive contains an empty entry name"
	}
	if strings.ContainsRune(entryName, '\\') {
		return fmt.Sprintf("unsafe archive path (backslash): %q", entryName)
	}
	if strings.ContainsRune(entryName, '\x00') {
		return fmt.Sprintf("unsafe archive path (NUL byte): %q", entryName)
	}
	if strings.HasPrefix(entryName, "/") || path.IsAbs(entryName) {
		return fmt.Sprintf("unsafe archive path (absolute): %q", entryName)
	}
	trimmed := strings.TrimSuffix(entryName, "/")
	if trimmed == "" {
		return fmt.Sprintf("unsafe archive path: %q", entryName)
	}
	cleaned := path.Clean(trimmed)
	if cleaned != trimmed || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Sprintf("unsafe archive path (path traversal): %q", entryName)
	}
	firstSegment := strings.SplitN(trimmed, "/", 2)[0]
	if strings.ContainsRune(firstSegment, ':') {
		return fmt.Sprintf("unsafe archive path (drive prefix): %q", entryName)
	}
	return ""
}

func collectEvidenceBindings(entries map[string][]byte) ([]evidenceAttachments, []string) {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	byPrefix := make(map[string]*evidenceAttachments)
	var structuralProblems []string
	for _, name := range names {
		if !strings.HasPrefix(name, "evidence/") {
			if !isRootMarkdownFile(name) {
				structuralProblems = append(structuralProblems, fmt.Sprintf("unexpected archive entry: %s", name))
			}
			continue
		}
		segments := strings.Split(name, "/")
		if len(segments) != 4 || !isPositiveDecimal(segments[1]) || !isPositiveDecimal(segments[2]) || !isAllowedAttachmentName(segments[3]) {
			structuralProblems = append(structuralProblems, fmt.Sprintf("invalid evidence attachment path: %s", name))
			continue
		}
		prefix := "evidence/" + segments[1] + "/" + segments[2]
		attachments := byPrefix[prefix]
		if attachments == nil {
			attachments = &evidenceAttachments{
				findingID:    segments[1],
				bindingID:    segments[2],
				manifestPath: prefix + "/manifest.json",
				files:        map[string][]byte{},
			}
			byPrefix[prefix] = attachments
		}
		attachments.files[segments[3]] = entries[name]
	}
	prefixes := make([]string, 0, len(byPrefix))
	for prefix := range byPrefix {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	ordered := make([]evidenceAttachments, 0, len(prefixes))
	for _, prefix := range prefixes {
		ordered = append(ordered, *byPrefix[prefix])
	}
	return ordered, structuralProblems
}

func isRootMarkdownFile(name string) bool {
	return strings.HasSuffix(name, ".md") && !strings.Contains(name, "/")
}

func isPositiveDecimal(value string) bool {
	if value == "" {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	return err == nil && parsed > 0
}

func isAllowedAttachmentName(name string) bool {
	switch name {
	case "manifest.json", "request.http", "response.http", "request.bin", "response.bin":
		return true
	default:
		return false
	}
}

func checkEvidenceBinding(attachments evidenceAttachments) BindingCheck {
	check := BindingCheck{
		BindingID:    attachments.bindingID,
		FindingID:    attachments.findingID,
		ManifestPath: attachments.manifestPath,
	}
	manifestBytes, hasManifest := attachments.files["manifest.json"]
	if !hasManifest {
		check.Problems = append(check.Problems, "missing manifest.json")
		return check
	}
	var binding evidenceBinding
	if err := json.Unmarshal(manifestBytes, &binding); err != nil {
		check.Problems = append(check.Problems, fmt.Sprintf("manifest.json is not a valid binding document: %v", err))
		return check
	}
	check.SnapshotID = binding.Snapshot.ID
	if strconv.FormatInt(binding.FindingID, 10) != attachments.findingID {
		check.Problems = append(check.Problems, fmt.Sprintf("manifest finding_id %d does not match attachment path finding ID %s", binding.FindingID, attachments.findingID))
	}
	if strconv.FormatInt(binding.ID, 10) != attachments.bindingID {
		check.Problems = append(check.Problems, fmt.Sprintf("manifest binding id %d does not match attachment path binding ID %s", binding.ID, attachments.bindingID))
	}
	if binding.SnapshotID != binding.Snapshot.ID {
		check.Problems = append(check.Problems, fmt.Sprintf("manifest snapshot_id %q does not match snapshot id %q", binding.SnapshotID, binding.Snapshot.ID))
	}
	computedSnapshotID := snapshotDigest(binding.Snapshot)
	if binding.Snapshot.ID != computedSnapshotID {
		check.Problems = append(check.Problems, fmt.Sprintf("snapshot id %q does not match the recorded snapshot metadata digest %q", binding.Snapshot.ID, computedSnapshotID))
	}
	checkBindingSide(&check, binding.Snapshot, "request", attachments.files)
	checkBindingSide(&check, binding.Snapshot, "response", attachments.files)
	check.Passed = len(check.Problems) == 0
	return check
}

func checkBindingSide(check *BindingCheck, snapshot evidenceSnapshot, side string, files map[string][]byte) {
	recordedHash := snapshot.ReqHash
	recordedLength := snapshot.ReqLen
	headerBlock := snapshot.ReqHead
	if side == "response" {
		recordedHash = snapshot.RespHash
		recordedLength = snapshot.RespLen
		headerBlock = snapshot.RespHead
	}
	binaryName := side + ".bin"
	messageName := side + ".http"
	body, hasBody := files[binaryName]
	message, hasMessage := files[messageName]
	if !hasBody {
		check.Problems = append(check.Problems, "missing "+binaryName)
	}
	if !hasMessage {
		check.Problems = append(check.Problems, "missing "+messageName)
	}
	if recordedLength < 0 {
		check.Problems = append(check.Problems, fmt.Sprintf("%s recorded length is negative: %d", binaryName, recordedLength))
	}
	if hasBody {
		if int64(len(body)) != recordedLength {
			check.Problems = append(check.Problems, fmt.Sprintf("%s length %d does not match the recorded length %d", binaryName, len(body), recordedLength))
		}
		actualHash := sha256Hex(body)
		if actualHash != recordedHash {
			check.Problems = append(check.Problems, fmt.Sprintf("%s SHA-256 %s does not match the recorded digest %s", binaryName, actualHash, recordedHash))
		}
	}
	if hasMessage && hasBody {
		expectedMessage := reconstructHTTPMessage(headerBlock, body)
		if !bytes.Equal(message, expectedMessage) {
			check.Problems = append(check.Problems, fmt.Sprintf("%s does not match the recorded header block and %s body byte-for-byte", messageName, binaryName))
		}
	}
}

func reconstructHTTPMessage(headerBlock string, body []byte) []byte {
	head := strings.TrimRight(headerBlock, "\r\n") + "\n\n"
	message := make([]byte, 0, len(head)+len(body))
	message = append(message, head...)
	message = append(message, body...)
	return message
}

func sha256Hex(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func cleanUTF8(value string) string {
	if strings.IndexByte(value, 0) >= 0 {
		value = strings.ReplaceAll(value, "\x00", "")
	}
	return strings.ToValidUTF8(value, "\uFFFD")
}

func normalizeSnapshot(snapshot evidenceSnapshot) evidenceSnapshot {
	snapshot.SourceTrafficID = cleanUTF8(snapshot.SourceTrafficID)
	snapshot.URL = cleanUTF8(snapshot.URL)
	snapshot.Method = cleanUTF8(snapshot.Method)
	snapshot.ContentType = cleanUTF8(snapshot.ContentType)
	snapshot.ReqHead = cleanUTF8(snapshot.ReqHead)
	snapshot.RespHead = cleanUTF8(snapshot.RespHead)
	return snapshot
}

func snapshotDigest(snapshot evidenceSnapshot) string {
	snapshot = normalizeSnapshot(snapshot)
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func reportPassed(report VerificationReport) bool {
	if len(report.Errors) > 0 {
		return false
	}
	if report.ExpectedSHA256 != "" && report.ArchiveHashStatus != "matched" {
		return false
	}
	for _, binding := range report.Bindings {
		if !binding.Passed {
			return false
		}
	}
	return true
}

func writeReport(writer io.Writer, report VerificationReport, asJSON bool) error {
	if asJSON {
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	writeHumanReport(writer, report)
	return nil
}

func writeHumanReport(writer io.Writer, report VerificationReport) {
	fmt.Fprintf(writer, "Archive: %s\n", report.Archive)
	if report.ArchiveSHA256 != "" {
		fmt.Fprintf(writer, "Archive SHA-256: %s\n", report.ArchiveSHA256)
	}
	switch report.ArchiveHashStatus {
	case "matched":
		fmt.Fprintf(writer, "Archive SHA-256 check: matched (%s)\n", report.ExpectedSHA256)
	case "mismatched":
		fmt.Fprintf(writer, "Archive SHA-256 check: mismatched (expected %s)\n", report.ExpectedSHA256)
	default:
		fmt.Fprintln(writer, "Archive SHA-256 check: absent (no -sha256 provided)")
	}
	passedCount := 0
	for _, binding := range report.Bindings {
		if binding.Passed {
			passedCount++
		}
	}
	fmt.Fprintf(writer, "Evidence bindings: %d checked, %d passed, %d failed\n", len(report.Bindings), passedCount, len(report.Bindings)-passedCount)
	for _, binding := range report.Bindings {
		status := "FAIL"
		if binding.Passed {
			status = "PASS"
		}
		fmt.Fprintf(writer, "Binding %s (finding %s): %s\n", binding.BindingID, binding.FindingID, status)
		for _, problem := range binding.Problems {
			fmt.Fprintf(writer, "  - %s\n", problem)
		}
	}
	if len(report.Errors) > 0 {
		fmt.Fprintln(writer, "Archive errors:")
		for _, problem := range report.Errors {
			fmt.Fprintf(writer, "  - %s\n", problem)
		}
	}
	if report.Passed {
		fmt.Fprintln(writer, "Result: PASS")
	} else {
		fmt.Fprintln(writer, "Result: FAIL")
	}
}
