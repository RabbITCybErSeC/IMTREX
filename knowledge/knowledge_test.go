package knowledge

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestKnowledgeExactIDLookupIsCaseInsensitive(t *testing.T) {
	index, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cases := []struct {
		name        string
		query       string
		source      string
		expectedID  string
		expectedURL string
	}{
		{"attack uppercase", "T1190", "", "T1190", "https://attack.mitre.org/techniques/T1190/"},
		{"attack lowercase", "t1190", "mitre attack", "T1190", "https://attack.mitre.org/techniques/T1190/"},
		{"attack subtechnique", "T1505.003", "", "T1505.003", "https://attack.mitre.org/techniques/T1505/003/"},
		{"wstg uppercase", "WSTG-INPV-05", "", "WSTG-INPV-05", "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection/"},
		{"wstg lowercase", "wstg-inpv-05", "owasp", "WSTG-INPV-05", "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection/"},
		{"cwe uppercase", "CWE-89", "", "CWE-89", "https://cwe.mitre.org/data/definitions/89.html"},
		{"cwe lowercase", "cwe-89", "mitre cwe", "CWE-89", "https://cwe.mitre.org/data/definitions/89.html"},
		{"cwe ssrf", "cwe-918", "", "CWE-918", "https://cwe.mitre.org/data/definitions/918.html"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := index.Lookup(testCase.query, testCase.source, 5)
			if result.Match != "exact_id" {
				t.Fatalf("match = %q, want exact_id", result.Match)
			}
			if result.Count != 1 || len(result.Results) != 1 {
				t.Fatalf("count = %d, results = %d, want 1", result.Count, len(result.Results))
			}
			entry := result.Results[0]
			if entry.ID != testCase.expectedID {
				t.Fatalf("id = %q, want %q", entry.ID, testCase.expectedID)
			}
			if entry.URL != testCase.expectedURL {
				t.Fatalf("url = %q, want %q", entry.URL, testCase.expectedURL)
			}
			if entry.Source == "" || entry.Title == "" || entry.Summary == "" {
				t.Fatalf("entry missing required fields: %+v", entry)
			}
			if len(result.Sources) != 1 || result.Sources[0].License == "" || result.Sources[0].UpstreamURL == "" {
				t.Fatalf("source provenance missing: %+v", result.Sources)
			}
		})
	}
}

func TestKnowledgeKeywordSearchFindsRelevantEntries(t *testing.T) {
	index, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cases := []struct {
		name           string
		query          string
		source         string
		limit          int
		expectedIDs    []string
		excludedSource string
	}{
		{"sql injection", "SQL injection", "", 10, []string{"CWE-89", "WSTG-INPV-05"}, ""},
		{"ssrf", "SSRF", "", 10, []string{"CWE-918", "WSTG-INPV-19"}, ""},
		{"command injection", "command injection", "", 10, []string{"WSTG-INPV-12", "CWE-78"}, ""},
		{"cross site scripting", "cross site scripting", "wstg", 10, []string{"WSTG-INPV-01", "WSTG-INPV-02"}, "cwe"},
		{"source filter attack", "exploit public-facing application", "attack", 5, []string{"T1190"}, "wstg"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := index.Lookup(testCase.query, testCase.source, testCase.limit)
			if result.Match != "keyword" {
				t.Fatalf("match = %q, want keyword", result.Match)
			}
			if result.Count == 0 || result.Count > maxResultLimit {
				t.Fatalf("count = %d, want 1..%d", result.Count, maxResultLimit)
			}
			if result.Count != len(result.Results) {
				t.Fatalf("count = %d but results = %d", result.Count, len(result.Results))
			}
			foundIDs := map[string]bool{}
			for _, entry := range result.Results {
				foundIDs[entry.ID] = true
				if entry.Source == "" || entry.Title == "" || entry.Summary == "" || entry.URL == "" {
					t.Fatalf("entry missing required fields: %+v", entry)
				}
				if utf8.RuneCountInString(entry.Summary) > maxSummaryRunes {
					t.Fatalf("summary for %s exceeds cap: %d", entry.ID, utf8.RuneCountInString(entry.Summary))
				}
				if !strings.HasPrefix(entry.URL, "https://") {
					t.Fatalf("url for %s is not https: %s", entry.ID, entry.URL)
				}
				if testCase.excludedSource != "" && entry.Source == testCase.excludedSource {
					t.Fatalf("entry %s source = %q, excluded by filter", entry.ID, entry.Source)
				}
			}
			for _, expectedID := range testCase.expectedIDs {
				if !foundIDs[expectedID] {
					t.Fatalf("expected %s in results, got %+v", expectedID, result.Results)
				}
			}
		})
	}
}

func TestKnowledgeKeywordSearchIsDeterministicAndCapped(t *testing.T) {
	index, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	first := index.Lookup("injection", "", 50)
	if first.Count != maxResultLimit || len(first.Results) != maxResultLimit {
		t.Fatalf("count = %d, want capped at %d", first.Count, maxResultLimit)
	}
	second := index.Lookup("injection", "", 50)
	if first.Count != second.Count {
		t.Fatalf("counts differ: %d vs %d", first.Count, second.Count)
	}
	for position := range first.Results {
		if first.Results[position].ID != second.Results[position].ID {
			t.Fatalf("result %d differs: %s vs %s", position, first.Results[position].ID, second.Results[position].ID)
		}
	}
	defaultLimited := index.Lookup("injection", "", 0)
	if defaultLimited.Count > defaultResultLimit {
		t.Fatalf("default limit count = %d, want <= %d", defaultLimited.Count, defaultResultLimit)
	}
	small := index.Lookup("injection", "", 2)
	if small.Count != 2 {
		t.Fatalf("limit 2 count = %d", small.Count)
	}
}

func TestKnowledgeEmptyAndUnknownQueries(t *testing.T) {
	index, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, query := range []string{"", "   ", "zzzznonexistenttoken"} {
		result := index.Lookup(query, "", 5)
		if result.Match != "none" || result.Count != 0 || len(result.Results) != 0 {
			t.Fatalf("query %q returned %+v, want no results", query, result)
		}
		if result.Results == nil {
			t.Fatalf("query %q returned nil results slice", query)
		}
	}
	invalidSource := index.Lookup("T1190", "not-a-source", 5)
	if invalidSource.Match != "none" || invalidSource.Count != 0 {
		t.Fatalf("invalid source returned %+v", invalidSource)
	}
	filteredOut := index.Lookup("T1190", "cwe", 5)
	if filteredOut.Match != "none" || filteredOut.Count != 0 {
		t.Fatalf("filtered exact id returned %+v", filteredOut)
	}
}

func TestKnowledgeEveryEntryHasRequiredFields(t *testing.T) {
	index, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(index.sources) != 3 {
		t.Fatalf("sources = %d, want 3", len(index.sources))
	}
	if len(index.entries) < 150 {
		t.Fatalf("entries = %d, want curated pack", len(index.entries))
	}
	sourceIDs := map[string]bool{}
	for _, source := range index.sources {
		if source.ID == "" || source.Name == "" || source.UpstreamURL == "" || source.License == "" || source.Retrieved == "" {
			t.Fatalf("source metadata incomplete: %+v", source)
		}
		sourceIDs[source.ID] = true
	}
	for _, entry := range index.entries {
		if entry.ID == "" || entry.Source == "" || entry.Title == "" || entry.Summary == "" || entry.URL == "" {
			t.Fatalf("entry incomplete: %+v", entry)
		}
		if !sourceIDs[entry.Source] {
			t.Fatalf("entry %s has unknown source %q", entry.ID, entry.Source)
		}
		if utf8.RuneCountInString(entry.Summary) > maxSummaryRunes {
			t.Fatalf("entry %s summary is %d runes", entry.ID, utf8.RuneCountInString(entry.Summary))
		}
		if !strings.HasPrefix(entry.URL, "https://") {
			t.Fatalf("entry %s url is not https: %s", entry.ID, entry.URL)
		}
	}
}

func TestKnowledgeNoticeRecordsDataDigests(t *testing.T) {
	noticeBytes, err := os.ReadFile("NOTICE")
	if err != nil {
		t.Fatalf("read NOTICE: %v", err)
	}
	notice := string(noticeBytes)
	for _, source := range []struct {
		path     string
		fileName string
	}{
		{"data/attack.json", "attack"},
		{"data/wstg.json", "wstg"},
		{"data/cwe.json", "cwe"},
	} {
		content, err := embeddedData.ReadFile(source.path)
		if err != nil {
			t.Fatalf("read embedded %s: %v", source.path, err)
		}
		sum := sha256.Sum256(content)
		digest := hex.EncodeToString(sum[:])
		if !strings.Contains(notice, digest) {
			t.Fatalf("NOTICE missing SHA-256 %s for %s", digest, source.path)
		}
		if !strings.Contains(notice, source.path) {
			t.Fatalf("NOTICE missing data path %s", source.path)
		}
		if !strings.Contains(notice, "License:") || !strings.Contains(notice, "Retrieved:") {
			t.Fatalf("NOTICE missing provenance fields")
		}
	}
}

func TestKnowledgeSummaryCap(t *testing.T) {
	longSummary := strings.Repeat("a", maxSummaryRunes+50)
	capped := capSummary(longSummary)
	if utf8.RuneCountInString(capped) != maxSummaryRunes {
		t.Fatalf("capped length = %d, want %d", utf8.RuneCountInString(capped), maxSummaryRunes)
	}
	if !strings.HasSuffix(capped, "...") {
		t.Fatalf("capped summary does not end with ellipsis: %q", capped)
	}
	shortSummary := "short summary"
	if capSummary(shortSummary) != shortSummary {
		t.Fatalf("short summary changed")
	}
}
