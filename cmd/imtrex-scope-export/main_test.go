package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runExporter(t *testing.T, args []string, input string) (int, string, string) {
	t.Helper()
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	code := run(args, strings.NewReader(input), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestExportsOnlyOperatorApprovedScope(t *testing.T) {
	input := `{
  "task_id": 42,
  "domains": ["Direct.Example.COM"],
  "cidrs": ["198.51.100.77/24"],
  "networks": ["2001:db8::1"],
  "task_scope": [
    {"kind":"root_domain","domain":"Example.COM.","source":"agent","approved_by_operator":true,"expanded":false},
    {"kind":"subdomain","domain":"*.Api.Example.com","source":"manual","approved_by_operator":true,"expanded":false},
    {"kind":"subdomain","domain":"pending.example.com","source":"agent","approved_by_operator":false,"expanded":false},
    {"kind":"root_domain","domain":"expanded.example.com","source":"manual","approved_by_operator":true,"expanded":true},
    {"kind":"ip","net":"203.0.113.10","source":"manual","approved_by_operator":true},
    {"kind":"cidr","net":"10.20.30.99/24","source":"agent","approved_by_operator":false},
    {"kind":"company","company_id":9,"source":"manual","approved_by_operator":true}
  ],
  "task_scope_egress": [
    {"kind":"domain","value":"Frozen.Example.ORG."},
    {"kind":"ip","value":"203.0.113.10"}
  ],
  "company_scope": [
    {"kind":"domain","domain":"company.example.net","approved_by_operator":true},
    {"kind":"domain","domain":"unapproved.example.net","approved_by_operator":false},
    {"kind":"cidr","net":"192.168.10.99/24","approved_by_operator":true}
  ],
  "grants": [
    {"kind":"domain_suffix","value":".Grant.Example"},
    {"kind":"exact_ip","value":"198.51.100.1"},
    {"kind":"domain_suffix","value":"denied-grant.example","approved_by_operator":false}
  ],
  "task_allow_rules": [
    {"enabled":true,"action":"allow","kind":"domain_suffix","pattern":"allowed-rule.example"},
    {"enabled":false,"action":"allow","kind":"domain_suffix","pattern":"disabled-rule.example"},
    {"enabled":true,"action":"block","kind":"domain_suffix","pattern":"blocked-rule.example"}
  ]
}`
	want := `{
  "domains": [
    "allowed-rule.example",
    "api.example.com",
    "company.example.net",
    "direct.example.com",
    "example.com",
    "frozen.example.org",
    "grant.example"
  ],
  "networks": [
    "192.168.10.0/24",
    "198.51.100.0/24",
    "198.51.100.1/32",
    "2001:db8::1/128",
    "203.0.113.10/32"
  ]
}
`
	code, stdout, stderr := runExporter(t, nil, input)
	if code != 0 || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if stdout != want {
		t.Fatalf("unexpected allowlist:\n%s\nwant:\n%s", stdout, want)
	}
}

func TestTaskEgressAPIResponseAndFormats(t *testing.T) {
	input := `{
  "task_id": "7",
  "domains": ["B.example.com", "a.example.com", "a.example.com"],
  "cidrs": ["203.0.113.5"],
  "allow_rule_count": 3
}`
	cases := []struct {
		name   string
		format string
		want   string
	}{
		{
			name:   "json",
			format: "json",
			want: `{
  "domains": [
    "a.example.com",
    "b.example.com"
  ],
  "networks": [
    "203.0.113.5/32"
  ]
}
`,
		},
		{name: "text", format: "text", want: "a.example.com\nb.example.com\n203.0.113.5/32\n"},
		{name: "domains", format: "domains", want: "a.example.com\nb.example.com\n"},
		{name: "cidrs", format: "cidrs", want: "203.0.113.5/32\n"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			code, stdout, stderr := runExporter(t, []string{"-format", testCase.format}, input)
			if code != 0 || stderr != "" {
				t.Fatalf("code=%d stderr=%q", code, stderr)
			}
			if stdout != testCase.want {
				t.Fatalf("stdout=%q want=%q", stdout, testCase.want)
			}
		})
	}
}

func TestEmptyAllowlistFailsClosedUnlessAllowed(t *testing.T) {
	emptyCases := []struct {
		name  string
		input string
	}{
		{name: "empty object", input: `{}`},
		{
			name: "only unapproved rows",
			input: `{"task_scope":[{"kind":"subdomain","domain":"pending.example.com","source":"agent","approved_by_operator":false}],
  "company_scope":[{"kind":"domain","domain":"company.example.net","approved_by_operator":false}]}`,
		},
	}
	for _, testCase := range emptyCases {
		t.Run(testCase.name, func(t *testing.T) {
			code, stdout, stderr := runExporter(t, nil, testCase.input)
			if code != 1 {
				t.Fatalf("code=%d want 1", code)
			}
			if stdout != "" {
				t.Fatalf("stdout=%q want empty", stdout)
			}
			if !strings.Contains(stderr, "empty allowlist") {
				t.Fatalf("stderr=%q want empty allowlist error", stderr)
			}
		})
	}
	code, stdout, stderr := runExporter(t, []string{"-allow-empty"}, `{}`)
	if code != 0 || stderr != "" {
		t.Fatalf("allow-empty code=%d stderr=%q", code, stderr)
	}
	want := "{\n  \"domains\": [],\n  \"networks\": []\n}\n"
	if stdout != want {
		t.Fatalf("stdout=%q want=%q", stdout, want)
	}
	code, stdout, stderr = runExporter(t, []string{"-allow-empty", "-format", "text"}, `{}`)
	if code != 0 || stderr != "" || stdout != "" {
		t.Fatalf("allow-empty text code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestInvalidInputsFailClosed(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{name: "empty input", input: ""},
		{name: "malformed json", input: `{`},
		{name: "array input", input: `[]`},
		{name: "trailing value", input: `{"domains":["example.com"]} {"extra":true}`},
		{name: "comma in domain", input: `{"domains":["bad,domain.example"]}`},
		{name: "wildcard label", input: `{"domains":["a.*.example.com"]}`},
		{name: "ip in domains", input: `{"domains":["203.0.113.9"]}`},
		{name: "invalid cidr", input: `{"cidrs":["10.0.0.0/33"]}`},
		{name: "unsupported scope kind", input: `{"task_scope":[{"kind":"mystery","domain":"x.example","approved_by_operator":true}]}`},
		{name: "empty scope kind", input: `{"task_scope":[{"kind":"","domain":"x.example","approved_by_operator":true}]}`},
		{name: "unsupported grant kind", input: `{"grants":[{"kind":"exact_url","value":"https://example.com"}]}`},
		{name: "invalid unapproved row", input: `{"task_scope":[{"kind":"subdomain","domain":"bad domain","approved_by_operator":false}]}`},
		{name: "unsupported snapshot kind", input: `{"task_scope_egress":[{"kind":"icp","value":"x"}]}`},
		{name: "unsupported allow rule kind", input: `{"task_allow_rules":[{"enabled":true,"action":"allow","kind":"exact_url","pattern":"https://example.com"}]}`},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			code, stdout, stderr := runExporter(t, nil, testCase.input)
			if code != 1 {
				t.Fatalf("code=%d want 1 (stderr=%q)", code, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout=%q want empty", stdout)
			}
			if strings.TrimSpace(stderr) == "" {
				t.Fatal("expected an error on stderr")
			}
		})
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	first := `{"domains":["b.example.com","a.example.com"],"cidrs":["203.0.113.9","10.0.0.1/24"]}`
	second := `{"cidrs":["10.0.0.1/24","203.0.113.9"],"domains":["a.example.com","b.example.com","a.example.com"]}`
	firstCode, firstOutput, firstError := runExporter(t, nil, first)
	secondCode, secondOutput, secondError := runExporter(t, nil, second)
	if firstCode != 0 || secondCode != 0 || firstError != "" || secondError != "" {
		t.Fatalf("first=%d/%q second=%d/%q", firstCode, firstError, secondCode, secondError)
	}
	if firstOutput != secondOutput {
		t.Fatalf("outputs differ:\n%s\n%s", firstOutput, secondOutput)
	}
}

func TestOutputFileIsReplacedAtomicallyAndFailureKeepsExistingFile(t *testing.T) {
	directory := t.TempDir()
	inputPath := filepath.Join(directory, "scope.json")
	outputPath := filepath.Join(directory, "allowlist.json")
	if err := os.WriteFile(inputPath, []byte(`{"domains":["Example.com"]}`), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if err := os.WriteFile(outputPath, []byte("existing\n"), 0o644); err != nil {
		t.Fatalf("write output: %v", err)
	}

	code, stdout, stderr := runExporter(t, []string{"-input", inputPath, "-output", outputPath}, "")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("valid export code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	want := "{\n  \"domains\": [\n    \"example.com\"\n  ],\n  \"networks\": []\n}\n"
	if string(content) != want {
		t.Fatalf("output file=%q want=%q", content, want)
	}

	if err := os.WriteFile(inputPath, []byte(`{"domains":["bad domain"]}`), 0o600); err != nil {
		t.Fatalf("write invalid input: %v", err)
	}
	code, _, stderr = runExporter(t, []string{"-input", inputPath, "-output", outputPath}, "")
	if code != 1 || strings.TrimSpace(stderr) == "" {
		t.Fatalf("invalid export code=%d stderr=%q", code, stderr)
	}
	content, err = os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output after failure: %v", err)
	}
	if string(content) != want {
		t.Fatalf("failed export modified output: %q", content)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("leftover temporary file %q", entry.Name())
		}
	}
}

func TestUsageErrorsReturnTwo(t *testing.T) {
	code, _, stderr := runExporter(t, []string{"-format", "yaml"}, `{"domains":["example.com"]}`)
	if code != 2 || !strings.Contains(stderr, "unsupported format") {
		t.Fatalf("format code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runExporter(t, []string{"extra-argument"}, `{"domains":["example.com"]}`)
	if code != 2 || !strings.Contains(stderr, "unexpected arguments") {
		t.Fatalf("args code=%d stderr=%q", code, stderr)
	}
}

func TestEntryAndByteLimitsFailClosed(t *testing.T) {
	var builder strings.Builder
	builder.WriteString(`{"domains":[`)
	for index := 0; index <= MaxScopeEntries; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		builder.WriteString(`"hostaaaa.example"`)
	}
	builder.WriteString(`]}`)
	code, _, stderr := runExporter(t, nil, builder.String())
	if code != 1 || !strings.Contains(stderr, "limit is") {
		t.Fatalf("entry limit code=%d stderr=%q", code, stderr)
	}

	var large strings.Builder
	large.WriteString(`{"domains":[`)
	longLabel := strings.Repeat("a", 63)
	longDomain := longLabel + "." + longLabel + "." + longLabel + ".example"
	entries := MaxScopeBytes/len(longDomain) + 2
	for index := 0; index < entries; index++ {
		if index > 0 {
			large.WriteString(",")
		}
		large.WriteString(`"`)
		large.WriteString(longDomain)
		large.WriteString(`"`)
	}
	large.WriteString(`]}`)
	code, _, stderr = runExporter(t, nil, large.String())
	if code != 1 || !strings.Contains(stderr, "limit is") {
		t.Fatalf("byte limit code=%d stderr=%q", code, stderr)
	}
}
