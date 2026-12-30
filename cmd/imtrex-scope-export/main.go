// Command imtrex-scope-export turns operator-approved scope JSON into a
// deterministic egress-guard allowlist. It fails closed on empty or malformed
// scope so a broken export can never widen egress.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	MaxScopeEntries = 8192
	MaxScopeBytes   = 120 * 1024
	MaxInputBytes   = 2 << 20
)

// allowlist mirrors sandbox.EgressPolicy so the output can be mounted directly
// as IMTREX_EGRESS_POLICY_FILE for imtrex-egress-proxy.
type allowlist struct {
	Domains  []string `json:"domains"`
	Networks []string `json:"networks"`
}

// exportInput accepts either the task egress API response (domains, cidrs) or
// a JSON export of the operator-approved scope tables and grants.
type exportInput struct {
	Domains         []string            `json:"domains"`
	CIDRs           []string            `json:"cidrs"`
	Networks        []string            `json:"networks"`
	TaskScope       []taskScopeRow      `json:"task_scope"`
	TaskScopeEgress []egressSnapshotRow `json:"task_scope_egress"`
	CompanyScope    []companyScopeRow   `json:"company_scope"`
	Grants          []scopeGrantRow     `json:"grants"`
	TaskAllowRules  []taskAllowRule     `json:"task_allow_rules"`
}

type taskScopeRow struct {
	Kind               string `json:"kind"`
	Domain             string `json:"domain"`
	Net                string `json:"net"`
	Source             string `json:"source"`
	ApprovedByOperator bool   `json:"approved_by_operator"`
	Expanded           bool   `json:"expanded"`
}

type egressSnapshotRow struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type companyScopeRow struct {
	Kind               string `json:"kind"`
	Domain             string `json:"domain"`
	Net                string `json:"net"`
	ApprovedByOperator bool   `json:"approved_by_operator"`
}

type scopeGrantRow struct {
	Kind               string `json:"kind"`
	Value              string `json:"value"`
	ApprovedByOperator *bool  `json:"approved_by_operator"`
}

type taskAllowRule struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
}

type allowlistBuilder struct {
	domains        map[string]bool
	networks       map[string]bool
	checkedEntries int
	checkedBytes   int
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("imtrex-scope-export", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "-", `path to operator-approved scope JSON ("-" for stdin)`)
	outputPath := flags.String("output", "-", `path to write the allowlist ("-" for stdout)`)
	format := flags.String("format", "json", "output format: json, text, domains, cidrs")
	allowEmpty := flags.Bool("allow-empty", false, "allow exporting an empty allowlist instead of failing closed")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "imtrex-scope-export: unexpected arguments: %s\n", strings.Join(flags.Args(), " "))
		return 2
	}
	outputFormat := strings.ToLower(strings.TrimSpace(*format))
	switch outputFormat {
	case "json", "text", "domains", "cidrs":
	default:
		fmt.Fprintf(stderr, "imtrex-scope-export: unsupported format %q (want json, text, domains, or cidrs)\n", *format)
		return 2
	}

	content, err := readInput(*inputPath, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	input, err := decodeScopeInput(content)
	if err != nil {
		return fail(stderr, err)
	}
	list, err := buildAllowlist(input)
	if err != nil {
		return fail(stderr, err)
	}
	if len(list.Domains) == 0 && len(list.Networks) == 0 && !*allowEmpty {
		return fail(stderr, errors.New("refusing to export an empty allowlist (pass -allow-empty to override)"))
	}
	rendered, err := renderAllowlist(list, outputFormat)
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*outputPath, rendered, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "imtrex-scope-export: %v\n", err)
	return 1
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	reader := stdin
	if path != "-" && path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open input %s: %w", path, err)
		}
		defer file.Close()
		reader = file
	}
	content, err := io.ReadAll(io.LimitReader(reader, MaxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if len(content) > MaxInputBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", MaxInputBytes)
	}
	return content, nil
}

func decodeScopeInput(content []byte) (exportInput, error) {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 {
		return exportInput{}, errors.New("scope input is empty")
	}
	if trimmed[0] != '{' {
		return exportInput{}, errors.New("scope input must be a JSON object")
	}
	var input exportInput
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	if err := decoder.Decode(&input); err != nil {
		return exportInput{}, fmt.Errorf("parse scope JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return exportInput{}, errors.New("scope input contains multiple JSON values")
		}
		return exportInput{}, fmt.Errorf("parse scope JSON: %w", err)
	}
	return input, nil
}

func newAllowlistBuilder() *allowlistBuilder {
	return &allowlistBuilder{domains: map[string]bool{}, networks: map[string]bool{}}
}

func (builder *allowlistBuilder) count(entry string) error {
	builder.checkedEntries++
	builder.checkedBytes += len(entry)
	if builder.checkedEntries > MaxScopeEntries {
		return fmt.Errorf("scope has %d entries, limit is %d", builder.checkedEntries, MaxScopeEntries)
	}
	if builder.checkedBytes > MaxScopeBytes {
		return fmt.Errorf("scope is %d bytes, limit is %d", builder.checkedBytes, MaxScopeBytes)
	}
	return nil
}

func (builder *allowlistBuilder) addDomain(approved bool, raw string) error {
	domain, err := canonicalDomain(raw)
	if err != nil {
		return err
	}
	if err := builder.count(domain); err != nil {
		return err
	}
	if approved {
		builder.domains[domain] = true
	}
	return nil
}

func (builder *allowlistBuilder) addNetwork(approved bool, raw string) error {
	network, err := canonicalNetwork(raw)
	if err != nil {
		return err
	}
	if err := builder.count(network); err != nil {
		return err
	}
	if approved {
		builder.networks[network] = true
	}
	return nil
}

func buildAllowlist(input exportInput) (allowlist, error) {
	builder := newAllowlistBuilder()
	for _, raw := range input.Domains {
		if err := builder.addDomain(true, raw); err != nil {
			return allowlist{}, fmt.Errorf("domains entry %q: %w", raw, err)
		}
	}
	for _, raw := range input.CIDRs {
		if err := builder.addNetwork(true, raw); err != nil {
			return allowlist{}, fmt.Errorf("cidrs entry %q: %w", raw, err)
		}
	}
	for _, raw := range input.Networks {
		if err := builder.addNetwork(true, raw); err != nil {
			return allowlist{}, fmt.Errorf("networks entry %q: %w", raw, err)
		}
	}
	for index, row := range input.TaskScope {
		approved := !row.Expanded && (row.ApprovedByOperator || strings.EqualFold(strings.TrimSpace(row.Source), "manual"))
		kind := normalizedKind(row.Kind)
		switch {
		case isDomainKind(kind):
			if err := builder.addDomain(approved, row.Domain); err != nil {
				return allowlist{}, fmt.Errorf("task_scope[%d]: %w", index, err)
			}
		case isNetworkKind(kind):
			if err := builder.addNetwork(approved, row.Net); err != nil {
				return allowlist{}, fmt.Errorf("task_scope[%d]: %w", index, err)
			}
		case kind == "company" || kind == "icp" || kind == "keyword":
			continue
		default:
			return allowlist{}, fmt.Errorf("task_scope[%d]: unsupported kind %q", index, row.Kind)
		}
	}
	for index, row := range input.TaskScopeEgress {
		kind := normalizedKind(row.Kind)
		switch {
		case isDomainKind(kind):
			if err := builder.addDomain(true, row.Value); err != nil {
				return allowlist{}, fmt.Errorf("task_scope_egress[%d]: %w", index, err)
			}
		case isNetworkKind(kind):
			if err := builder.addNetwork(true, row.Value); err != nil {
				return allowlist{}, fmt.Errorf("task_scope_egress[%d]: %w", index, err)
			}
		default:
			return allowlist{}, fmt.Errorf("task_scope_egress[%d]: unsupported kind %q", index, row.Kind)
		}
	}
	for index, row := range input.CompanyScope {
		kind := normalizedKind(row.Kind)
		switch {
		case isDomainKind(kind):
			if err := builder.addDomain(row.ApprovedByOperator, row.Domain); err != nil {
				return allowlist{}, fmt.Errorf("company_scope[%d]: %w", index, err)
			}
		case isNetworkKind(kind):
			if err := builder.addNetwork(row.ApprovedByOperator, row.Net); err != nil {
				return allowlist{}, fmt.Errorf("company_scope[%d]: %w", index, err)
			}
		case kind == "icp" || kind == "keyword":
			continue
		default:
			return allowlist{}, fmt.Errorf("company_scope[%d]: unsupported kind %q", index, row.Kind)
		}
	}
	for index, row := range input.Grants {
		approved := row.ApprovedByOperator == nil || *row.ApprovedByOperator
		kind := normalizedKind(row.Kind)
		switch {
		case isDomainKind(kind):
			if err := builder.addDomain(approved, row.Value); err != nil {
				return allowlist{}, fmt.Errorf("grants[%d]: %w", index, err)
			}
		case isNetworkKind(kind):
			if err := builder.addNetwork(approved, row.Value); err != nil {
				return allowlist{}, fmt.Errorf("grants[%d]: %w", index, err)
			}
		default:
			return allowlist{}, fmt.Errorf("grants[%d]: unsupported kind %q", index, row.Kind)
		}
	}
	for index, row := range input.TaskAllowRules {
		if !row.Enabled || !strings.EqualFold(strings.TrimSpace(row.Action), "allow") {
			continue
		}
		kind := normalizedKind(row.Kind)
		switch {
		case isDomainKind(kind):
			if err := builder.addDomain(true, row.Pattern); err != nil {
				return allowlist{}, fmt.Errorf("task_allow_rules[%d]: %w", index, err)
			}
		case isNetworkKind(kind):
			if err := builder.addNetwork(true, row.Pattern); err != nil {
				return allowlist{}, fmt.Errorf("task_allow_rules[%d]: %w", index, err)
			}
		default:
			return allowlist{}, fmt.Errorf("task_allow_rules[%d]: unsupported kind %q", index, row.Kind)
		}
	}
	return allowlist{Domains: sortedKeys(builder.domains), Networks: sortedKeys(builder.networks)}, nil
}

func normalizedKind(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func isDomainKind(kind string) bool {
	switch kind {
	case "domain", "root_domain", "subdomain", "domain_suffix", "exact_domain", "fuzzy_domain":
		return true
	default:
		return false
	}
}

func isNetworkKind(kind string) bool {
	switch kind {
	case "ip", "cidr", "exact_ip", "fuzzy_ip":
		return true
	default:
		return false
	}
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func canonicalDomain(raw string) (string, error) {
	domain := strings.TrimSpace(raw)
	if domain == "" {
		return "", errors.New("empty domain")
	}
	if strings.ContainsAny(domain, " ,\t\r\n%/@:\\") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	domain = strings.ToLower(domain)
	if strings.HasPrefix(domain, "*.") {
		domain = domain[2:]
	}
	if strings.HasPrefix(domain, ".") {
		domain = domain[1:]
	}
	if domain == "" || strings.Contains(domain, "*") {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || len(domain) > 253 {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", fmt.Errorf("domain entry %q is an IP address", raw)
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", raw)
		}
		for _, character := range label {
			valid := (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' || character == '_'
			if !valid {
				return "", fmt.Errorf("invalid domain %q", raw)
			}
		}
	}
	return domain, nil
}

func canonicalNetwork(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("empty network entry")
	}
	if strings.Contains(value, "%") {
		return "", fmt.Errorf("IPv6 zone is not allowed in %q", raw)
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", fmt.Errorf("invalid IPv4-mapped prefix %q", raw)
			}
			return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked().String(), nil
		}
		return prefix.Masked().String(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("invalid network entry %q", raw)
	}
	if address.Zone() != "" {
		return "", fmt.Errorf("IPv6 zone is not allowed in %q", raw)
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()).String(), nil
}

func renderAllowlist(list allowlist, format string) ([]byte, error) {
	if format == "json" {
		encoded, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode allowlist JSON: %w", err)
		}
		return append(encoded, '\n'), nil
	}
	lines := make([]string, 0, len(list.Domains)+len(list.Networks))
	if format == "text" || format == "domains" {
		lines = append(lines, list.Domains...)
	}
	if format == "text" || format == "cidrs" {
		lines = append(lines, list.Networks...)
	}
	if len(lines) == 0 {
		return nil, nil
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

func writeOutput(path string, content []byte, stdout io.Writer) error {
	if path == "-" || path == "" {
		if _, err := stdout.Write(content); err != nil {
			return fmt.Errorf("write allowlist: %w", err)
		}
		return nil
	}
	directory := filepath.Dir(path)
	tempFile, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary allowlist in %s: %w", directory, err)
	}
	tempPath := tempFile.Name()
	cleanup := func() {
		_ = tempFile.Close()
		_ = os.Remove(tempPath)
	}
	if err := tempFile.Chmod(0o644); err != nil {
		cleanup()
		return fmt.Errorf("chmod temporary allowlist: %w", err)
	}
	if _, err := tempFile.Write(content); err != nil {
		cleanup()
		return fmt.Errorf("write temporary allowlist: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("close temporary allowlist: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("replace allowlist %s: %w", path, err)
	}
	return nil
}
