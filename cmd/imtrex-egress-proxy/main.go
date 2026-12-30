package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

const maxPolicyFileBytes = 1 << 20

func main() {
	config, err := configFromEnv()
	if err != nil {
		log.Fatalf("[imtrex-egress-proxy] %v", err)
	}
	proxy, err := sandbox.NewProxy(config)
	if err != nil {
		log.Fatalf("[imtrex-egress-proxy] %v", err)
	}
	if err := proxy.Start(); err != nil {
		_ = proxy.Close()
		log.Fatalf("[imtrex-egress-proxy] %v", err)
	}
	log.Printf("[imtrex-egress-proxy] HTTP proxy %s, SOCKS5 proxy %s, back-leg %s, audit %s",
		proxy.HTTPAddress(), proxy.SOCKS5Address(), proxy.BackLegAddress(), config.AuditPath)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	log.Printf("[imtrex-egress-proxy] shutting down")
	if err := proxy.Close(); err != nil {
		log.Printf("[imtrex-egress-proxy] shutdown error: %v", err)
	}
}

func configFromEnv() (sandbox.ProxyConfig, error) {
	config := sandbox.ProxyConfig{
		HTTPAddr:        envOrDefault("IMTREX_EGRESS_HTTP_ADDR", ":3128"),
		SOCKS5Addr:      envOrDefault("IMTREX_EGRESS_SOCKS5_ADDR", ":1080"),
		BackLegAddr:     envOrDefault("IMTREX_EGRESS_BACKLEG_ADDR", ":3129"),
		AuditPath:       envOrDefault("IMTREX_EGRESS_AUDIT_PATH", "egress.jsonl"),
		CaptureUpstream: strings.TrimSpace(os.Getenv("IMTREX_CAPTURE_UPSTREAM")),
		CaptureToken:    strings.TrimSpace(os.Getenv("IMTREX_CAPTURE_TOKEN")),
	}
	policy := &sandbox.EgressPolicy{}
	if policyFile := strings.TrimSpace(os.Getenv("IMTREX_EGRESS_POLICY_FILE")); policyFile != "" {
		content, err := readBoundedFile(policyFile, maxPolicyFileBytes)
		if err != nil {
			return sandbox.ProxyConfig{}, fmt.Errorf("read egress policy file: %w", err)
		}
		if err := json.Unmarshal(content, policy); err != nil {
			return sandbox.ProxyConfig{}, fmt.Errorf("parse egress policy file %s: %w", policyFile, err)
		}
	}
	if taskID := strings.TrimSpace(os.Getenv("IMTREX_TASK_ID")); taskID != "" {
		parsed, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || parsed < 0 {
			return sandbox.ProxyConfig{}, fmt.Errorf("invalid IMTREX_TASK_ID %q", taskID)
		}
		policy.TaskID = parsed
	}
	if resolver := strings.TrimSpace(os.Getenv("IMTREX_TASK_DNS")); resolver != "" {
		policy.DNSResolver = resolver
	}
	if neverRaw := os.Getenv("IMTREX_NEVER_CIDRS"); strings.TrimSpace(neverRaw) != "" {
		policy.NeverCIDRs = append(policy.NeverCIDRs, sandbox.SplitCIDRList(neverRaw)...)
	}
	if scopeRaw := os.Getenv("IMTREX_TASK_SCOPE"); strings.TrimSpace(scopeRaw) != "" {
		domains, networks, err := sandbox.ParseScopeEntries(nonEmptyLines(scopeRaw))
		if err != nil {
			return sandbox.ProxyConfig{}, fmt.Errorf("parse IMTREX_TASK_SCOPE: %w", err)
		}
		policy.Domains = append(policy.Domains, domains...)
		policy.Networks = append(policy.Networks, networks...)
	}
	policy.Domains = append(policy.Domains, nonEmptyLines(os.Getenv("IMTREX_TASK_DOMAINS"))...)
	policy.Networks = append(policy.Networks, nonEmptyLines(os.Getenv("IMTREX_TASK_CIDRS"))...)
	config.Policy = policy
	return config, nil
}

func envOrDefault(name, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}

func nonEmptyLines(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := make([]string, 0)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	content, readErr := io.ReadAll(io.LimitReader(file, maxBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(content)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
	}
	return content, nil
}
