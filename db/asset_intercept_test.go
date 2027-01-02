package db

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func interceptRule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestAssetInterceptMatchingGateAndCanonicalization(t *testing.T) {
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"builtin fuzzy government domain matches", []AssetInterceptRule{interceptRule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"exact domain case insensitive", []AssetInterceptRule{interceptRule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"exact domain rejects subdomain", []AssetInterceptRule{interceptRule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"exact IP matches", []AssetInterceptRule{interceptRule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"fuzzy IP prefix matches", []AssetInterceptRule{interceptRule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		{"CIDR matches", []AssetInterceptRule{interceptRule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR does not match", []AssetInterceptRule{interceptRule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"exact URL matches", []AssetInterceptRule{interceptRule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"fuzzy URL matches path", []AssetInterceptRule{interceptRule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"disabled rule does not match", []AssetInterceptRule{interceptRule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"empty pattern does not match", []AssetInterceptRule{interceptRule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			rule, value, ok := MatchAssetInterceptRules(testCase.rules, testCase.domains, testCase.ips, testCase.urls)
			if ok != testCase.want {
				t.Fatalf("matched = %v, want %v (rule=%+v)", ok, testCase.want, rule)
			}
			if ok && value != testCase.wantVal {
				t.Fatalf("matched value = %q, want %q", value, testCase.wantVal)
			}
		})
	}

	block := []AssetInterceptRule{interceptRule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{interceptRule("fuzzy_domain", "example.com", true)}
	if decision := EvaluateAssetGate(block, allow, []string{"www.gov.cn"}, nil, nil); decision.Allowed {
		t.Fatal("blocking rule should win")
	}
	if decision := EvaluateAssetGate(block, allow, []string{"foo.other.com"}, nil, nil); decision.Allowed || decision.Reason == "" {
		t.Fatalf("allowlist miss decision = %+v", decision)
	}
	if decision := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, nil); !decision.Allowed {
		t.Fatalf("allowlist match decision = %+v", decision)
	}
	if decision := EvaluateAssetGate(block, nil, []string{"foo.other.com"}, nil, nil); !decision.Allowed {
		t.Fatalf("no allowlist decision = %+v", decision)
	}
	disabledAllow := []AssetInterceptRule{interceptRule("fuzzy_domain", "example.com", false)}
	if decision := EvaluateAssetGate(nil, disabledAllow, []string{"foo.other.com"}, nil, nil); !decision.Allowed {
		t.Fatalf("disabled allowlist decision = %+v", decision)
	}

	asset := &Asset{ID: "asset-candidate-1", Type: "service", URL: "https://portal.beijing.gov.cn:8443/app"}
	domains, ips, urls := asset.interceptCandidates()
	if len(urls) != 1 || urls[0] != asset.URL || len(ips) != 0 {
		t.Fatalf("candidates = domains:%v ips:%v urls:%v", domains, ips, urls)
	}
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{interceptRule("fuzzy_domain", ".gov.cn", true)}, domains, nil, urls); !ok {
		t.Fatalf("URL host was not exposed as a domain candidate: %v", domains)
	}
	ipAsset := &Asset{Type: "service", URL: "http://10.1.2.3/x"}
	_, ips, _ = ipAsset.interceptCandidates()
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{interceptRule("cidr", "10.0.0.0/8", true)}, nil, ips, nil); !ok {
		t.Fatalf("URL IP was not exposed as an IP candidate: %v", ips)
	}
	if label := asset.InterceptLabel(); !strings.HasPrefix(label, "asset#asset-candidate-1[service] ") {
		t.Fatalf("InterceptLabel = %q", label)
	}
	hit := AssetInterceptHit{Asset: asset, Reason: "blocked"}
	if !strings.Contains(hit.Describe(), "-> blocked") {
		t.Fatalf("Describe = %q", hit.Describe())
	}

	for _, testCase := range []struct {
		kind    string
		pattern string
		want    string
	}{
		{"exact_ip", "203.0.113.5", "203.0.113.5"},
		{"exact_ip", "fe80::1%eth0", "fe80::1%eth0"},
		{"cidr", "192.168.5.7/16", "192.168.0.0/16"},
		{"cidr", "fe80::1%eth0/64", "fe80::/64"},
		{"exact_domain", "Example.COM.", "example.com"},
		{"domain_suffix", "*.example.com", "example.com"},
		{"domain_suffix", ".example.com", "example.com"},
		{"domain_suffix", "example.co.uk", "example.co.uk"},
		{"domain_suffix", "*.example.co.uk", "example.co.uk"},
	} {
		got, err := CanonicalizeAssetPattern(testCase.kind, testCase.pattern)
		if err != nil || got != testCase.want {
			t.Fatalf("CanonicalizeAssetPattern(%q, %q) = %q, %v; want %q", testCase.kind, testCase.pattern, got, err, testCase.want)
		}
	}
	for _, testCase := range []struct {
		kind    string
		pattern string
	}{
		{"exact_domain", "localhost"},
		{"exact_domain", "*.example.com"},
		{"exact_domain", "1.2.3.4"},
		{"exact_domain", "-bad.example.com"},
		{"domain_suffix", "single"},
		{"domain_suffix", "*.api.example.com"},
		{"domain_suffix", "*.co.uk"},
		{"domain_suffix", "*.1.2.3.4"},
		{"exact_ip", "not-an-ip"},
		{"cidr", "192.168.0.0/99"},
	} {
		if got, err := CanonicalizeAssetPattern(testCase.kind, testCase.pattern); err == nil {
			t.Fatalf("CanonicalizeAssetPattern(%q, %q) = %q, want error", testCase.kind, testCase.pattern, got)
		}
	}
}

func TestAssetInterceptStoreRulesAndTaskGate(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()
	seeded, err := store.ListAssetInterceptRules()
	if err != nil || len(seeded) < 4 {
		t.Fatalf("seeded asset rules = %d, %v", len(seeded), err)
	}
	if !seeded[0].Builtin || seeded[0].CreatedAt.IsZero() {
		t.Fatalf("builtin rules should sort first with timestamps: %+v", seeded[0])
	}
	created, err := store.CreateAssetInterceptRule("exact_domain", "Example.COM.", "user rule", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(created.ID) != 15 || created.Pattern != "example.com" || created.Builtin || !created.Enabled || created.CreatedAt.IsZero() {
		t.Fatalf("created rule = %+v", created)
	}
	updated, err := store.UpdateAssetInterceptRule(created.ID, "domain_suffix", "*.blocked.example", "updated", false)
	if err != nil || updated.Pattern != "blocked.example" || updated.Enabled || updated.Note != "updated" {
		t.Fatalf("updated rule = %+v, %v", updated, err)
	}
	if _, err := store.UpdateAssetInterceptRule("missing-rule-id", "exact_domain", "example.com", "", true); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing update error = %v", err)
	}
	if err := store.ToggleAssetInterceptRule(created.ID, true); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.getAssetInterceptRuleByID(created.ID)
	if err != nil || !reloaded.Enabled {
		t.Fatalf("toggled rule = %+v, %v", reloaded, err)
	}
	if err := store.DeleteAssetInterceptRule(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.getAssetInterceptRuleByID(created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted rule lookup = %v", err)
	}

	blockedID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://agency.gov/"})
	if err != nil {
		t.Fatal(err)
	}
	hits, err := assets.CheckAssetsIntercept("", []string{blockedID})
	if err != nil || len(hits) != 1 || !strings.Contains(hits[0].Reason, ".gov") {
		t.Fatalf("builtin global intercept hits = %+v, %v", hits, err)
	}

	taskID := createTestTask(t, store, "intercept task", core.GenerateDefaultRandomId())
	if _, err := store.NonconcurrentDB().Insert("task_intercept_rules", dbx.Params{
		"id":      core.GenerateDefaultRandomId(),
		"task_id": taskID,
		"enabled": 1,
		"action":  "allow",
		"kind":    "fuzzy_domain",
		"pattern": "example.com",
		"note":    "allow example",
		"created": pbNow(),
		"updated": pbNow(),
	}).Execute(); err != nil {
		t.Fatal(err)
	}
	block, allow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil || len(block) != 0 || len(allow) != 1 || allow[0].Action != "allow" {
		t.Fatalf("TaskInterceptRulesSplit = block:%+v allow:%+v err:%v", block, allow, err)
	}
	otherID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://other.example.org/"})
	if err != nil {
		t.Fatal(err)
	}
	allowedID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://api.example.com/"})
	if err != nil {
		t.Fatal(err)
	}
	hits, err = assets.CheckAssetsIntercept(taskID, []string{otherID, allowedID})
	if err != nil || len(hits) != 1 || hits[0].Asset.ID != otherID || !strings.Contains(hits[0].Reason, "allowed") {
		t.Fatalf("task allowlist hits = %+v, %v", hits, err)
	}
}
