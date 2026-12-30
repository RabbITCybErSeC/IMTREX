package db

import "testing"

func rule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestMatchAssetInterceptRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"builtin fuzzy government domain matches", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"fuzzy education domain matches", []AssetInterceptRule{rule("fuzzy_domain", ".edu", true)},
			[]string{"mit.edu"}, nil, nil, true, "mit.edu"},
		{"exact domain match is case insensitive", []AssetInterceptRule{rule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"an exact domain does not match a subdomain", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"exact IP matches", []AssetInterceptRule{rule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"fuzzy IP prefix matches", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		{"CIDR matches", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR does not match", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"exact URL matches", []AssetInterceptRule{rule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"fuzzy URL matches the path", []AssetInterceptRule{rule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"a disabled rule does not match", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"no rules means no match", nil, []string{"www.gov.cn"}, nil, nil, false, ""},
		{"an empty pattern does not match", []AssetInterceptRule{rule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, val, ok := MatchAssetInterceptRules(c.rules, c.domains, c.ips, c.urls)
			if ok != c.want {
				t.Fatalf("matched = %v, want %v (rule=%+v)", ok, c.want, r)
			}
			if ok && val != c.wantVal {
				t.Fatalf("matched value = %q, want %q", val, c.wantVal)
			}
		})
	}
}

func TestEvaluateAssetGate(t *testing.T) {
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", true)}

	// 1. A blocking rule matched -> refuse (the blocking reason wins).
	if d := EvaluateAssetGate(block, allow, []string{"www.gov.cn"}, nil, nil); d.Allowed {
		t.Fatal("matching a blocking rule should be refused")
	}

	// 2. No blocking match, an allow rule exists but does not match -> refuse (not allowed).
	d := EvaluateAssetGate(block, allow, []string{"foo.other.com"}, nil, nil)
	if d.Allowed {
		t.Fatal("an allowlist that does not match should be refused")
	}
	if d.Reason == "" {
		t.Fatal("a refusal should carry a reason")
	}

	// 3. No blocking match, an allow rule matched -> allow.
	if d := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatal("matching the allowlist should be allowed")
	}

	// 4. No allow rules (the allowlist is not in force) -> no blocking match means allowed.
	if d := EvaluateAssetGate(block, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("with no allowlist, no blocking match should be allowed")
	}

	// 5. Every allow rule is disabled -> treated as no allowlist in force, allowed.
	disabledAllow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", false)}
	if d := EvaluateAssetGate(nil, disabledAllow, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("it should be allowed when every allowlist rule is disabled")
	}

	// 6. Blocking wins over allowing: a target matching both -> refuse.
	if d := EvaluateAssetGate(
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]string{"www.gov.cn"}, nil, nil,
	); d.Allowed {
		t.Fatal("blocking should win over allowing")
	}
}

func TestAssetInterceptCandidates(t *testing.T) {
	// A service asset carrying only a URL: the host should be split out into the domain candidates so fuzzy_domain can match it.
	a := &Asset{Type: "service", URL: "https://portal.beijing.gov.cn:8443/app"}
	domains, _, urls := a.interceptCandidates()
	if len(urls) != 1 || urls[0] != a.URL {
		t.Fatalf("urls = %v", urls)
	}
	found := false
	for _, d := range domains {
		if d == "portal.beijing.gov.cn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the URL host was not split into the domain candidates: %v", domains)
	}
	r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}, domains, nil, urls)
	if !ok {
		t.Fatalf("a government service asset carrying only a URL should be matched by fuzzy_domain, rule=%+v", r)
	}

	// When the URL host is an IP it should land in the IP candidates and be matchable by CIDR.
	b := &Asset{Type: "service", URL: "http://10.1.2.3/x"}
	_, ips, _ := b.interceptCandidates()
	if r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("cidr", "10.0.0.0/8", true)}, nil, ips, nil); !ok {
		t.Fatalf("the IP in the URL should be matched by CIDR, ips=%v rule=%+v", ips, r)
	}
}

func TestDomainSuffixMatching(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		domain  string
		want    bool
	}{
		{"exact suffix matches apex", "example.com", "example.com", true},
		{"subdomain matches", "example.com", "a.example.com", true},
		{"deep subdomain matches", "example.com", "deep.a.example.com", true},
		{"label boundary rejects suffix collision", "example.com", "badexample.com", false},
		{"wildcard prefix is normalized", "*.example.com", "a.example.com", true},
		{"leading dot is normalized", ".example.com", "a.example.com", true},
		{"case insensitive", "example.com", "A.EXAMPLE.COM", true},
		{"trailing dot is normalized", "example.com", "a.example.com.", true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			rules := []AssetInterceptRule{rule("domain_suffix", testCase.pattern, true)}
			_, _, ok := MatchAssetInterceptRules(rules, []string{testCase.domain}, nil, nil)
			if ok != testCase.want {
				t.Fatalf("domain_suffix %q against %q = %v, want %v", testCase.pattern, testCase.domain, ok, testCase.want)
			}
		})
	}
}

func TestAssetPatternCanonicalization(t *testing.T) {
	valid := []struct {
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
	}
	for _, testCase := range valid {
		got, err := CanonicalizeAssetPattern(testCase.kind, testCase.pattern)
		if err != nil {
			t.Fatalf("CanonicalizeAssetPattern(%q, %q) error: %v", testCase.kind, testCase.pattern, err)
		}
		if got != testCase.want {
			t.Fatalf("CanonicalizeAssetPattern(%q, %q) = %q, want %q", testCase.kind, testCase.pattern, got, testCase.want)
		}
	}

	invalid := []struct {
		kind    string
		pattern string
	}{
		{"exact_domain", "localhost"},
		{"exact_domain", "*.example.com"},
		{"exact_domain", "1.2.3.4"},
		{"exact_domain", "-bad.example.com"},
		{"exact_domain", "bad_.example.com"},
		{"domain_suffix", "single"},
		{"domain_suffix", "*.api.example.com"},
		{"domain_suffix", "*.co.uk"},
		{"domain_suffix", "*.1.2.3.4"},
		{"domain_suffix", "1.2.3.4"},
		{"exact_ip", "not-an-ip"},
		{"cidr", "192.168.0.0/99"},
	}
	for _, testCase := range invalid {
		if got, err := CanonicalizeAssetPattern(testCase.kind, testCase.pattern); err == nil {
			t.Fatalf("CanonicalizeAssetPattern(%q, %q) = %q, want an error", testCase.kind, testCase.pattern, got)
		}
	}
}

func TestInterceptArgvAllowDenylist(t *testing.T) {
	denied := []string{"nmap -sV", "sqlmap -u http://x", "sqlmap.py -u http://x", "sqlite3 db.sqlite", "bash -c true", "python3 -c 'print(1)'"}
	for _, pattern := range denied {
		if err := ValidateInterceptRule("argv", "allow", pattern); err == nil {
			t.Fatalf("argv allow rule for %q must be rejected", pattern)
		}
	}
	if err := ValidateInterceptRule("argv", "allow", "curl -s"); err != nil {
		t.Fatalf("curl allow rule should be accepted: %v", err)
	}
	if err := ValidateInterceptRule("argv", "deny", "nmap -sV"); err != nil {
		t.Fatalf("nmap deny rule should be accepted: %v", err)
	}
}
