package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestCompanyUpsertAndGet(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()

	id, created, err := companies.UpsertCompany("Test Corp", "https://example.com/logo.png")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first upsert should report created=true")
	}
	if len(id) != 15 {
		t.Fatalf("company id %q length = %d, want 15", id, len(id))
	}
	secondID, secondCreated, err := companies.UpsertCompany("  test   CORP ", "")
	if err != nil {
		t.Fatal(err)
	}
	if secondID != id || secondCreated {
		t.Fatalf("dedup = (%q, %v), want (%q, false)", secondID, secondCreated, id)
	}
	company, err := companies.GetCompany(id)
	if err != nil || company == nil {
		t.Fatalf("GetCompany: %v", err)
	}
	if company.Name != "  test   CORP " || company.Logo == nil || *company.Logo != "https://example.com/logo.png" {
		t.Fatalf("company = %+v", company)
	}
	byName, err := companies.GetCompanyByName("test corp")
	if err != nil || byName == nil || byName.ID != id {
		t.Fatalf("GetCompanyByName = %+v, %v", byName, err)
	}
	upsertedID, err := companies.UpsertByName("Test Corp")
	if err != nil || upsertedID != id {
		t.Fatalf("UpsertByName = %q, %v", upsertedID, err)
	}
}

func TestCompanyCreateWithScopeRejectsDuplicateAndParsesLines(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()

	id, added, skipped, invalid, validationErrors, err := companies.CreateCompanyWithScope(
		"Strict Company",
		"",
		[]ScopeInput{{Kind: "domain", Value: "strict.example"}},
		"test",
	)
	if err != nil {
		t.Fatal(err)
	}
	if added != 1 || skipped != 0 || invalid != 0 || len(validationErrors) != 0 {
		t.Fatalf("initial scope: added=%d skipped=%d invalid=%d errors=%v", added, skipped, invalid, validationErrors)
	}
	_, _, _, _, _, err = companies.CreateCompanyWithScope(
		"  STRICT   company ",
		"",
		[]ScopeInput{{Kind: "domain", Value: "replacement.example"}},
		"test",
	)
	if !errors.Is(err, ErrCompanyNameConflict) {
		t.Fatalf("duplicate create error = %v, want ErrCompanyNameConflict", err)
	}
	scope, err := companies.GetScope(id)
	if err != nil || len(scope) != 1 || scope[0].Domain != "strict.example" {
		t.Fatalf("scope after duplicate = %+v, %v", scope, err)
	}
}

func TestCompanyScopeAddDedupInvalidAndUpdate(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	id, _, err := companies.UpsertCompany("Scope Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{"example.com", "192.168.1.0/24", "10.0.0.1"}
	added, skipped, invalid, errs := companies.AddScope(id, lines, "test")
	if added != 3 || skipped != 0 || invalid != 0 || len(errs) != 0 {
		t.Fatalf("AddScope = added:%d skipped:%d invalid:%d errors:%v", added, skipped, invalid, errs)
	}
	added, skipped, invalid, _ = companies.AddScope(id, lines, "test")
	if added != 0 || skipped != 3 || invalid != 0 {
		t.Fatalf("duplicate AddScope = added:%d skipped:%d invalid:%d", added, skipped, invalid)
	}
	scope, err := companies.GetScope(id)
	if err != nil || len(scope) != 3 {
		t.Fatalf("GetScope = %+v, %v", scope, err)
	}
	byKind := map[string]ScopeRule{}
	for _, rule := range scope {
		byKind[rule.Kind] = rule
	}
	if byKind["cidr"].Net != "192.168.1.0/24" {
		t.Fatalf("cidr rule = %+v", byKind["cidr"])
	}
	if byKind["ip"].Net != "10.0.0.1/32" {
		t.Fatalf("ip rule = %+v", byKind["ip"])
	}
	var family, startLength int
	if err := store.NonconcurrentDB().NewQuery(`
SELECT ip_family, LENGTH(net_start) FROM company_scope WHERE id = {:id}`).
		Bind(dbx.Params{"id": byKind["cidr"].ID}).Row(&family, &startLength); err != nil {
		t.Fatal(err)
	}
	if family != 4 || startLength != 32 {
		t.Fatalf("cidr bounds family=%d startLength=%d", family, startLength)
	}

	added, _, invalid, _ = companies.AddScopeInputs(id, []ScopeInput{
		{Kind: "domain", Value: "com"},
		{Kind: "cidr", Value: "1.2.3.4/8"},
	}, "test")
	if added != 0 || invalid != 2 {
		t.Fatalf("invalid input added=%d invalid=%d", added, invalid)
	}

	added, invalid, updateErrors := companies.UpdateScope(id, []string{"new-domain.com"}, "replacement")
	if added != 1 || invalid != 0 || len(updateErrors) != 0 {
		t.Fatalf("UpdateScope = added:%d invalid:%d errors:%v", added, invalid, updateErrors)
	}
	scope, _ = companies.GetScope(id)
	if len(scope) != 1 || scope[0].Domain != "new-domain.com" {
		t.Fatalf("updated scope = %+v", scope)
	}
	added, invalid, validationErrors, err := companies.UpdateScopeInputsChecked(id, []ScopeInput{
		{Kind: "domain", Value: "co.uk"},
	}, "invalid replacement")
	var validationErr *CompanyScopeValidationError
	if added != 0 || invalid != 1 || len(validationErrors) != 1 || !errors.As(err, &validationErr) {
		t.Fatalf("invalid replacement = added:%d invalid:%d validation:%v err=%v", added, invalid, validationErrors, err)
	}
	scope, err = companies.GetScope(id)
	if err != nil || len(scope) != 1 || scope[0].Domain != "new-domain.com" {
		t.Fatalf("invalid replacement changed scope = %+v, %v", scope, err)
	}
}

func TestCompanyParseAutoScopeLineAndBounds(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		kind       string
		normalized string
		wantErr    bool
	}{
		{name: "domain", input: "example.com", kind: "domain", normalized: "example.com"},
		{name: "url", input: "https://sub.example.com/path?q=1", kind: "domain", normalized: "sub.example.com"},
		{name: "ipv4", input: "203.0.113.10", kind: "ip", normalized: "203.0.113.10/32"},
		{name: "ipv6", input: "2001:db8::10", kind: "ip", normalized: "2001:db8::10/128"},
		{name: "cidr", input: "198.51.100.0/24", kind: "cidr", normalized: "198.51.100.0/24"},
		{name: "icp", input: "ICP 12345", kind: "icp", normalized: "icp12345"},
		{name: "keyword", input: "  ACME   Security  ", kind: "keyword", normalized: "acme security"},
		{name: "empty", input: "  ", wantErr: true},
		{name: "invalid cidr", input: "10.0.0.0/not-a-prefix", wantErr: true},
		{name: "overbroad cidr", input: "10.0.0.0/8", wantErr: true},
		{name: "bare suffix", input: "co.uk", wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			rule, err := ParseAutoScopeLine(testCase.input)
			if testCase.wantErr {
				if err == nil {
					t.Fatalf("ParseAutoScopeLine(%q) = %+v, want error", testCase.input, rule)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := rule.Value
			switch rule.Kind {
			case "domain":
				got = rule.Domain
			case "ip", "cidr":
				got = rule.Net
			}
			if rule.Kind != testCase.kind || got != testCase.normalized {
				t.Fatalf("rule = %+v, want kind=%q normalized=%q", rule, testCase.kind, testCase.normalized)
			}
		})
	}

	if _, err := ParseScopeInput(ScopeInput{Kind: "ICP", Value: " ICP 99 - 1\t"}); err != nil {
		t.Fatal(err)
	} else {
		rule, _ := ParseScopeInput(ScopeInput{Kind: "ICP", Value: " ICP 99 - 1\t"})
		if rule.Kind != "icp" || rule.Value != "icp99-1" {
			t.Fatalf("normalized ICP = %+v", rule)
		}
	}
	if _, err := ParseScopeLine("1.2.3.1-1.2.3.9"); err == nil {
		t.Fatal("IP range should require CIDR")
	}
	if err := ValidateCompanyScopeInputBounds([]ScopeInput{{Kind: "keyword", Value: strings.Repeat("a", MaxCompanyScopeRawRunes+1)}}); err == nil {
		t.Fatal("overlong input should be rejected")
	}
}

func TestCompanyResolveAndAttributionWithIPv4IPv6AndDirtyIP(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	assets := store.Assets()

	companyID, _, err := companies.UpsertCompany("Attribute Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	inputs := []ScopeInput{
		{Kind: "domain", Value: "attr-test.com"},
		{Kind: "cidr", Value: "198.51.100.0/24"},
		{Kind: "cidr", Value: "2001:db8:abcd::/48"},
		{Kind: "icp", Value: "ICP-123"},
	}
	added, skipped, invalid, validationErrors, err := companies.AddScopeInputsChecked(companyID, inputs, "test")
	if err != nil || added != 4 || skipped != 0 || invalid != 0 || len(validationErrors) != 0 {
		t.Fatalf("AddScopeInputsChecked = added:%d skipped:%d invalid:%d errors:%v err=%v", added, skipped, invalid, validationErrors, err)
	}

	domainAsset, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "attr-test.com"})
	if err != nil {
		t.Fatal(err)
	}
	ipAsset, err := assets.UpsertIP(UpsertIPReq{IP: "198.51.100.9"})
	if err != nil {
		t.Fatal(err)
	}
	ipv6Asset, err := assets.UpsertIP(UpsertIPReq{IP: "2001:db8:abcd::42"})
	if err != nil {
		t.Fatal(err)
	}
	outAsset, err := assets.UpsertIP(UpsertIPReq{IP: "203.0.113.9"})
	if err != nil {
		t.Fatal(err)
	}
	appAsset, err := assets.UpsertApp(UpsertAppReq{Name: "ICP App", ICP: " ICP - 123 "})
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := companies.ResolveCompany("attr-test.com", ""); err != nil || resolved == nil || *resolved != companyID {
		t.Fatalf("ResolveCompany domain = %v, %v", resolved, err)
	}
	if resolved, err := companies.ResolveCompany("", "198.51.100.5"); err != nil || resolved == nil || *resolved != companyID {
		t.Fatalf("ResolveCompany ipv4 = %v, %v", resolved, err)
	}
	if resolved, err := companies.ResolveCompany("", "2001:db8:abcd::1"); err != nil || resolved == nil || *resolved != companyID {
		t.Fatalf("ResolveCompany ipv6 = %v, %v", resolved, err)
	}
	if resolved, err := companies.ResolveCompany("", "203.0.113.5"); err != nil || resolved != nil {
		t.Fatalf("ResolveCompany outside = %v, %v", resolved, err)
	}
	if resolved, err := companies.ResolveCompanyWithICP("", "", "icp - 123"); err != nil || resolved == nil || *resolved != companyID {
		t.Fatalf("ResolveCompanyWithICP = %v, %v", resolved, err)
	}

	dirtyID := core.GenerateDefaultRandomId()
	if _, err := store.NonconcurrentDB().Insert("assets", dbx.Params{
		"id":             dirtyID,
		"type":           "ip",
		"ip":             "not-an-ip",
		"port":           -1,
		"status_code":    -1,
		"content_length": -1,
		"created":        pbNow(),
		"last_seen":      pbNow(),
		"updated":        pbNow(),
	}).Execute(); err != nil {
		t.Fatal(err)
	}
	warning, err := companies.MalformedIPAssetWarning()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warning, dirtyID) || !strings.Contains(warning, "not-an-ip") {
		t.Fatalf("malformed IP warning = %q", warning)
	}
	if err := companies.RecomputeAttribution(); err != nil {
		t.Fatal(err)
	}
	expectCompany := func(assetID string, want *string, stage string) {
		t.Helper()
		asset, err := assets.GetByIDs([]string{assetID})
		if err != nil {
			t.Fatal(err)
		}
		if len(asset) != 1 {
			t.Fatalf("%s: asset %s missing", stage, assetID)
		}
		got := asset[0].CompanyID
		if want == nil && got != nil {
			t.Fatalf("%s: asset %s company=%s want nil", stage, assetID, *got)
		}
		if want != nil && (got == nil || *got != *want) {
			t.Fatalf("%s: asset %s company=%v want %s", stage, assetID, got, *want)
		}
	}
	expectCompany(domainAsset, &companyID, "domain")
	expectCompany(ipAsset, &companyID, "ipv4")
	expectCompany(ipv6Asset, &companyID, "ipv6")
	expectCompany(outAsset, nil, "outside")
	expectCompany(appAsset, &companyID, "icp")
	expectCompany(dirtyID, nil, "dirty")
}

func TestCompanyExplicitAttributionSurvivesScopeRebuild(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	assets := store.Assets()
	explicitCompany, _, err := companies.UpsertCompany("Explicit Company", "")
	if err != nil {
		t.Fatal(err)
	}
	autoCompany, _, err := companies.UpsertCompany("Auto Company", "")
	if err != nil {
		t.Fatal(err)
	}
	domain := "explicit-rebuild.example"
	explicitAssetID := core.GenerateDefaultRandomId()
	if _, err := store.NonconcurrentDB().Insert("assets", dbx.Params{
		"id":             explicitAssetID,
		"type":           "root_domain",
		"domain":         domain,
		"root_domain":    domain,
		"company_id":     explicitCompany,
		"company_source": "explicit",
		"port":           -1,
		"status_code":    -1,
		"content_length": -1,
		"created":        pbNow(),
		"last_seen":      pbNow(),
		"updated":        pbNow(),
	}).Execute(); err != nil {
		t.Fatal(err)
	}
	appAsset, err := assets.UpsertApp(UpsertAppReq{Name: "Explicit App", ICP: "ICP-EXPLICIT", CompanyID: &explicitCompany})
	if err != nil {
		t.Fatal(err)
	}
	autoAsset, err := assets.UpsertIP(UpsertIPReq{IP: "2001:db8:ffff::10"})
	if err != nil {
		t.Fatal(err)
	}
	rules := []ScopeInput{
		{Kind: "domain", Value: domain},
		{Kind: "icp", Value: "ICP-EXPLICIT"},
		{Kind: "cidr", Value: "2001:db8:ffff::/64"},
	}
	if added, _, invalid, errs := companies.AddScopeInputs(autoCompany, rules, "test"); added != len(rules) || invalid != 0 || len(errs) != 0 {
		t.Fatalf("AddScopeInputs: added=%d invalid=%d errors=%v", added, invalid, errs)
	}
	assert := func(assetID, wantCompany, wantSource string) {
		t.Helper()
		var companyID, source string
		if err := store.NonconcurrentDB().NewQuery(
			`SELECT COALESCE(company_id, ''), COALESCE(company_source, '') FROM assets WHERE id = {:id}`,
		).Bind(dbx.Params{"id": assetID}).Row(&companyID, &source); err != nil {
			t.Fatal(err)
		}
		if companyID != wantCompany || source != wantSource {
			t.Fatalf("asset %s company=%q source=%q want %q/%q", assetID, companyID, source, wantCompany, wantSource)
		}
	}
	assert(explicitAssetID, explicitCompany, "explicit")
	assert(appAsset, explicitCompany, "explicit")
	assert(autoAsset, autoCompany, "scope")

	if _, invalid, errs := companies.UpdateScopeInputs(autoCompany, []ScopeInput{
		{Kind: "domain", Value: "replacement.example"},
	}, "test"); invalid != 0 || len(errs) != 0 {
		t.Fatalf("UpdateScopeInputs: invalid=%d errors=%v", invalid, errs)
	}
	assert(explicitAssetID, explicitCompany, "explicit")
	assert(appAsset, explicitCompany, "explicit")
	assert(autoAsset, "", "scope")

	if _, invalid, errs := companies.UpdateScopeInputs(autoCompany, []ScopeInput{
		{Kind: "domain", Value: domain},
		{Kind: "icp", Value: "ICP-EXPLICIT"},
	}, "test"); invalid != 0 || len(errs) != 0 {
		t.Fatalf("restore UpdateScopeInputs: invalid=%d errors=%v", invalid, errs)
	}
	if err := companies.DeleteCompany(explicitCompany); err != nil {
		t.Fatal(err)
	}
	assert(explicitAssetID, autoCompany, "scope")
	assert(appAsset, autoCompany, "scope")
}

func TestCompanyDeleteCascadesScopeAndDeletesAssetsWhenRequested(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	assets := store.Assets()

	id, _, err := companies.UpsertCompany("Delete Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, errs := companies.AddScope(id, []string{"delete-test.com"}, "test"); len(errs) != 0 {
		t.Fatalf("AddScope errors=%v", errs)
	}
	if err := companies.DeleteCompany(id); err != nil {
		t.Fatal(err)
	}
	company, err := companies.GetCompany(id)
	if err != nil || company != nil {
		t.Fatalf("deleted company = %+v, %v", company, err)
	}
	scope, err := companies.GetScope(id)
	if err != nil || len(scope) != 0 {
		t.Fatalf("scope after delete = %+v, %v", scope, err)
	}

	otherID, _, err := companies.UpsertCompany("Delete Assets Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	assetID := core.GenerateDefaultRandomId()
	if _, err := store.NonconcurrentDB().Insert("assets", dbx.Params{
		"id":             assetID,
		"type":           "root_domain",
		"domain":         "delete-assets.example",
		"root_domain":    "delete-assets.example",
		"company_id":     otherID,
		"company_source": "explicit",
		"port":           -1,
		"status_code":    -1,
		"content_length": -1,
		"created":        pbNow(),
		"last_seen":      pbNow(),
		"updated":        pbNow(),
	}).Execute(); err != nil {
		t.Fatal(err)
	}
	deleted, err := companies.DeleteCompanyWithAssets(otherID, true)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteCompanyWithAssets = %d, %v", deleted, err)
	}
	if remaining, err := assets.GetByIDs([]string{assetID}); err != nil || len(remaining) != 0 {
		t.Fatalf("assets after delete = %+v, %v", remaining, err)
	}
	if _, err := companies.DeleteCompanyWithAssets("missing-company-id", false); !errors.Is(err, ErrCompanyNotFound) {
		t.Fatalf("missing delete error = %v, want ErrCompanyNotFound", err)
	}
}

func TestCompanyListAndApproval(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	id, _, err := companies.UpsertCompany("List Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, errs := companies.AddScope(id, []string{"list.example", "10.20.0.0/16"}, "test"); len(errs) != 0 {
		t.Fatalf("AddScope errors=%v", errs)
	}
	list, err := companies.ListCompanies()
	if err != nil || len(list) != 1 || list[0].ID != id || len(list[0].Scope) != 2 {
		t.Fatalf("ListCompanies = %+v, %v", list, err)
	}
	if err := companies.ApproveCompanyScopeInputs(id, []ScopeInput{{Kind: "domain", Value: "list.example"}}); err != nil {
		t.Fatal(err)
	}
	var approvedCount int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM company_scope WHERE company_id = {:company} AND approved_by_operator = 1`,
	).Bind(dbx.Params{"company": id}).Row(&approvedCount); err != nil {
		t.Fatal(err)
	}
	if approvedCount != 1 {
		t.Fatalf("approved count = %d, want 1", approvedCount)
	}
	if err := companies.ApproveAllCompanyScope(id); err != nil {
		t.Fatal(err)
	}
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM company_scope WHERE company_id = {:company} AND approved_by_operator = 1`,
	).Bind(dbx.Params{"company": id}).Row(&approvedCount); err != nil {
		t.Fatal(err)
	}
	if approvedCount != 2 {
		t.Fatalf("approved all count = %d, want 2", approvedCount)
	}
}

func TestCompanyScopeLimitsAndMissingCompany(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	id, _, err := companies.UpsertCompany("Bulk Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	const bulk = 300
	rules := make([]ScopeInput, bulk)
	for index := range rules {
		rules[index] = ScopeInput{Kind: "keyword", Value: fmt.Sprintf("limit-%d", index)}
	}
	if added, _, _, _, err := companies.AddScopeInputsChecked(id, rules, "test"); err != nil || added != bulk {
		t.Fatalf("bulk add = %d, %v", added, err)
	}
	if _, _, _, _, err := companies.AddScopeInputsChecked("missing-company", nil, "test"); !errors.Is(err, ErrCompanyNotFound) {
		t.Fatalf("missing add error = %v", err)
	}
	if _, _, _, err := companies.UpdateScopeInputsChecked("missing-company", nil, "test"); !errors.Is(err, ErrCompanyNotFound) {
		t.Fatalf("missing update error = %v", err)
	}
}
