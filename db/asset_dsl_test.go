package db

import (
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func TestAssetDSLQueriesParameterizedAndInjectionSafe(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()
	apiID := insertRawTestAsset(t, store, "service", dbx.Params{
		"domain":         "api.example.com",
		"root_domain":    "example.com",
		"url":            "https://api.example.com/v1",
		"service_type":   "http",
		"service_name":   "HTTPS",
		"port":           443,
		"status_code":    200,
		"content_length": 100,
		"page_title":     "Alpha Portal",
		"technologies":   `["nginx","react"]`,
		"bound_domains":  `["api.example.com"]`,
		"company_id":     "company-one-0001",
		"task_ids":       `["task-dsl-0000001"]`,
		"last_seen":      "2026-08-21 09:00:02.000Z",
	})
	betaID := insertRawTestAsset(t, store, "service", dbx.Params{
		"domain":       "beta.example.org",
		"root_domain":  "example.org",
		"url":          "https://beta.example.org/admin",
		"service_type": "http",
		"service_name": "HTTPS",
		"port":         8080,
		"status_code":  404,
		"page_title":   "Beta 100% Portal",
		"technologies": `["nginx"]`,
		"last_seen":    "2026-08-21 09:00:01.000Z",
	})
	gammaID := insertRawTestAsset(t, store, "subdomain", dbx.Params{
		"domain":       "gamma.example.org",
		"root_domain":  "example.org",
		"page_title":   "Gamma 100X Portal",
		"technologies": `[]`,
		"last_seen":    "2026-08-21 09:00:00.000Z",
	})
	_ = gammaID

	matchIDs := func(query string, typ string, taskID string) map[string]bool {
		t.Helper()
		found, err := assets.QueryDSL(query, typ, taskID, 100, 0)
		if err != nil {
			t.Fatalf("QueryDSL(%q): %v", query, err)
		}
		ids := map[string]bool{}
		for _, asset := range found {
			ids[asset.ID] = true
		}
		return ids
	}
	if ids := matchIDs("domain=api.example.com", "", ""); !ids[apiID] || ids[betaID] {
		t.Fatalf("fuzzy domain match = %v", ids)
	}
	if ids := matchIDs("domain=API.EXAMPLE.COM", "", ""); !ids[apiID] {
		t.Fatalf("case-insensitive fuzzy match = %v", ids)
	}
	if ids := matchIDs("domain==api.example.com", "", ""); !ids[apiID] {
		t.Fatalf("exact match = %v", ids)
	}
	if ids := matchIDs("domain==API.EXAMPLE.COM", "", ""); len(ids) != 0 {
		t.Fatalf("exact match should be case sensitive: %v", ids)
	}
	if ids := matchIDs(`page_title=="Alpha Portal"`, "", ""); !ids[apiID] || len(ids) != 1 {
		t.Fatalf("quoted exact title match = %v", ids)
	}
	if ids := matchIDs("port>500", "", ""); !ids[betaID] || ids[apiID] {
		t.Fatalf("numeric comparison = %v", ids)
	}
	if ids := matchIDs("status_code==200 AND technology==react", "", ""); !ids[apiID] || len(ids) != 1 {
		t.Fatalf("numeric and array match = %v", ids)
	}
	if ids := matchIDs("technology==nginx", "", ""); !ids[apiID] || !ids[betaID] || ids[gammaID] {
		t.Fatalf("array exact match = %v", ids)
	}
	if ids := matchIDs("technology!=nginx", "", ""); !ids[gammaID] || ids[apiID] || ids[betaID] {
		t.Fatalf("array exclusion = %v", ids)
	}
	if ids := matchIDs("technology=reac", "", ""); !ids[apiID] || len(ids) != 1 {
		t.Fatalf("array fuzzy match = %v", ids)
	}
	if ids := matchIDs("task_id==task-dsl-0000001", "", ""); !ids[apiID] || len(ids) != 1 {
		t.Fatalf("task id match = %v", ids)
	}
	if ids := matchIDs("company_id==company-one-0001", "", ""); !ids[apiID] || len(ids) != 1 {
		t.Fatalf("company id match = %v", ids)
	}
	if ids := matchIDs("nginx", "", ""); !ids[apiID] || !ids[betaID] || ids[gammaID] {
		t.Fatalf("bare text array match = %v", ids)
	}
	if ids := matchIDs("portal", "", ""); !ids[apiID] || !ids[betaID] || !ids[gammaID] {
		t.Fatalf("bare text match = %v", ids)
	}
	if ids := matchIDs(`page_title=100%`, "", ""); !ids[betaID] || ids[gammaID] {
		t.Fatalf("literal percent escaping = %v", ids)
	}
	if ids := matchIDs(`domain=beta AND (port>7000 OR status_code==200)`, "", ""); !ids[betaID] || ids[apiID] {
		t.Fatalf("parenthesized boolean match = %v", ids)
	}
	if ids := matchIDs("domain=example.com", "service", ""); !ids[apiID] || ids[betaID] {
		t.Fatalf("type filter = %v", ids)
	}
	if ids := matchIDs("domain=example.com", "", "task-dsl-0000001"); !ids[apiID] || len(ids) != 1 {
		t.Fatalf("task filter = %v", ids)
	}
	if ids := matchIDs(`domain=="' OR 1=1 --"`, "", ""); len(ids) != 0 {
		t.Fatalf("injection query matched rows: %v", ids)
	}
	if ids := matchIDs(`"' OR 1=1 --"`, "", ""); len(ids) != 0 {
		t.Fatalf("bare injection query matched rows: %v", ids)
	}
	count, err := assets.CountDSL("technology==nginx", "", "")
	if err != nil || count != 2 {
		t.Fatalf("CountDSL = %d, %v", count, err)
	}

	if err := ValidateDSL("domain=example.com AND (port>80 OR status_code==200)"); err != nil {
		t.Fatalf("valid DSL rejected: %v", err)
	}
	for _, invalid := range []string{
		"port=notanumber",
		"domain=" + strings.Repeat("a", maxDSLLength),
		strings.Repeat("(", maxDSLDepth+2) + "domain=a" + strings.Repeat(")", maxDSLDepth+2),
		"domain=a AND",
	} {
		if err := ValidateDSL(invalid); err == nil {
			t.Fatalf("invalid DSL %q accepted", invalid)
		}
	}
}

func TestAssetDSLInScopeMembershipAndDirtyIP(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()
	currentExploration := core.GenerateDefaultRandomId()
	sourceExploration := core.GenerateDefaultRandomId()
	taskID := createTestTask(t, store, "scope membership", currentExploration)
	sourceID := createTestTask(t, store, "scope source", sourceExploration)
	if _, err := store.NonconcurrentDB().Insert("task_relations", dbx.Params{
		"id":             core.GenerateDefaultRandomId(),
		"task_id":        taskID,
		"source_task_id": sourceID,
		"created":        pbNow(),
	}).Execute(); err != nil {
		t.Fatal(err)
	}
	const foreignTask = "foreign-task-001"
	marker := "scope-membership-marker"
	ipFamily, ipStart, ipEnd := assetNetworkBounds("", "198.51.100.9")
	if ipFamily != 4 {
		t.Fatalf("IP literal bounds family = %d", ipFamily)
	}
	inScopeIDs := []string{
		insertRawTestAsset(t, store, "subdomain", dbx.Params{
			"domain": "api.sc-root.example", "root_domain": "sc-root.example",
			"page_title": marker, "task_ids": `["` + foreignTask + `"]`,
		}),
		insertRawTestAsset(t, store, "service", dbx.Params{
			"domain": "www.sc-root.example", "root_domain": "sc-root.example",
			"url": "https://www.sc-root.example/", "page_title": marker,
			"task_ids": `["` + foreignTask + `"]`,
		}),
		insertRawTestAsset(t, store, "endpoint", dbx.Params{
			"domain": "www.sc-root.example", "root_domain": "sc-root.example",
			"url": "https://www.sc-root.example/a?" + marker + "=1", "method": "GET",
			"task_ids": `["` + foreignTask + `"]`,
		}),
		insertRawTestAsset(t, store, "subdomain", dbx.Params{
			"domain": "dev.src-root.example", "root_domain": "src-root.example",
			"page_title": marker, "task_ids": `["` + foreignTask + `"]`,
		}),
		insertRawTestAsset(t, store, "endpoint", dbx.Params{
			"domain": "198.51.100.9", "root_domain": "198.51.100.9",
			"url": "http://198.51.100.9:8080/" + marker, "method": "GET",
			"task_ids":  `["` + foreignTask + `"]`,
			"ip_family": ipFamily, "net_start": ipStart, "net_end": ipEnd,
		}),
	}
	outID := insertRawTestAsset(t, store, "subdomain", dbx.Params{
		"domain": "x.out.example", "root_domain": "out.example",
		"page_title": marker, "task_ids": `["` + foreignTask + `"]`,
	})
	dirtyID := insertRawTestAsset(t, store, "ip", dbx.Params{
		"ip": "dirty-ip-value", "page_title": marker,
		"task_ids": `["` + foreignTask + `"]`,
	})
	for _, scope := range []TaskScope{
		{TaskID: taskID, Kind: "root_domain", Domain: "sc-root.example", Source: "agent"},
		{TaskID: sourceID, Kind: "root_domain", Domain: "src-root.example", Source: "agent"},
		{TaskID: taskID, Kind: "cidr", Net: "198.51.100.0/24", Source: "agent"},
	} {
		if err := assets.upsertTaskScope(scope); err != nil {
			t.Fatalf("seed scope: %v", err)
		}
	}
	found, err := assets.QueryDSLInScope(marker, "", taskID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := map[string]bool{}
	for _, asset := range found {
		gotIDs[asset.ID] = true
	}
	for _, id := range inScopeIDs {
		if !gotIDs[id] {
			t.Fatalf("in-scope asset %s missing: %v", id, gotIDs)
		}
	}
	if gotIDs[outID] || gotIDs[dirtyID] || gotIDs[foreignTask] {
		t.Fatalf("out-of-scope/dirty asset leaked: %v", gotIDs)
	}
	mixed := []string{inScopeIDs[0], outID, dirtyID}
	byID, err := assets.GetByIDsInScope(taskID, mixed)
	if err != nil || len(byID) != 1 || byID[0].ID != inScopeIDs[0] {
		t.Fatalf("GetByIDsInScope = %+v, %v", byID, err)
	}
	global, err := assets.QueryDSLInScope(marker, "", "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	sawOut := false
	for _, asset := range global {
		if asset.ID == outID {
			sawOut = true
		}
	}
	if !sawOut {
		t.Fatal("empty taskID should fall back to global QueryDSL")
	}
}
