package db

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

func insertRawTestAsset(t *testing.T, store *Store, assetType string, overrides dbx.Params) string {
	t.Helper()
	id := core.GenerateDefaultRandomId()
	now := pbNow()
	params := emptyAssetParams(assetType, id, now)
	for key, value := range overrides {
		params[key] = value
	}
	if _, err := store.NonconcurrentDB().Insert("assets", params).Execute(); err != nil {
		t.Fatalf("insert raw asset: %v", err)
	}
	return id
}

func createTestTask(t *testing.T, store *Store, name, explorationID string) string {
	t.Helper()
	id := core.GenerateDefaultRandomId()
	now := pbNow()
	if _, err := store.NonconcurrentDB().Insert("tasks", dbx.Params{
		"id":             id,
		"name":           name,
		"exploration_id": explorationID,
		"created":        now,
		"updated":        now,
	}).Execute(); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	return id
}

func insertTestExplorationNode(t *testing.T, store *Store, explorationID, kind, state string) string {
	t.Helper()
	id := core.GenerateDefaultRandomId()
	now := pbNow()
	if _, err := store.NonconcurrentDB().Insert("exploration_nodes", dbx.Params{
		"id":             id,
		"exploration_id": explorationID,
		"kind":           kind,
		"state":          state,
		"created":        now,
		"updated":        now,
	}).Execute(); err != nil {
		t.Fatalf("insert exploration node: %v", err)
	}
	return id
}

func insertTestAnchor(t *testing.T, store *Store, nodeID, assetID string) {
	t.Helper()
	if _, err := store.NonconcurrentDB().Insert("exploration_anchors", dbx.Params{
		"id":       core.GenerateDefaultRandomId(),
		"node_id":  nodeID,
		"asset_id": assetID,
	}).Execute(); err != nil {
		t.Fatalf("insert exploration anchor: %v", err)
	}
}

func rawAssetInt64(t *testing.T, store *Store, id, column string) int64 {
	t.Helper()
	var value int64
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(` + column + `, -1) FROM assets WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Row(&value); err != nil {
		t.Fatalf("query %s: %v", column, err)
	}
	return value
}

func rawAssetString(t *testing.T, store *Store, id, column string) string {
	t.Helper()
	var value string
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COALESCE(` + column + `, '') FROM assets WHERE id = {:id}`,
	).Bind(dbx.Params{"id": id}).Row(&value); err != nil {
		t.Fatalf("query %s: %v", column, err)
	}
	return value
}

func TestAssetUpsertRootDomainIPAndSubdomain(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()

	rootID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "roottest.io", ICP: "A12345", TaskID: "task-one-000001"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rootID) != 15 {
		t.Fatalf("root asset id length = %d", len(rootID))
	}
	sameRootID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "roottest.io", TaskID: "task-two-000002"})
	if err != nil || sameRootID != rootID {
		t.Fatalf("root dedup = %q, %v", sameRootID, err)
	}
	found, err := assets.GetByIDs([]string{rootID})
	if err != nil || len(found) != 1 {
		t.Fatalf("GetByIDs = %+v, %v", found, err)
	}
	if found[0].ICP != "A12345" || !slices.Contains(found[0].TaskIDs, "task-one-000001") || !slices.Contains(found[0].TaskIDs, "task-two-000002") {
		t.Fatalf("root asset merge = %+v", found[0])
	}
	for _, column := range []string{"port", "status_code", "content_length"} {
		if got := rawAssetInt64(t, store, rootID, column); got != -1 {
			t.Fatalf("root %s = %d, want -1", column, got)
		}
	}
	if _, err := assets.UpsertRootDomain(UpsertRootDomainReq{}); err == nil {
		t.Fatal("empty root domain accepted")
	}

	ipID, err := assets.UpsertIP(UpsertIPReq{
		IP:        "192.168.10.5",
		OpenPorts: []PortService{{Port: 22, Service: "ssh"}, {Port: 80, Service: "http"}},
		TaskID:    "task-ip-0000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rawAssetString(t, store, ipID, "c_segment"); got != "192.168.10.0/24" {
		t.Fatalf("c_segment = %q", got)
	}
	if got := rawAssetInt64(t, store, ipID, "ip_family"); got != 4 {
		t.Fatalf("ip_family = %d want 4", got)
	}
	start := rawAssetString(t, store, ipID, "net_start")
	if len(start) != 32 || strings.ToLower(start) != start || strings.Trim(start, "0123456789abcdef") != "" {
		t.Fatalf("net_start = %q, want 32-char lowercase hex", start)
	}
	sameIPID, err := assets.UpsertIP(UpsertIPReq{
		IP:           "192.168.10.5",
		BoundDomains: []string{"a.example.com"},
		OpenPorts:    []PortService{{Port: 443, Service: "https"}},
		TaskID:       "task-ip-0000002",
	})
	if err != nil || sameIPID != ipID {
		t.Fatalf("ip dedup = %q, %v", sameIPID, err)
	}
	if err := assets.AppendIPPort("192.168.10.5", 3306, "mysql"); err != nil {
		t.Fatal(err)
	}
	if err := assets.AppendIPBoundDomain("192.168.10.5", "b.example.com"); err != nil {
		t.Fatal(err)
	}
	found, err = assets.GetByIDs([]string{ipID})
	if err != nil || len(found) != 1 {
		t.Fatalf("ip asset = %+v, %v", found, err)
	}
	if len(found[0].OpenPorts) != 4 || !slices.Contains(found[0].BoundDomains, "a.example.com") || !slices.Contains(found[0].BoundDomains, "b.example.com") {
		t.Fatalf("ip merged asset = %+v", found[0])
	}

	ipv6ID, err := assets.UpsertIP(UpsertIPReq{IP: "2001:db8::10"})
	if err != nil {
		t.Fatal(err)
	}
	if got := rawAssetString(t, store, ipv6ID, "c_segment"); got != "2001:db8::/48" {
		t.Fatalf("ipv6 c_segment = %q", got)
	}
	if got := rawAssetInt64(t, store, ipv6ID, "ip_family"); got != 6 {
		t.Fatalf("ipv6 family = %d", got)
	}

	subID, err := assets.UpsertSubdomain(UpsertSubdomainReq{
		Domain:      "sub.subdtest.com",
		RecordType:  "A",
		RecordValue: []string{"1.2.3.4"},
		ICP:         "B99",
		TaskID:      "task-sub-0000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rawAssetString(t, store, subID, "root_domain"); got != "subdtest.com" {
		t.Fatalf("subdomain root_domain = %q", got)
	}
	rootCount, err := assets.CountByType("root_domain")
	if err != nil || rootCount < 2 {
		t.Fatalf("root domain side effect count = %d, %v", rootCount, err)
	}
	subAssets, err := assets.QueryByType("ip", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundIP := false
	for _, asset := range subAssets {
		if asset.IP == "1.2.3.4" {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatal("side-effect ip asset missing")
	}
	sameSubID, err := assets.UpsertSubdomain(UpsertSubdomainReq{
		Domain:      "sub.subdtest.com",
		RecordType:  "A",
		RecordValue: []string{"5.6.7.8"},
	})
	if err != nil || sameSubID != subID {
		t.Fatalf("subdomain dedup = %q, %v", sameSubID, err)
	}
	found, err = assets.GetByIDs([]string{subID})
	if err != nil || len(found) != 1 || len(found[0].RecordValue) != 2 {
		t.Fatalf("subdomain record_value merge = %+v, %v", found, err)
	}
}

func TestAssetUpsertAppsServicesAndEndpoint(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()

	appID, err := assets.UpsertApp(UpsertAppReq{Name: "MyApp", BundleID: "com.example.myapp", Category: "tools"})
	if err != nil {
		t.Fatal(err)
	}
	sameAppID, err := assets.UpsertApp(UpsertAppReq{Name: "MyApp Updated", BundleID: "com.example.myapp"})
	if err != nil || sameAppID != appID {
		t.Fatalf("app bundle dedup = %q, %v", sameAppID, err)
	}
	found, err := assets.GetByIDs([]string{appID})
	if err != nil || len(found) != 1 || found[0].AppName != "MyApp Updated" || found[0].Category != "tools" {
		t.Fatalf("app merged = %+v, %v", found, err)
	}
	nameAppID, err := assets.UpsertApp(UpsertAppReq{Name: "UniqueAppNoBundle", Category: "utility"})
	if err != nil {
		t.Fatal(err)
	}
	sameNameAppID, err := assets.UpsertApp(UpsertAppReq{Name: "UniqueAppNoBundle"})
	if err != nil || sameNameAppID != nameAppID {
		t.Fatalf("app name dedup = %q, %v", sameNameAppID, err)
	}

	statusCode := 200
	contentLength := int64(1024)
	httpID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:           "https://www.httptest.example.com/",
		Technologies:  []string{"nginx", "vue"},
		StatusCode:    &statusCode,
		ContentLength: &contentLength,
		PageTitle:     "Test Site",
		TaskID:        "task-http-000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rawAssetString(t, store, httpID, "url"); got != "https://www.httptest.example.com" {
		t.Fatalf("normalized url = %q", got)
	}
	if rawAssetInt64(t, store, httpID, "status_code") != 200 || rawAssetInt64(t, store, httpID, "content_length") != 1024 {
		t.Fatal("http sentinel/value mismatch")
	}
	secondHTTP, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          "https://www.httptest.example.com/",
		Technologies: []string{"react", "webpack"},
		Auth:         []map[string]any{{"type": "basic", "username": "admin"}},
		TaskID:       "task-http-000002",
	})
	if err != nil || secondHTTP != httpID {
		t.Fatalf("http dedup = %q, %v", secondHTTP, err)
	}
	thirdHTTP, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:  "https://www.httptest.example.com/",
		Auth: []map[string]any{{"type": "bearer", "token": "tok123"}},
	})
	if err != nil || thirdHTTP != httpID {
		t.Fatalf("http third = %q, %v", thirdHTTP, err)
	}
	found, err = assets.GetByIDs([]string{httpID})
	if err != nil || len(found) != 1 {
		t.Fatalf("http asset = %+v, %v", found, err)
	}
	if len(found[0].Technologies) != 4 || len(found[0].Auth) != 2 || found[0].StatusCode == nil || *found[0].StatusCode != 200 {
		t.Fatalf("http merged = %+v", found[0])
	}
	if rootCount, err := assets.CountByType("root_domain"); err != nil || rootCount == 0 {
		t.Fatalf("http root side effect = %d, %v", rootCount, err)
	}
	if subCount, err := assets.CountByType("subdomain"); err != nil || subCount == 0 {
		t.Fatalf("http subdomain side effect = %d, %v", subCount, err)
	}

	otherID, err := assets.UpsertOtherService(UpsertOtherServiceReq{
		IP:          "172.16.0.1",
		Port:        22,
		ServiceName: "SSH",
		TaskID:      "task-ssh-0000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	sameOtherID, err := assets.UpsertOtherService(UpsertOtherServiceReq{
		IP:          "172.16.0.1",
		Port:        22,
		ServiceName: "ssh",
	})
	if err != nil || sameOtherID != otherID {
		t.Fatalf("other service dedup = %q, %v", sameOtherID, err)
	}
	if got := rawAssetString(t, store, otherID, "service_name"); got != "ssh" {
		t.Fatalf("other service name = %q", got)
	}
	ipAssets, err := assets.QueryByType("ip", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	openPortFound := false
	for _, asset := range ipAssets {
		if asset.IP == "172.16.0.1" && len(asset.OpenPorts) > 0 {
			openPortFound = true
		}
	}
	if !openPortFound {
		t.Fatal("other service did not populate ip open_ports")
	}

	endpointID, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://api.eptest.com/users?id=1",
		Method: "get",
		Params: []map[string]any{{"location": "query", "name": "id", "value": "1"}},
		TaskID: "task-ep-00000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	sameEndpointID, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://api.eptest.com/users?id=1",
		Method: "GET",
		Params: []map[string]any{{"location": "query", "name": "filter", "value": "active"}},
	})
	if err != nil || sameEndpointID != endpointID {
		t.Fatalf("endpoint dedup = %q, %v", sameEndpointID, err)
	}
	found, err = assets.GetByIDs([]string{endpointID})
	if err != nil || len(found) != 1 || len(found[0].Params) != 2 || found[0].Method != "GET" {
		t.Fatalf("endpoint merged = %+v, %v", found, err)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "", Method: "GET"}); err == nil {
		t.Fatal("empty endpoint url accepted")
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "https://example.com/", Method: ""}); err == nil {
		t.Fatal("empty endpoint method accepted")
	}
}

func TestAssetQueriesPagingCompanyAndOrdering(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	assets := store.Assets()

	companyID, _, err := companies.UpsertCompany("Query Corp", "")
	if err != nil {
		t.Fatal(err)
	}
	if added, _, _, errs := companies.AddScope(companyID, []string{"qbc-test.io", "qbc-paging.io"}, "test"); added != 2 || len(errs) != 0 {
		t.Fatalf("AddScope = %d, %v", added, errs)
	}
	attributedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "qbc-test.io"})
	if err != nil {
		t.Fatal(err)
	}
	companyAssets, err := assets.QueryByCompany(companyID, "root_domain", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, asset := range companyAssets {
		if asset.ID == attributedID {
			found = true
		}
	}
	if !found {
		t.Fatalf("attributed asset missing from QueryByCompany: %+v", companyAssets)
	}
	if count, err := assets.CountByCompany(companyID, "root_domain"); err != nil || count < 1 {
		t.Fatalf("CountByCompany = %d, %v", count, err)
	}

	const taskID = "task-paging-0001"
	for index := 0; index < 60; index++ {
		if _, err := assets.UpsertRootDomain(UpsertRootDomainReq{
			Domain: fmt.Sprintf("paging-%02d.querybytask.test", index),
			TaskID: taskID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	total, err := assets.CountByTask(taskID, "root_domain")
	if err != nil || total != 60 {
		t.Fatalf("CountByTask = %d, %v", total, err)
	}
	counts, err := assets.CountsByTypeForTask(taskID)
	if err != nil || counts["root_domain"] != 60 {
		t.Fatalf("CountsByTypeForTask = %v, %v", counts, err)
	}
	seen := map[string]bool{}
	for offset := 0; offset < total; offset += 25 {
		page, err := assets.QueryByTask(taskID, "root_domain", 25, offset)
		if err != nil {
			t.Fatal(err)
		}
		for _, asset := range page {
			if seen[asset.ID] {
				t.Fatalf("asset %s returned twice", asset.ID)
			}
			seen[asset.ID] = true
		}
	}
	if len(seen) != 60 {
		t.Fatalf("paged %d assets, want 60", len(seen))
	}
	if rest, err := assets.QueryByTask(taskID, "root_domain", 25, total); err != nil || len(rest) != 0 {
		t.Fatalf("offset past end = %d, %v", len(rest), err)
	}
	if byType, err := assets.QueryByType("root_domain", 200, 0); err != nil || len(byType) < 60 {
		t.Fatalf("QueryByType = %d, %v", len(byType), err)
	}

	for index := 0; index < 60; index++ {
		if _, err := assets.UpsertSubdomain(UpsertSubdomainReq{
			Domain: fmt.Sprintf("paging-%02d.qbc-paging.io", index),
		}); err != nil {
			t.Fatal(err)
		}
	}
	companyTotal, err := assets.CountByCompany(companyID, "subdomain")
	if err != nil || companyTotal != 60 {
		t.Fatalf("company subdomain count = %d, %v", companyTotal, err)
	}
	seenCompany := map[string]bool{}
	for offset := 0; offset < companyTotal; offset += 25 {
		page, err := assets.QueryByCompany(companyID, "subdomain", 25, offset)
		if err != nil {
			t.Fatal(err)
		}
		for _, asset := range page {
			if seenCompany[asset.ID] {
				t.Fatalf("company asset %s returned twice", asset.ID)
			}
			seenCompany[asset.ID] = true
		}
	}
	if len(seenCompany) != 60 {
		t.Fatalf("paged company assets = %d, want 60", len(seenCompany))
	}

	stableTask := "task-stable-0001"
	marker := "stable-page-marker"
	expected := []string{"assetpage000005", "assetpage000004", "assetpage000003", "assetpage000002", "assetpage000001"}
	for _, id := range expected {
		insertRawTestAsset(t, store, "root_domain", dbx.Params{
			"id":          id,
			"domain":      marker + "-" + id + ".invalid",
			"root_domain": marker + "-" + id + ".invalid",
			"page_title":  marker,
			"task_ids":    `["` + stableTask + `"]`,
			"last_seen":   "2026-08-21 09:00:00.000Z",
		})
	}
	collectIDs := func(query func(limit, offset int) ([]*Asset, error)) []string {
		t.Helper()
		var got []string
		for offset := 0; offset < len(expected); offset += 2 {
			page, err := query(2, offset)
			if err != nil {
				t.Fatal(err)
			}
			for _, asset := range page {
				got = append(got, asset.ID)
			}
		}
		return got
	}
	if got := collectIDs(func(limit, offset int) ([]*Asset, error) {
		return assets.QueryByTask(stableTask, "root_domain", limit, offset)
	}); !slices.Equal(got, expected) {
		t.Fatalf("task page order = %v, want %v", got, expected)
	}
	if got := collectIDs(func(limit, offset int) ([]*Asset, error) {
		return assets.QueryDSL(marker, "root_domain", "", limit, offset)
	}); !slices.Equal(got, expected) {
		t.Fatalf("dsl page order = %v, want %v", got, expected)
	}
	if counts, err := assets.CountsByType(); err != nil || counts["root_domain"] == 0 {
		t.Fatalf("CountsByType = %v, %v", counts, err)
	}
}

func TestAssetDeleteByTaskHostCompanyAndID(t *testing.T) {
	store := OpenTest(t)
	companies := store.Companies()
	assets := store.Assets()

	const taskA = "task-delete-0001"
	const taskB = "task-delete-0002"
	soloID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "solo-del.test", TaskID: taskA})
	if err != nil {
		t.Fatal(err)
	}
	sharedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "shared-del.test", TaskID: taskA})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "shared-del.test", TaskID: taskB}); err != nil {
		t.Fatal(err)
	}
	hosts, err := assets.HostsByTask(taskA)
	if err != nil || !slices.Contains(hosts, "solo-del.test") || !slices.Contains(hosts, "shared-del.test") {
		t.Fatalf("HostsByTask = %v, %v", hosts, err)
	}
	deleted, err := assets.DeleteByTaskID(taskA)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteByTaskID = %d, %v", deleted, err)
	}
	if remaining, err := assets.GetByIDs([]string{soloID}); err != nil || len(remaining) != 0 {
		t.Fatalf("solo asset survived: %+v, %v", remaining, err)
	}
	shared, err := assets.GetByIDs([]string{sharedID})
	if err != nil || len(shared) != 1 || slices.Contains(shared[0].TaskIDs, taskA) || !slices.Contains(shared[0].TaskIDs, taskB) {
		t.Fatalf("shared asset = %+v, %v", shared, err)
	}

	hostRoot, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "delete-host.test"})
	if err != nil {
		t.Fatal(err)
	}
	hostSub, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "api.delete-host.test"})
	if err != nil {
		t.Fatal(err)
	}
	counts, err := assets.DeleteByHost("delete-host.test")
	if err != nil || counts["root_domain"] < 1 || counts["subdomain"] < 1 {
		t.Fatalf("DeleteByHost = %v, %v", counts, err)
	}
	if remaining, err := assets.GetByIDs([]string{hostRoot, hostSub}); err != nil || len(remaining) != 0 {
		t.Fatalf("host assets survived: %+v, %v", remaining, err)
	}

	companyID, _, err := companies.UpsertCompany("Delete Assets Company", "")
	if err != nil {
		t.Fatal(err)
	}
	companyAsset, err := assets.UpsertApp(UpsertAppReq{Name: "Company App", CompanyID: &companyID})
	if err != nil {
		t.Fatal(err)
	}
	companyDeleted, err := assets.DeleteByCompanyID(companyID)
	if err != nil || companyDeleted != 1 {
		t.Fatalf("DeleteByCompanyID = %d, %v", companyDeleted, err)
	}
	if remaining, err := assets.GetByIDs([]string{companyAsset}); err != nil || len(remaining) != 0 {
		t.Fatalf("company asset survived: %+v, %v", remaining, err)
	}

	idAsset, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "delete-id.test"})
	if err != nil {
		t.Fatal(err)
	}
	idDeleted, err := assets.DeleteByIDs([]string{idAsset})
	if err != nil || idDeleted != 1 {
		t.Fatalf("DeleteByIDs = %d, %v", idDeleted, err)
	}
	if deleted, err := assets.DeleteByIDs([]string{idAsset}); err != nil || deleted != 0 {
		t.Fatalf("DeleteByIDs missing = %d, %v", deleted, err)
	}

	currentTask := createTestTask(t, store, "current task", "exploration-0001")
	otherTask := createTestTask(t, store, "other task", "exploration-0002")
	currentOnly := insertRawTestAsset(t, store, "root_domain", dbx.Params{
		"domain":      "current-only.test",
		"root_domain": "current-only.test",
		"task_ids":    `["` + currentTask + `"]`,
	})
	sharedOther := insertRawTestAsset(t, store, "root_domain", dbx.Params{
		"domain":      "shared-other.test",
		"root_domain": "shared-other.test",
		"task_ids":    `["` + currentTask + `","` + otherTask + `"]`,
	})
	forDeletion, err := assets.HostsForTaskDeletion(currentTask, "exploration-0001")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(forDeletion, "shared-other.test") || !slices.Contains(forDeletion, "current-only.test") {
		t.Fatalf("HostsForTaskDeletion = %v (current=%s shared=%s)", forDeletion, currentOnly, sharedOther)
	}
}

func TestAssetIPValidationAndHelpers(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()
	hostname := "d63cd476.cdn.example.com"
	cases := []struct {
		name string
		call func() (string, error)
	}{
		{"ip", func() (string, error) { return assets.UpsertIP(UpsertIPReq{IP: hostname}) }},
		{"http", func() (string, error) {
			return assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://example.com/", IP: hostname})
		}},
		{"other", func() (string, error) {
			return assets.UpsertOtherService(UpsertOtherServiceReq{IP: hostname, Port: 22, ServiceName: "ssh"})
		}},
		{"endpoint", func() (string, error) {
			return assets.UpsertEndpoint(UpsertEndpointReq{URL: "https://example.com/a", Method: "GET", IP: hostname})
		}},
	}
	for _, testCase := range cases {
		_, err := testCase.call()
		if !errors.Is(err, ErrAssetIPInvalid) {
			t.Fatalf("%s: error = %v, want ErrAssetIPInvalid", testCase.name, err)
		}
		if !strings.Contains(err.Error(), hostname) || !strings.Contains(err.Error(), "type=subdomain") {
			t.Fatalf("%s: message not actionable: %v", testCase.name, err)
		}
	}
	optionalID, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://ip-guard.example.com/"})
	if err != nil {
		t.Fatalf("optional empty ip rejected: %v", err)
	}
	if rawAssetInt64(t, store, optionalID, "status_code") != -1 || rawAssetInt64(t, store, optionalID, "content_length") != -1 {
		t.Fatal("unset HTTP sentinels should be -1")
	}
	if _, err := assets.UpsertIP(UpsertIPReq{IP: "203.0.113.7"}); err != nil {
		t.Fatalf("valid ip rejected: %v", err)
	}

	for _, testCase := range []struct {
		ip   string
		want string
	}{
		{"192.168.1.5", "192.168.1.0/24"},
		{"10.0.0.255", "10.0.0.0/24"},
		{"", ""},
		{"notanip", ""},
	} {
		if got := calcCSegment(testCase.ip); got != testCase.want {
			t.Fatalf("calcCSegment(%q) = %q, want %q", testCase.ip, got, testCase.want)
		}
	}
	for _, testCase := range []struct {
		raw  string
		want string
	}{
		{"HTTPS://Example.COM/path", "https://example.com/path"},
		{"http://example.com/", "http://example.com"},
		{"http://example.com/page", "http://example.com/page"},
	} {
		if got := normalizeURL(testCase.raw); got != testCase.want {
			t.Fatalf("normalizeURL(%q) = %q, want %q", testCase.raw, got, testCase.want)
		}
	}
	if got := StripURLUserinfo("https://user:pass@example.com/a"); got != "https://example.com/a" {
		t.Fatalf("StripURLUserinfo = %q", got)
	}
}

func TestAssetTaskScopesAttachAndDetach(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()
	explorationID := core.GenerateDefaultRandomId()
	taskID := createTestTask(t, store, "manual scope registration", explorationID)
	inputs := []ScopeInput{
		{Kind: "domain", Value: "manual-scope.example"},
		{Kind: "ip", Value: "203.0.113.10"},
		{Kind: "cidr", Value: "198.51.100.0/24"},
		{Kind: "icp", Value: "ICP 123456"},
		{Kind: "keyword", Value: " Acme   Security "},
	}
	first, err := assets.RegisterTaskAssetScopes(taskID, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if first.Requested != 5 || first.AssetsLinked != 2 || first.AssetsExisting != 0 || first.ScopesAdded != 5 || first.ScopesExisting != 0 {
		t.Fatalf("first mutation = %+v", first)
	}
	taskAssets, err := assets.QueryByTask(taskID, "", 10, 0)
	if err != nil || len(taskAssets) != 2 {
		t.Fatalf("task assets = %+v, %v", taskAssets, err)
	}
	for _, asset := range taskAssets {
		if asset.TaskSource != "manual" || asset.TaskSourceSummary != manualTaskScopeSummary {
			t.Fatalf("unexpected provenance: %+v", asset)
		}
	}
	scopes, err := assets.ListTaskScope(taskID)
	if err != nil || len(scopes) != 5 {
		t.Fatalf("ListTaskScope = %+v, %v", scopes, err)
	}
	values := map[string]string{}
	for _, scope := range scopes {
		values[scope.Kind] = scope.Value
	}
	if values["icp"] != "icp123456" || values["keyword"] != "acme security" {
		t.Fatalf("text scope not normalized: %+v", values)
	}
	second, err := assets.RegisterTaskAssetScopes(taskID, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if second.AssetsExisting != 2 || second.AssetsLinked != 0 || second.ScopesExisting != 5 || second.ScopesAdded != 0 {
		t.Fatalf("idempotent mutation = %+v", second)
	}
	_, err = assets.RegisterTaskAssetScopes(taskID, []ScopeInput{
		{Kind: "domain", Value: "rollback.example"},
		{Kind: "cidr", Value: "10.0.0.0/8"},
	})
	if !errors.Is(err, ErrTaskAssetInvalid) {
		t.Fatalf("invalid scope error = %v", err)
	}
	var rollbackCount int
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM assets WHERE type = 'root_domain' AND domain = 'rollback.example'`,
	).Row(&rollbackCount); err != nil {
		t.Fatal(err)
	}
	if rollbackCount != 0 {
		t.Fatalf("invalid request created %d assets", rollbackCount)
	}

	assetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "attach-manual.example"})
	if err != nil {
		t.Fatal(err)
	}
	mutation, err := assets.AttachAssetsToTask(taskID, []string{assetID, assetID}, "item 3 of the authorized asset list")
	if err != nil {
		t.Fatal(err)
	}
	if mutation.Requested != 1 || mutation.Attached != 1 || mutation.Existing != 0 {
		t.Fatalf("attach mutation = %+v", mutation)
	}
	taskAssets, err = assets.QueryByTask(taskID, "", 20, 0)
	if err != nil || len(taskAssets) != 3 {
		t.Fatalf("attached task assets = %+v, %v", taskAssets, err)
	}
	var attached *Asset
	for _, asset := range taskAssets {
		if asset.ID == assetID {
			attached = asset
		}
	}
	if attached == nil || attached.TaskSource != "manual" || attached.TaskSourceSummary != "item 3 of the authorized asset list" {
		t.Fatalf("attached provenance = %+v", attached)
	}
	if _, err := assets.AttachAssetsToTask("missing-task-id", []string{assetID}, "missing"); !errors.Is(err, ErrTaskAssetTaskNotFound) {
		t.Fatalf("missing task attach error = %v", err)
	}
	if _, err := assets.AttachAssetsToTask(taskID, []string{"missing-asset-id"}, "missing"); !errors.Is(err, ErrTaskAssetAssetNotFound) {
		t.Fatalf("missing asset attach error = %v", err)
	}

	intentID := insertTestExplorationNode(t, store, explorationID, "intent", "open")
	insertTestAnchor(t, store, intentID, assetID)
	detached, err := assets.DetachAssetFromTask(taskID, assetID)
	if err != nil || !detached {
		t.Fatalf("detach = %v, %v", detached, err)
	}
	if taskAssets, err = assets.QueryByTask(taskID, "", 20, 0); err != nil || len(taskAssets) != 2 {
		t.Fatalf("detached task assets = %+v, %v", taskAssets, err)
	}
	var global, anchors, links int
	_ = store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM assets WHERE id = {:id}`).Bind(dbx.Params{"id": assetID}).Row(&global)
	_ = store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM exploration_anchors WHERE node_id = {:node} AND asset_id = {:asset}`,
	).Bind(dbx.Params{"node": intentID, "asset": assetID}).Row(&anchors)
	_ = store.NonconcurrentDB().NewQuery(
		`SELECT COUNT(*) FROM task_asset_links WHERE task_id = {:task} AND asset_id = {:asset}`,
	).Bind(dbx.Params{"task": taskID, "asset": assetID}).Row(&links)
	if global != 1 || anchors != 1 || links != 0 {
		t.Fatalf("global=%d anchors=%d links=%d", global, anchors, links)
	}
}

func TestAssetTaskIntentAndContext(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()
	grandExploration := core.GenerateDefaultRandomId()
	sourceExploration := core.GenerateDefaultRandomId()
	currentExploration := core.GenerateDefaultRandomId()
	grandID := createTestTask(t, store, "grand assets", grandExploration)
	sourceID := createTestTask(t, store, "source assets", sourceExploration)
	currentID := createTestTask(t, store, "current assets", currentExploration)
	for _, relation := range [][2]string{{currentID, sourceID}, {sourceID, grandID}} {
		if _, err := store.NonconcurrentDB().Insert("task_relations", dbx.Params{
			"id":             core.GenerateDefaultRandomId(),
			"task_id":        relation[0],
			"source_task_id": relation[1],
			"created":        pbNow(),
		}).Execute(); err != nil {
			t.Fatal(err)
		}
	}
	sourceTested, _ := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "context-tested.example", TaskID: sourceID})
	sourceUntested, _ := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "context-untested.example", TaskID: sourceID})
	sourceAnchoredOnly, _ := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "context-anchor-only.example", TaskID: sourceID})
	grandAsset, _ := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: "context-grand.example", TaskID: grandID})
	if sourceTested == "" || sourceUntested == "" || sourceAnchoredOnly == "" || grandAsset == "" {
		t.Fatal("failed to create test assets")
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: sourceID, Kind: "root_domain", Domain: "context-tested.example", Source: "agent", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: sourceID, Kind: "root_domain", Domain: "context-untested.example", Source: "agent", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: grandID, Kind: "root_domain", Domain: "context-grand.example", Source: "agent", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	testedNode := insertTestExplorationNode(t, store, sourceExploration, "fact", "done")
	insertTestAnchor(t, store, testedNode, sourceTested)
	anchoredNode := insertTestExplorationNode(t, store, sourceExploration, "fact", "done")
	insertTestAnchor(t, store, anchoredNode, sourceAnchoredOnly)
	grandNode := insertTestExplorationNode(t, store, grandExploration, "fact", "done")
	insertTestAnchor(t, store, grandNode, grandAsset)

	scopes, err := assets.ListTaskScopeWithSources(currentID)
	if err != nil || len(scopes) != 2 || scopes[0].TaskID != sourceID || scopes[1].TaskID != sourceID {
		t.Fatalf("ListTaskScopeWithSources = %+v, %v", scopes, err)
	}
	coverage, err := assets.TaskCoverageWithSources(currentID)
	if err != nil || coverage.Denominator != 3 || coverage.Tested != 2 {
		t.Fatalf("TaskCoverageWithSources = %+v, %v", coverage, err)
	}
	untested, total, err := assets.ListUntestedAssetsWithSources(currentID, "", 10, 0)
	if err != nil || total != 1 || len(untested) != 1 || untested[0].ID != sourceUntested {
		t.Fatalf("ListUntestedAssetsWithSources = total:%d assets:%+v err:%v", total, untested, err)
	}
	hosts, err := assets.HostsByTaskWithSources(currentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"context-tested.example", "context-untested.example", "context-anchor-only.example"} {
		if !slices.Contains(hosts, host) {
			t.Fatalf("HostsByTaskWithSources missing %s: %v", host, hosts)
		}
	}
	if slices.Contains(hosts, "context-grand.example") {
		t.Fatalf("indirect source leaked into hosts: %v", hosts)
	}

	intentNode := insertTestExplorationNode(t, store, sourceExploration, "intent", "done")
	insertTestAnchor(t, store, intentNode, sourceTested)
	if err := assets.SetTaskAssetSource(sourceID, sourceTested, "agent", "registered by a worker through insert_assets", &intentNode); err != nil {
		t.Fatal(err)
	}
	intentAssets, err := assets.IntentAssets(currentID)
	if err != nil || len(intentAssets) != 1 {
		t.Fatalf("IntentAssets = %+v, %v", intentAssets, err)
	}
	got := intentAssets[0]
	if got.IntentID != intentNode || got.AssetID != sourceTested || got.SourceTaskID != sourceID || !got.Inherited {
		t.Fatalf("intent asset = %+v", got)
	}
	if got.Source != "agent" || got.SourceSummary == "" || got.SourceNodeID == nil || *got.SourceNodeID != intentNode {
		t.Fatalf("intent provenance = %+v", got)
	}
}
