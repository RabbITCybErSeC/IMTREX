//go:build !race

package db

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
)

const scaleAssetCount = 50000

func TestAssetDSLScale50k(t *testing.T) {
	store := OpenTest(t)
	assets := store.Assets()

	rawDB := store.NonconcurrentDB().Unwrap().(*dbx.DB).DB()
	tx, err := rawDB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	statement, err := tx.Prepare(`
INSERT INTO assets (
  id, type, domain, root_domain, ip, c_segment, port, status_code, content_length,
  page_title, technologies, bound_domains, extra, ip_family, net_start, net_end,
  last_seen, created, updated, icp, service_name, url, method, app_name, bundle_id,
  record_type, company_id, company_source, task_ids
) VALUES (
  ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)`)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	now := pbNow()
	insert := func(index int) error {
		id := fmt.Sprintf("%015d", index+1)
		assetType := "subdomain"
		rootDomain := "scope.test"
		if index%2 == 1 {
			rootDomain = "other.test"
		}
		domain := fmt.Sprintf("asset-%05d.%s", index, rootDomain)
		ipValue, cSegment := "", ""
		ipFamily, netStart, netEnd := ipFamilyNone, "", ""
		switch index % 10 {
		case 0:
			assetType = "ip"
			octet3 := (index / 256) % 256
			octet4 := (index % 256) + 1
			ipValue = fmt.Sprintf("10.%d.%d.1", octet3, octet4)
			cSegment = fmt.Sprintf("10.%d.%d.0/24", octet3, octet4)
			domain = ""
			rootDomain = ""
			ipFamily, netStart, netEnd = assetNetworkBounds(ipValue, "")
		case 1, 2:
			assetType = "service"
		case 3:
			assetType = "endpoint"
		}
		port := -1
		if assetType == "service" {
			port = 443
			if index%2 == 1 {
				port = 80
			}
		}
		statusCode := -1
		if index%3 == 0 {
			statusCode = 200
		}
		technologies := `["nginx"]`
		if index%3 == 0 {
			technologies = `["nginx","react"]`
		}
		urlValue := ""
		method := ""
		if assetType == "service" {
			urlValue = fmt.Sprintf("https://%s/path-%d", domain, index)
		}
		if assetType == "endpoint" {
			urlValue = fmt.Sprintf("https://%s/endpoint-%d", domain, index)
			method = "GET"
		}
		pageTitle := fmt.Sprintf("asset-%05d portal", index)
		lastSeen := fmt.Sprintf("2026-01-01 00:%02d:%02d.000Z", (index/60)%60, index%60)
		_, execErr := statement.Exec(
			id, assetType, domain, rootDomain, ipValue, cSegment, port, statusCode, -1,
			pageTitle, technologies, `[]`, `{}`, ipFamily, netStart, netEnd,
			lastSeen, now, now, "", "HTTPS", urlValue, method, "", "",
			"", "", "scope", `[]`,
		)
		return execErr
	}
	for index := 0; index < scaleAssetCount; index++ {
		if err := insert(index); err != nil {
			statement.Close()
			tx.Rollback()
			t.Fatalf("insert asset %d: %v", index, err)
		}
	}
	statement.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	taskID := "benchmark-task1"
	explorationID := "benchmark-expl1"
	if _, err := store.NonconcurrentDB().Insert("tasks", dbx.Params{
		"id":             taskID,
		"name":           "benchmark task",
		"exploration_id": explorationID,
		"created":        now,
		"updated":        now,
	}).Execute(); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{
		TaskID: taskID,
		Kind:   "root_domain",
		Domain: "scope.test",
		Source: "agent",
	}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{
		TaskID: taskID,
		Kind:   "cidr",
		Net:    "10.0.0.0/16",
		Source: "agent",
	}); err != nil {
		t.Fatal(err)
	}

	queryCases := []struct {
		name string
		run  func() ([]*Asset, error)
	}{
		{"dsl-domain", func() ([]*Asset, error) {
			return assets.QueryDSL("domain=asset-00042", "", "", 50, 0)
		}},
		{"dsl-technologies-status", func() ([]*Asset, error) {
			return assets.QueryDSL("technology==react AND status_code==200", "", "", 50, 0)
		}},
		{"dsl-port-technology", func() ([]*Asset, error) {
			return assets.QueryDSL("port==443 AND technology=nginx", "", "", 50, 0)
		}},
		{"dsl-bare-text", func() ([]*Asset, error) {
			return assets.QueryDSL("portal", "", "", 50, 0)
		}},
		{"dsl-domain-status", func() ([]*Asset, error) {
			return assets.QueryDSL("domain=asset- AND status_code==200", "", "", 50, 0)
		}},
		{"dsl-scope-domain", func() ([]*Asset, error) {
			return assets.QueryDSLInScope("domain=asset-", "", taskID, 50, 0)
		}},
		{"dsl-scope-technologies", func() ([]*Asset, error) {
			return assets.QueryDSLInScope("port==443 AND technology=nginx", "", taskID, 50, 0)
		}},
		{"dsl-scope-bare", func() ([]*Asset, error) {
			return assets.QueryDSLInScope("portal", "service", taskID, 50, 0)
		}},
	}
	for _, queryCase := range queryCases {
		if _, err := queryCase.run(); err != nil {
			t.Fatalf("warmup %s: %v", queryCase.name, err)
		}
	}
	const samplesPerQuery = 5
	durations := make([]time.Duration, 0, len(queryCases)*samplesPerQuery)
	for sample := 0; sample < samplesPerQuery; sample++ {
		for _, queryCase := range queryCases {
			start := time.Now()
			found, err := queryCase.run()
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("%s: %v", queryCase.name, err)
			}
			if len(found) > 50 {
				t.Fatalf("%s returned %d rows, want <= 50", queryCase.name, len(found))
			}
			durations = append(durations, elapsed)
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95Index := (len(durations)*95+99)/100 - 1
	if p95Index < 0 {
		p95Index = 0
	}
	p95 := durations[p95Index]
	t.Logf("50k AssetDSL p95=%s max=%s samples=%d", p95, durations[len(durations)-1], len(durations))
	if p95 >= 250*time.Millisecond {
		t.Fatalf("50k AssetDSL p95 = %s, want < 250ms", p95)
	}
}
