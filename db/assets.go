package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const assetSelectColumns = `a.id, a.type, COALESCE(a.company_source, ''), COALESCE(a.company_id, ''), COALESCE(a.task_ids, '[]'),
COALESCE(a.domain, ''), COALESCE(a.root_domain, ''), COALESCE(a.ip, ''), COALESCE(a.c_segment, ''),
COALESCE(a.port, -1), COALESCE(a.icp, ''), COALESCE(a.bound_domains, '[]'), COALESCE(a.open_ports, '[]'),
COALESCE(a.record_type, ''), COALESCE(a.record_value, '[]'), COALESCE(a.bundle_id, ''), COALESCE(a.app_name, ''),
COALESCE(a.category, ''), COALESCE(a.app_description, ''), COALESCE(a.app_icp, ''),
COALESCE(a.url, ''), COALESCE(a.service_type, ''), COALESCE(a.service_name, ''),
COALESCE(a.favicon_mmh3, ''), COALESCE(a.status_code, -1), COALESCE(a.content_length, -1),
COALESCE(a.page_title, ''), COALESCE(a.technologies, '[]'), COALESCE(a.auth, '[]'),
COALESCE(a.method, ''), COALESCE(a.params, '[]'), COALESCE(a.extra, '{}'), COALESCE(a.last_seen, '')`

func (store *Store) Assets() *AssetStore {
	return &AssetStore{store: store, company: store.Companies()}
}

func (assets *AssetStore) Companies() *CompanyStore {
	return assets.company
}

func (assets *AssetStore) withScopeMutation(action func(*AssetStore) error) error {
	if assets.txApp != nil {
		return action(assets)
	}
	assets.store.scopeMutationMutex.Lock()
	defer assets.store.scopeMutationMutex.Unlock()
	return assets.store.RunInTransaction(func(txApp core.App) error {
		return action(&AssetStore{store: assets.store, company: assets.company, txApp: txApp})
	})
}

func (assets *AssetStore) builder() dbx.Builder {
	if assets.txApp != nil {
		return assets.txApp.NonconcurrentDB()
	}
	return assets.store.NonconcurrentDB()
}

func emptyAssetParams(assetType, id string, now string) dbx.Params {
	return dbx.Params{
		"id":              id,
		"type":            assetType,
		"company_source":  "scope",
		"company_id":      "",
		"task_ids":        "[]",
		"domain":          "",
		"root_domain":     "",
		"ip":              "",
		"c_segment":       "",
		"port":            -1,
		"icp":             "",
		"bound_domains":   "[]",
		"open_ports":      "[]",
		"record_type":     "",
		"record_value":    "[]",
		"bundle_id":       "",
		"app_name":        "",
		"category":        "",
		"app_description": "",
		"app_icp":         "",
		"url":             "",
		"service_type":    "",
		"service_name":    "",
		"favicon_mmh3":    "",
		"status_code":     -1,
		"content_length":  -1,
		"page_title":      "",
		"technologies":    "[]",
		"auth":            "[]",
		"method":          "",
		"params":          "[]",
		"extra":           "{}",
		"ip_family":       ipFamilyNone,
		"net_start":       "",
		"net_end":         "",
		"created":         now,
		"last_seen":       now,
		"updated":         now,
	}
}

func (assets *AssetStore) loadAssetByWhere(where string, params dbx.Params) (*Asset, error) {
	query := assets.builder().NewQuery(
		`SELECT ` + assetSelectColumns + ` FROM assets a WHERE ` + where + ` LIMIT 1`,
	).Bind(params)
	rows, err := query.Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rowsErr := rows.Err(); rowsErr != nil {
			return nil, rowsErr
		}
		return nil, nil
	}
	asset, err := scanAsset(rows)
	if err != nil {
		return nil, err
	}
	return asset, nil
}

func (assets *AssetStore) insertAsset(values dbx.Params) error {
	_, err := assets.builder().Insert("assets", values).Execute()
	return err
}

func (assets *AssetStore) updateAsset(id string, values dbx.Params) error {
	_, err := assets.builder().Update("assets", values, dbx.HashExp{"id": id}).Execute()
	return err
}

func (assets *AssetStore) UpsertRootDomain(req UpsertRootDomainReq) (id string, err error) {
	domain := DomainKey(req.Domain)
	if domain == "" {
		return "", fmt.Errorf("domain is required")
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		companyID, resolveErr := resolveCompanyWithICP(scoped.builder(), domain, "", req.ICP)
		if resolveErr != nil {
			return resolveErr
		}
		existing, findErr := scoped.loadAssetByWhere(
			`a.type = 'root_domain' AND a.domain = {:domain}`,
			dbx.Params{"domain": domain},
		)
		if findErr != nil {
			return findErr
		}
		now := pbNow()
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			company, source := mergeCompanyAssignment(existing, companyID)
			icp := existing.ICP
			if req.ICP != "" {
				icp = req.ICP
			}
			values := dbx.Params{
				"icp":            icp,
				"company_id":     company,
				"company_source": source,
				"task_ids":       encodedTasks,
				"last_seen":      now,
				"updated":        now,
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
			}
			return nil
		}
		id = core.GenerateDefaultRandomId()
		taskIDs := mergeTaskIDs(nil, req.TaskID)
		encodedTasks, encodeErr := encodeJSON(taskIDs)
		if encodeErr != nil {
			return encodeErr
		}
		params := emptyAssetParams("root_domain", id, now)
		params["domain"] = domain
		params["root_domain"] = domain
		params["icp"] = req.ICP
		params["task_ids"] = encodedTasks
		params["company_id"], params["company_source"] = mergeCompanyAssignment(nil, companyID)
		if insertErr := scoped.insertAsset(params); insertErr != nil {
			return insertErr
		}
		if req.TaskID != "" {
			return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
		}
		return nil
	})
	return id, err
}

func ValidateAssetIP(value string) error {
	if value == "" {
		return nil
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return nil
	}
	return fmt.Errorf(
		"%w: ip must be an IPv4/IPv6 address, got %q. If this is a host name, use type=subdomain and fill in the domain field instead; "+
			"if you really mean to register an address, resolve the A/AAAA record first and put the resolved address in ip",
		ErrAssetIPInvalid, value,
	)
}

func (assets *AssetStore) UpsertIP(req UpsertIPReq) (id string, err error) {
	if req.IP == "" {
		return "", fmt.Errorf("ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return "", err
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		companyID, resolveErr := resolveCompanyWithICP(scoped.builder(), "", req.IP, "")
		if resolveErr != nil {
			return resolveErr
		}
		existing, findErr := scoped.loadAssetByWhere(
			`a.type = 'ip' AND a.ip = {:ip}`,
			dbx.Params{"ip": req.IP},
		)
		if findErr != nil {
			return findErr
		}
		computedSegment := calcCSegment(req.IP)
		family, start, end := assetNetworkBounds(req.IP, "")
		now := pbNow()
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			boundDomains := mergeUniqueStrings(existing.BoundDomains, req.BoundDomains)
			encodedDomains, encodeErr := encodeJSON(boundDomains)
			if encodeErr != nil {
				return encodeErr
			}
			openPorts := mergeOpenPorts(existing.OpenPorts, req.OpenPorts)
			encodedPorts, encodeErr := encodeJSON(openPorts)
			if encodeErr != nil {
				return encodeErr
			}
			company, source := mergeCompanyAssignment(existing, companyID)
			segment := existing.CSegment
			if segment == "" && computedSegment != "" {
				segment = computedSegment
			}
			values := dbx.Params{
				"bound_domains":  encodedDomains,
				"open_ports":     encodedPorts,
				"c_segment":      segment,
				"company_id":     company,
				"company_source": source,
				"task_ids":       encodedTasks,
				"last_seen":      now,
				"updated":        now,
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
			}
			return nil
		}
		id = core.GenerateDefaultRandomId()
		taskIDs := mergeTaskIDs(nil, req.TaskID)
		encodedTasks, encodeErr := encodeJSON(taskIDs)
		if encodeErr != nil {
			return encodeErr
		}
		encodedDomains, encodeErr := encodeJSON(mergeUniqueStrings(nil, req.BoundDomains))
		if encodeErr != nil {
			return encodeErr
		}
		encodedPorts, encodeErr := encodeJSON(mergeOpenPorts(nil, req.OpenPorts))
		if encodeErr != nil {
			return encodeErr
		}
		params := emptyAssetParams("ip", id, now)
		params["ip"] = req.IP
		params["c_segment"] = computedSegment
		params["bound_domains"] = encodedDomains
		params["open_ports"] = encodedPorts
		params["task_ids"] = encodedTasks
		params["ip_family"] = family
		params["net_start"] = start
		params["net_end"] = end
		params["company_id"], params["company_source"] = mergeCompanyAssignment(nil, companyID)
		if insertErr := scoped.insertAsset(params); insertErr != nil {
			return insertErr
		}
		if req.TaskID != "" {
			return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
		}
		return nil
	})
	return id, err
}

func (assets *AssetStore) AppendIPPort(ipStr string, port int, serviceName string) error {
	if ipStr == "" || port == 0 {
		return nil
	}
	return assets.withScopeMutation(func(scoped *AssetStore) error {
		existing, err := scoped.loadAssetByWhere(
			`a.type = 'ip' AND a.ip = {:ip}`,
			dbx.Params{"ip": ipStr},
		)
		if err != nil || existing == nil {
			return err
		}
		openPorts := mergeOpenPorts(existing.OpenPorts, []PortService{{Port: port, Service: serviceName}})
		encodedPorts, err := encodeJSON(openPorts)
		if err != nil {
			return err
		}
		now := pbNow()
		return scoped.updateAsset(existing.ID, dbx.Params{
			"open_ports": encodedPorts,
			"last_seen":  now,
			"updated":    now,
		})
	})
}

func (assets *AssetStore) AppendIPBoundDomain(ipStr, domain string) error {
	if ipStr == "" || domain == "" {
		return nil
	}
	return assets.withScopeMutation(func(scoped *AssetStore) error {
		existing, err := scoped.loadAssetByWhere(
			`a.type = 'ip' AND a.ip = {:ip}`,
			dbx.Params{"ip": ipStr},
		)
		if err != nil || existing == nil {
			return err
		}
		boundDomains := mergeUniqueStrings(existing.BoundDomains, []string{domain})
		encodedDomains, err := encodeJSON(boundDomains)
		if err != nil {
			return err
		}
		now := pbNow()
		return scoped.updateAsset(existing.ID, dbx.Params{
			"bound_domains": encodedDomains,
			"last_seen":     now,
			"updated":       now,
		})
	})
}

func (assets *AssetStore) UpsertSubdomain(req UpsertSubdomainReq) (id string, err error) {
	domain := DomainKey(req.Domain)
	if domain == "" {
		return "", fmt.Errorf("domain is required")
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		rootDomain, _ := RootDomain(domain)
		if rootDomain == "" {
			rootDomain = domain
		}
		companyID, resolveErr := resolveCompanyWithICP(scoped.builder(), rootDomain, "", req.ICP)
		if resolveErr != nil {
			return resolveErr
		}
		if _, rootErr := scoped.UpsertRootDomain(UpsertRootDomainReq{
			Domain: rootDomain,
			TaskID: req.TaskID,
		}); rootErr != nil {
			return rootErr
		}
		ipStr := ""
		if req.RecordType == "A" || req.RecordType == "AAAA" {
			for _, recordValue := range req.RecordValue {
				for _, part := range strings.Split(recordValue, ",") {
					candidate := strings.TrimSpace(part)
					if candidate == "" {
						continue
					}
					if _, parseErr := netip.ParseAddr(candidate); parseErr != nil {
						continue
					}
					if ipStr == "" {
						ipStr = candidate
					}
					if _, ipErr := scoped.UpsertIP(UpsertIPReq{
						IP:           candidate,
						BoundDomains: []string{domain},
						TaskID:       req.TaskID,
					}); ipErr != nil {
						return ipErr
					}
				}
			}
		}
		computedSegment := calcCSegment(ipStr)
		if companyID == nil && ipStr != "" {
			resolved, resolveErr := resolveCompanyWithICP(scoped.builder(), "", ipStr, "")
			if resolveErr != nil {
				return resolveErr
			}
			companyID = resolved
		}
		existing, findErr := scoped.loadAssetByWhere(
			`a.type = 'subdomain' AND a.domain = {:domain} AND COALESCE(a.record_type, '') = {:recordType}`,
			dbx.Params{"domain": domain, "recordType": req.RecordType},
		)
		if findErr != nil {
			return findErr
		}
		now := pbNow()
		family, start, end := assetNetworkBounds(ipStr, domain)
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			recordValues := mergeUniqueStrings(existing.RecordValue, req.RecordValue)
			encodedRecordValues, encodeErr := encodeJSON(recordValues)
			if encodeErr != nil {
				return encodeErr
			}
			company, source := mergeCompanyAssignment(existing, companyID)
			ip := existing.IP
			if ipStr != "" {
				ip = ipStr
			}
			segment := existing.CSegment
			if computedSegment != "" {
				segment = computedSegment
			}
			icp := existing.ICP
			if req.ICP != "" {
				icp = req.ICP
			}
			values := dbx.Params{
				"ip":             ip,
				"c_segment":      segment,
				"icp":            icp,
				"record_value":   encodedRecordValues,
				"company_id":     company,
				"company_source": source,
				"task_ids":       encodedTasks,
				"last_seen":      now,
				"updated":        now,
			}
			if ipStr != "" {
				values["ip_family"] = family
				values["net_start"] = start
				values["net_end"] = end
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
			}
			return nil
		}
		id = core.GenerateDefaultRandomId()
		taskIDs := mergeTaskIDs(nil, req.TaskID)
		encodedTasks, encodeErr := encodeJSON(taskIDs)
		if encodeErr != nil {
			return encodeErr
		}
		encodedRecordValues, encodeErr := encodeJSON(mergeUniqueStrings(nil, req.RecordValue))
		if encodeErr != nil {
			return encodeErr
		}
		params := emptyAssetParams("subdomain", id, now)
		params["domain"] = domain
		params["root_domain"] = rootDomain
		params["record_type"] = req.RecordType
		params["record_value"] = encodedRecordValues
		params["ip"] = ipStr
		params["c_segment"] = computedSegment
		params["icp"] = req.ICP
		params["task_ids"] = encodedTasks
		params["ip_family"] = family
		params["net_start"] = start
		params["net_end"] = end
		params["company_id"], params["company_source"] = mergeCompanyAssignment(nil, companyID)
		if insertErr := scoped.insertAsset(params); insertErr != nil {
			return insertErr
		}
		if req.TaskID != "" {
			return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
		}
		return nil
	})
	return id, err
}

func (assets *AssetStore) UpsertApp(req UpsertAppReq) (id string, err error) {
	if req.Name == "" {
		return "", fmt.Errorf("app name is required")
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		var resolvedCompany *string
		var resolveErr error
		if req.CompanyID == nil {
			resolvedCompany, resolveErr = resolveCompanyWithICP(scoped.builder(), "", "", req.ICP)
			if resolveErr != nil {
				return resolveErr
			}
		}
		var existing *Asset
		var findErr error
		if req.BundleID != "" {
			existing, findErr = scoped.loadAssetByWhere(
				`a.type = 'app' AND a.bundle_id = {:bundle}`,
				dbx.Params{"bundle": req.BundleID},
			)
		} else {
			existing, findErr = scoped.loadAssetByWhere(
				`a.type = 'app' AND a.bundle_id = '' AND a.app_name = {:name}`,
				dbx.Params{"name": req.Name},
			)
		}
		if findErr != nil {
			return findErr
		}
		now := pbNow()
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			category := existing.Category
			if req.Category != "" {
				category = req.Category
			}
			description := existing.AppDescription
			if req.Description != "" {
				description = req.Description
			}
			icp := existing.AppICP
			if req.ICP != "" {
				icp = req.ICP
			}
			appName := existing.AppName
			if req.BundleID != "" && req.Name != "" {
				appName = req.Name
			}
			company, source := mergeAppCompanyAssignment(existing, resolvedCompany, req.CompanyID)
			values := dbx.Params{
				"app_name":        appName,
				"category":        category,
				"app_description": description,
				"app_icp":         icp,
				"company_id":      company,
				"company_source":  source,
				"task_ids":        encodedTasks,
				"last_seen":       now,
				"updated":         now,
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
			}
			return nil
		}
		id = core.GenerateDefaultRandomId()
		taskIDs := mergeTaskIDs(nil, req.TaskID)
		encodedTasks, encodeErr := encodeJSON(taskIDs)
		if encodeErr != nil {
			return encodeErr
		}
		params := emptyAssetParams("app", id, now)
		params["bundle_id"] = req.BundleID
		params["app_name"] = req.Name
		params["category"] = req.Category
		params["app_description"] = req.Description
		params["app_icp"] = req.ICP
		params["task_ids"] = encodedTasks
		params["company_id"], params["company_source"] = mergeAppCompanyAssignment(nil, resolvedCompany, req.CompanyID)
		if insertErr := scoped.insertAsset(params); insertErr != nil {
			return insertErr
		}
		if req.TaskID != "" {
			return syncTaskAssetLinks(scoped.txApp, id, taskIDs)
		}
		return nil
	})
	return id, err
}

func (assets *AssetStore) UpsertHTTPService(req UpsertHTTPServiceReq) (id string, err error) {
	if req.URL == "" {
		return "", fmt.Errorf("url is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return "", err
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		normalized := normalizeURL(req.URL)
		domain, port, serviceName := parseURL(normalized)
		rootDomain, _ := RootDomain(domain)
		if rootDomain == "" {
			rootDomain = domain
		}
		companyID, resolveErr := resolveCompanyWithICP(scoped.builder(), rootDomain, req.IP, "")
		if resolveErr != nil {
			return resolveErr
		}
		existing, findErr := scoped.loadAssetByWhere(
			`a.type = 'service' AND a.service_type = 'http' AND a.url = {:url}`,
			dbx.Params{"url": normalized},
		)
		if findErr != nil {
			return findErr
		}
		computedSegment := calcCSegment(req.IP)
		family, start, end := assetNetworkBounds(req.IP, domain)
		now := pbNow()
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			technologies := mergeUniqueStrings(existing.Technologies, req.Technologies)
			encodedTechnologies, encodeErr := encodeJSON(technologies)
			if encodeErr != nil {
				return encodeErr
			}
			auth := mergeAuthEntries(existing.Auth, req.Auth)
			encodedAuth, encodeErr := encodeJSON(auth)
			if encodeErr != nil {
				return encodeErr
			}
			statusCode := sentinelInt(existing.StatusCode)
			if req.StatusCode != nil {
				statusCode = *req.StatusCode
			}
			contentLength := sentinelInt64(existing.ContentLength)
			if req.ContentLength != nil {
				contentLength = *req.ContentLength
			}
			pageTitle := existing.PageTitle
			if req.PageTitle != "" {
				pageTitle = req.PageTitle
			}
			favicon := existing.FaviconMMH3
			if req.FaviconMMH3 != "" {
				favicon = req.FaviconMMH3
			}
			ip := existing.IP
			if req.IP != "" {
				ip = req.IP
			}
			segment := existing.CSegment
			if computedSegment != "" {
				segment = computedSegment
			}
			company, source := mergeCompanyAssignment(existing, companyID)
			values := dbx.Params{
				"status_code":    statusCode,
				"content_length": contentLength,
				"page_title":     pageTitle,
				"favicon_mmh3":   favicon,
				"ip":             ip,
				"c_segment":      segment,
				"technologies":   encodedTechnologies,
				"auth":           encodedAuth,
				"task_ids":       encodedTasks,
				"company_id":     company,
				"company_source": source,
				"last_seen":      now,
				"updated":        now,
			}
			if family != ipFamilyNone {
				values["ip_family"] = family
				values["net_start"] = start
				values["net_end"] = end
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				if syncErr := syncTaskAssetLinks(scoped.txApp, id, taskIDs); syncErr != nil {
					return syncErr
				}
			}
		} else {
			id = core.GenerateDefaultRandomId()
			taskIDs := mergeTaskIDs(nil, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			encodedTechnologies, encodeErr := encodeJSON(mergeUniqueStrings(nil, req.Technologies))
			if encodeErr != nil {
				return encodeErr
			}
			encodedAuth, encodeErr := encodeJSON(mergeAuthEntries(nil, req.Auth))
			if encodeErr != nil {
				return encodeErr
			}
			params := emptyAssetParams("service", id, now)
			params["url"] = normalized
			params["service_type"] = "http"
			params["service_name"] = serviceName
			params["domain"] = domain
			params["ip"] = req.IP
			params["root_domain"] = rootDomain
			params["c_segment"] = computedSegment
			params["favicon_mmh3"] = req.FaviconMMH3
			params["technologies"] = encodedTechnologies
			params["status_code"] = sentinelInt(req.StatusCode)
			params["content_length"] = sentinelInt64(req.ContentLength)
			params["page_title"] = req.PageTitle
			params["auth"] = encodedAuth
			params["task_ids"] = encodedTasks
			if port > 0 {
				params["port"] = port
			}
			params["ip_family"] = family
			params["net_start"] = start
			params["net_end"] = end
			params["company_id"], params["company_source"] = mergeCompanyAssignment(nil, companyID)
			if insertErr := scoped.insertAsset(params); insertErr != nil {
				return insertErr
			}
			if req.TaskID != "" {
				if syncErr := syncTaskAssetLinks(scoped.txApp, id, taskIDs); syncErr != nil {
					return syncErr
				}
			}
		}
		if err := scoped.linkHostAssets(domain, rootDomain, req.TaskID); err != nil {
			return err
		}
		if req.IP != "" {
			boundDomains := []string(nil)
			if domain != "" {
				boundDomains = []string{domain}
			}
			openPorts := []PortService(nil)
			if port > 0 {
				openPorts = []PortService{{Port: port, Service: serviceName}}
			}
			if _, ipErr := scoped.UpsertIP(UpsertIPReq{
				IP:           req.IP,
				BoundDomains: boundDomains,
				OpenPorts:    openPorts,
				TaskID:       req.TaskID,
			}); ipErr != nil {
				return ipErr
			}
		}
		return nil
	})
	return id, err
}

func (assets *AssetStore) UpsertOtherService(req UpsertOtherServiceReq) (id string, err error) {
	if req.Domain == "" && req.IP == "" {
		return "", fmt.Errorf("domain or ip is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return "", err
	}
	if req.Port == 0 {
		return "", fmt.Errorf("port is required")
	}
	if req.ServiceName == "" {
		return "", fmt.Errorf("service_name is required")
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		serviceName := strings.ToLower(strings.TrimSpace(req.ServiceName))
		domain := DomainKey(req.Domain)
		var rootDomain string
		if domain != "" {
			rootDomain, _ = RootDomain(domain)
			if rootDomain == "" {
				rootDomain = domain
			}
		}
		companyID, resolveErr := resolveCompanyWithICP(scoped.builder(), rootDomain, req.IP, "")
		if resolveErr != nil {
			return resolveErr
		}
		existing, findErr := scoped.loadAssetByWhere(
			`a.type = 'service' AND a.service_type = 'other' AND a.domain = {:domain} AND a.ip = {:ip} AND a.port = {:port} AND a.service_name = {:service}`,
			dbx.Params{"domain": domain, "ip": req.IP, "port": req.Port, "service": serviceName},
		)
		if findErr != nil {
			return findErr
		}
		computedSegment := calcCSegment(req.IP)
		family, start, end := assetNetworkBounds(req.IP, domain)
		now := pbNow()
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			auth := mergeAuthEntries(existing.Auth, req.Auth)
			encodedAuth, encodeErr := encodeJSON(auth)
			if encodeErr != nil {
				return encodeErr
			}
			segment := existing.CSegment
			if computedSegment != "" {
				segment = computedSegment
			}
			company, source := mergeCompanyAssignment(existing, companyID)
			values := dbx.Params{
				"c_segment":      segment,
				"auth":           encodedAuth,
				"task_ids":       encodedTasks,
				"company_id":     company,
				"company_source": source,
				"last_seen":      now,
				"updated":        now,
			}
			if family != ipFamilyNone {
				values["ip_family"] = family
				values["net_start"] = start
				values["net_end"] = end
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				if syncErr := syncTaskAssetLinks(scoped.txApp, id, taskIDs); syncErr != nil {
					return syncErr
				}
			}
		} else {
			id = core.GenerateDefaultRandomId()
			taskIDs := mergeTaskIDs(nil, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			encodedAuth, encodeErr := encodeJSON(mergeAuthEntries(nil, req.Auth))
			if encodeErr != nil {
				return encodeErr
			}
			params := emptyAssetParams("service", id, now)
			params["service_type"] = "other"
			params["service_name"] = serviceName
			params["domain"] = domain
			params["ip"] = req.IP
			params["port"] = req.Port
			params["root_domain"] = rootDomain
			params["c_segment"] = computedSegment
			params["auth"] = encodedAuth
			params["task_ids"] = encodedTasks
			params["ip_family"] = family
			params["net_start"] = start
			params["net_end"] = end
			params["company_id"], params["company_source"] = mergeCompanyAssignment(nil, companyID)
			if insertErr := scoped.insertAsset(params); insertErr != nil {
				return insertErr
			}
			if req.TaskID != "" {
				if syncErr := syncTaskAssetLinks(scoped.txApp, id, taskIDs); syncErr != nil {
					return syncErr
				}
			}
		}
		if req.IP != "" && req.Port > 0 {
			boundDomains := []string(nil)
			if domain != "" {
				boundDomains = []string{domain}
			}
			if _, ipErr := scoped.UpsertIP(UpsertIPReq{
				IP:           req.IP,
				BoundDomains: boundDomains,
				OpenPorts:    []PortService{{Port: req.Port, Service: serviceName}},
				TaskID:       req.TaskID,
			}); ipErr != nil {
				return ipErr
			}
		}
		return scoped.linkHostAssets(domain, rootDomain, req.TaskID)
	})
	return id, err
}

func (assets *AssetStore) linkHostAssets(domain, rootDomain, taskID string) error {
	if rootDomain != "" {
		if _, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: rootDomain, TaskID: taskID}); err != nil {
			return err
		}
	}
	if domain != "" && domain != rootDomain {
		if _, err := netip.ParseAddr(domain); err != nil {
			if _, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: domain, TaskID: taskID}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (assets *AssetStore) UpsertEndpoint(req UpsertEndpointReq) (id string, err error) {
	if req.URL == "" {
		return "", fmt.Errorf("url is required")
	}
	if req.Method == "" {
		return "", fmt.Errorf("method is required")
	}
	if err := ValidateAssetIP(req.IP); err != nil {
		return "", err
	}
	err = assets.withScopeMutation(func(scoped *AssetStore) error {
		method := strings.ToUpper(req.Method)
		normalized := normalizeURL(req.URL)
		domain, port, _ := parseURL(normalized)
		rootDomain, _ := RootDomain(domain)
		if rootDomain == "" {
			rootDomain = domain
		}
		companyID, resolveErr := resolveCompanyWithICP(scoped.builder(), rootDomain, req.IP, "")
		if resolveErr != nil {
			return resolveErr
		}
		existing, findErr := scoped.loadAssetByWhere(
			`a.type = 'endpoint' AND a.url = {:url} AND a.method = {:method}`,
			dbx.Params{"url": normalized, "method": method},
		)
		if findErr != nil {
			return findErr
		}
		computedSegment := calcCSegment(req.IP)
		family, start, end := assetNetworkBounds(req.IP, domain)
		now := pbNow()
		if existing != nil {
			id = existing.ID
			taskIDs := mergeTaskIDs(existing.TaskIDs, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			params := mergeParamEntries(existing.Params, req.Params)
			encodedParams, encodeErr := encodeJSON(params)
			if encodeErr != nil {
				return encodeErr
			}
			ip := existing.IP
			if req.IP != "" {
				ip = req.IP
			}
			segment := existing.CSegment
			if computedSegment != "" {
				segment = computedSegment
			}
			company, source := mergeCompanyAssignment(existing, companyID)
			values := dbx.Params{
				"params":         encodedParams,
				"ip":             ip,
				"c_segment":      segment,
				"task_ids":       encodedTasks,
				"company_id":     company,
				"company_source": source,
				"last_seen":      now,
				"updated":        now,
			}
			if family != ipFamilyNone {
				values["ip_family"] = family
				values["net_start"] = start
				values["net_end"] = end
			}
			if updateErr := scoped.updateAsset(id, values); updateErr != nil {
				return updateErr
			}
			if req.TaskID != "" {
				if syncErr := syncTaskAssetLinks(scoped.txApp, id, taskIDs); syncErr != nil {
					return syncErr
				}
			}
		} else {
			id = core.GenerateDefaultRandomId()
			taskIDs := mergeTaskIDs(nil, req.TaskID)
			encodedTasks, encodeErr := encodeJSON(taskIDs)
			if encodeErr != nil {
				return encodeErr
			}
			encodedParams, encodeErr := encodeJSON(mergeParamEntries(nil, req.Params))
			if encodeErr != nil {
				return encodeErr
			}
			params := emptyAssetParams("endpoint", id, now)
			params["url"] = normalized
			params["method"] = method
			params["domain"] = domain
			params["ip"] = req.IP
			if port > 0 {
				params["port"] = port
			}
			params["root_domain"] = rootDomain
			params["params"] = encodedParams
			params["c_segment"] = computedSegment
			params["task_ids"] = encodedTasks
			params["ip_family"] = family
			params["net_start"] = start
			params["net_end"] = end
			params["company_id"], params["company_source"] = mergeCompanyAssignment(nil, companyID)
			if insertErr := scoped.insertAsset(params); insertErr != nil {
				return insertErr
			}
			if req.TaskID != "" {
				if syncErr := syncTaskAssetLinks(scoped.txApp, id, taskIDs); syncErr != nil {
					return syncErr
				}
			}
		}
		if err := scoped.linkHostAssets(domain, rootDomain, req.TaskID); err != nil {
			return err
		}
		if req.IP != "" {
			if _, ipErr := scoped.UpsertIP(UpsertIPReq{IP: req.IP, TaskID: req.TaskID}); ipErr != nil {
				return ipErr
			}
		}
		return nil
	})
	return id, err
}

func (assets *AssetStore) QueryByType(typ string, limit, offset int) ([]*Asset, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	query := assets.builder().NewQuery(
		`SELECT ` + assetSelectColumns + ` FROM assets a WHERE a.type = {:type} ORDER BY a.last_seen DESC, a.id DESC LIMIT {:limit} OFFSET {:offset}`,
	).Bind(dbx.Params{"type": typ, "limit": limit, "offset": offset})
	return queryAssets(query)
}

func (assets *AssetStore) CountByType(typ string) (int, error) {
	var count int
	err := assets.builder().NewQuery(`SELECT COUNT(*) FROM assets WHERE type = {:type}`).
		Bind(dbx.Params{"type": typ}).Row(&count)
	return count, err
}

func (assets *AssetStore) QueryByCompany(companyID, typ string, limit, offset int) ([]*Asset, error) {
	if offset < 0 {
		offset = 0
	}
	params := dbx.Params{"company": companyID}
	where := `a.company_id = {:company}`
	if typ != "" {
		params["type"] = typ
		where += ` AND a.type = {:type}`
	}
	querySQL, queryParams := addPageClause(`SELECT `+assetSelectColumns+` FROM assets a WHERE `+where+` ORDER BY a.last_seen DESC, a.id DESC`, params, limit, offset)
	return queryAssets(assets.builder().NewQuery(querySQL).Bind(queryParams))
}

func (assets *AssetStore) CountByCompany(companyID, typ string) (int, error) {
	params := dbx.Params{"company": companyID}
	where := `company_id = {:company}`
	if typ != "" {
		params["type"] = typ
		where += ` AND type = {:type}`
	}
	var count int
	err := assets.builder().NewQuery(`SELECT COUNT(*) FROM assets WHERE ` + where).Bind(params).Row(&count)
	return count, err
}

func (assets *AssetStore) QueryByTask(taskID, typ string, limit, offset int) ([]*Asset, error) {
	if offset < 0 {
		offset = 0
	}
	params := dbx.Params{"task": taskID}
	where := `EXISTS (SELECT 1 FROM json_each(a.task_ids) WHERE json_each.value = {:task})`
	if typ != "" {
		params["type"] = typ
		where += ` AND a.type = {:type}`
	}
	querySQL, queryParams := addPageClause(`SELECT `+assetSelectColumns+` FROM assets a WHERE `+where+` ORDER BY a.last_seen DESC, a.id DESC`, params, limit, offset)
	found, err := queryAssets(assets.builder().NewQuery(querySQL).Bind(queryParams))
	if err != nil {
		return nil, err
	}
	if err := assets.hydrateTaskAssetSources(taskID, found); err != nil {
		return nil, err
	}
	return found, nil
}

func (assets *AssetStore) CountByTask(taskID, typ string) (int, error) {
	params := dbx.Params{"task": taskID}
	where := `EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})`
	if typ != "" {
		params["type"] = typ
		where += ` AND type = {:type}`
	}
	var count int
	err := assets.builder().NewQuery(`SELECT COUNT(*) FROM assets WHERE ` + where).Bind(params).Row(&count)
	return count, err
}

func (assets *AssetStore) CountsByTypeForTask(taskID string) (map[string]int, error) {
	rows, err := assets.builder().NewQuery(
		`SELECT type, COUNT(*) FROM assets WHERE EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task}) GROUP BY type`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	return scanTypeCounts(rows)
}

func (assets *AssetStore) DeleteByTaskID(taskID string) (int64, error) {
	var deleted int64
	err := assets.withScopeMutation(func(scoped *AssetStore) error {
		rows, err := scoped.builder().NewQuery(`
SELECT a.id, COALESCE(a.task_ids, '[]')
FROM assets a
WHERE EXISTS (SELECT 1 FROM json_each(a.task_ids) WHERE json_each.value = {:task})`,
		).Bind(dbx.Params{"task": taskID}).Rows()
		if err != nil {
			return err
		}
		var assetIDs []string
		var assetTaskIDs [][]string
		for rows.Next() {
			var id, encoded string
			if scanErr := rows.Scan(&id, &encoded); scanErr != nil {
				rows.Close()
				return scanErr
			}
			var taskIDs []string
			_ = json.Unmarshal([]byte(encoded), &taskIDs)
			assetIDs = append(assetIDs, id)
			assetTaskIDs = append(assetTaskIDs, taskIDs)
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			return rowsErr
		}
		rows.Close()
		for index, id := range assetIDs {
			taskIDs := assetTaskIDs[index]
			if len(taskIDs) == 1 && taskIDs[0] == taskID {
				removed, deleteErr := deleteAssetByID(scoped.txApp, id)
				if deleteErr != nil {
					return deleteErr
				}
				if removed {
					deleted++
				}
				continue
			}
			remaining := make([]string, 0, len(taskIDs))
			for _, candidate := range taskIDs {
				if candidate != taskID {
					remaining = append(remaining, candidate)
				}
			}
			encoded, encodeErr := encodeJSON(remaining)
			if encodeErr != nil {
				return encodeErr
			}
			now := pbNow()
			if updateErr := scoped.updateAsset(id, dbx.Params{
				"task_ids": encoded,
				"updated":  now,
			}); updateErr != nil {
				return updateErr
			}
			if syncErr := syncTaskAssetLinks(scoped.txApp, id, remaining); syncErr != nil {
				return syncErr
			}
		}
		return nil
	})
	return deleted, err
}

func (assets *AssetStore) HostsByTask(taskID string) ([]string, error) {
	rows, err := assets.builder().NewQuery(`
SELECT COALESCE(domain, ''), COALESCE(ip, ''), COALESCE(url, '')
FROM assets
WHERE EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})`,
	).Bind(dbx.Params{"task": taskID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts := make(map[string]struct{})
	for rows.Next() {
		var domain, ipValue, rawURL string
		if scanErr := rows.Scan(&domain, &ipValue, &rawURL); scanErr != nil {
			return nil, scanErr
		}
		addHostCandidate(hosts, domain)
		addHostCandidate(hosts, ipValue)
		if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
			addHostCandidate(hosts, parsed.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(hosts))
	for host := range hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out, nil
}

func addHostCandidate(hosts map[string]struct{}, raw string) {
	host := strings.TrimSpace(strings.ToLower(raw))
	if host != "" {
		hosts[host] = struct{}{}
	}
}

func (assets *AssetStore) HostsForTaskDeletion(taskID, explorationID string) ([]string, error) {
	rows, err := assets.builder().NewQuery(`
WITH current_assets AS (
  SELECT id FROM assets WHERE EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})
  UNION
  SELECT anchor.asset_id
  FROM exploration_anchors anchor
  JOIN exploration_nodes node ON node.id = anchor.node_id
  WHERE node.exploration_id = {:exploration}
),
other_assets AS (
  SELECT DISTINCT asset.id
  FROM assets asset
  WHERE EXISTS (
    SELECT 1 FROM tasks task
    WHERE task.id != {:task}
      AND task.deleted_at = ''
      AND EXISTS (SELECT 1 FROM json_each(asset.task_ids) WHERE json_each.value = task.id)
  ) OR EXISTS (
    SELECT 1
    FROM exploration_anchors anchor
    JOIN exploration_nodes node ON node.id = anchor.node_id
    JOIN tasks task ON task.exploration_id = node.exploration_id
    WHERE anchor.asset_id = asset.id
      AND task.id != {:task}
      AND task.deleted_at = ''
  )
)
SELECT COALESCE(asset.domain, ''), COALESCE(asset.ip, ''), COALESCE(asset.url, ''), true
FROM assets asset JOIN current_assets current ON current.id = asset.id
UNION ALL
SELECT COALESCE(asset.domain, ''), COALESCE(asset.ip, ''), COALESCE(asset.url, ''), false
FROM assets asset JOIN other_assets other ON other.id = asset.id`,
	).Bind(dbx.Params{"task": taskID, "exploration": explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	candidates := make(map[string]struct{})
	protected := make(map[string]struct{})
	for rows.Next() {
		var domain, ipValue, rawURL string
		var candidate int
		if scanErr := rows.Scan(&domain, &ipValue, &rawURL, &candidate); scanErr != nil {
			return nil, scanErr
		}
		target := protected
		if candidate != 0 {
			target = candidates
		}
		addHostCandidate(target, domain)
		addHostCandidate(target, ipValue)
		if parsed, parseErr := url.Parse(rawURL); parseErr == nil {
			addHostCandidate(target, parsed.Hostname())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(candidates))
	for host := range candidates {
		if _, shared := protected[host]; !shared {
			out = append(out, host)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (assets *AssetStore) GetByIDs(ids []string) ([]*Asset, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	encoded, err := encodeJSON(ids)
	if err != nil {
		return nil, err
	}
	query := assets.builder().NewQuery(
		`SELECT ` + assetSelectColumns + ` FROM assets a WHERE a.id IN (SELECT value FROM json_each({:ids})) ORDER BY a.last_seen DESC, a.id DESC`,
	).Bind(dbx.Params{"ids": encoded})
	return queryAssets(query)
}

func (assets *AssetStore) DeleteByCompanyID(companyID string) (int64, error) {
	var deleted int64
	err := assets.withScopeMutation(func(scoped *AssetStore) error {
		rows, err := scoped.builder().NewQuery(
			`SELECT id FROM assets WHERE company_id = {:company}`,
		).Bind(dbx.Params{"company": companyID}).Rows()
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if scanErr := rows.Scan(&id); scanErr != nil {
				rows.Close()
				return scanErr
			}
			ids = append(ids, id)
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			return rowsErr
		}
		rows.Close()
		for _, id := range ids {
			removed, deleteErr := deleteAssetByID(scoped.txApp, id)
			if deleteErr != nil {
				return deleteErr
			}
			if removed {
				deleted++
			}
		}
		return nil
	})
	return deleted, err
}

func (assets *AssetStore) DeleteByHost(host string) (map[string]int64, error) {
	normalized := DomainKey(host)
	if normalized == "" {
		return nil, fmt.Errorf("host is required")
	}
	counts := map[string]int64{}
	err := assets.withScopeMutation(func(scoped *AssetStore) error {
		rows, err := scoped.builder().NewQuery(`
SELECT id, type FROM assets
WHERE domain = {:host} OR root_domain = {:host} OR ip = {:host}`,
		).Bind(dbx.Params{"host": normalized}).Rows()
		if err != nil {
			return err
		}
		type assetRecord struct {
			id       string
			typeName string
		}
		var found []assetRecord
		for rows.Next() {
			var record assetRecord
			if scanErr := rows.Scan(&record.id, &record.typeName); scanErr != nil {
				rows.Close()
				return scanErr
			}
			found = append(found, record)
		}
		if rowsErr := rows.Err(); rowsErr != nil {
			rows.Close()
			return rowsErr
		}
		rows.Close()
		for _, record := range found {
			removed, deleteErr := deleteAssetByID(scoped.txApp, record.id)
			if deleteErr != nil {
				return deleteErr
			}
			if removed {
				counts[record.typeName]++
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

func (assets *AssetStore) DeleteByIDs(ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var deleted int64
	err := assets.withScopeMutation(func(scoped *AssetStore) error {
		for _, id := range ids {
			removed, deleteErr := deleteAssetByID(scoped.txApp, id)
			if deleteErr != nil {
				return deleteErr
			}
			if removed {
				deleted++
			}
		}
		return nil
	})
	return deleted, err
}

func deleteAssetByID(txApp core.App, id string) (bool, error) {
	record, err := txApp.FindRecordById("assets", id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := txApp.Delete(record); err != nil {
		return false, err
	}
	return true, nil
}

func (assets *AssetStore) CountsByType() (map[string]int, error) {
	rows, err := assets.builder().NewQuery(`SELECT type, COUNT(*) FROM assets GROUP BY type`).Rows()
	if err != nil {
		return nil, err
	}
	return scanTypeCounts(rows)
}

func scanTypeCounts(rows *dbx.Rows) (map[string]int, error) {
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var typeName string
		var count int
		if err := rows.Scan(&typeName, &count); err != nil {
			return nil, err
		}
		out[typeName] = count
	}
	return out, rows.Err()
}

func queryAssets(query *dbx.Query) ([]*Asset, error) {
	rows, err := query.Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Asset
	for rows.Next() {
		asset, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, asset)
	}
	return out, rows.Err()
}

func scanAsset(row interface{ Scan(...any) error }) (*Asset, error) {
	asset := &Asset{}
	var companyID, taskIDsRaw, boundDomainsRaw, openPortsRaw string
	var recordValueRaw, technologiesRaw, authRaw, paramsRaw, extraRaw string
	var port, statusCode, contentLength int64
	if err := row.Scan(
		&asset.ID, &asset.Type, &asset.CompanySource, &companyID, &taskIDsRaw,
		&asset.Domain, &asset.RootDomain, &asset.IP, &asset.CSegment,
		&port, &asset.ICP, &boundDomainsRaw, &openPortsRaw, &asset.RecordType,
		&recordValueRaw, &asset.BundleID, &asset.AppName,
		&asset.Category, &asset.AppDescription, &asset.AppICP,
		&asset.URL, &asset.ServiceType, &asset.ServiceName,
		&asset.FaviconMMH3, &statusCode, &contentLength,
		&asset.PageTitle, &technologiesRaw, &authRaw,
		&asset.Method, &paramsRaw, &extraRaw, &asset.LastSeen,
	); err != nil {
		return nil, err
	}
	if companyID != "" {
		asset.CompanyID = &companyID
	}
	if port >= 0 {
		value := int(port)
		asset.Port = &value
	}
	if statusCode >= 0 {
		value := int(statusCode)
		asset.StatusCode = &value
	}
	if contentLength >= 0 {
		value := contentLength
		asset.ContentLength = &value
	}
	decodeJSONInto(taskIDsRaw, &asset.TaskIDs)
	decodeJSONInto(boundDomainsRaw, &asset.BoundDomains)
	decodeJSONInto(openPortsRaw, &asset.OpenPorts)
	decodeJSONInto(recordValueRaw, &asset.RecordValue)
	decodeJSONInto(technologiesRaw, &asset.Technologies)
	decodeJSONInto(authRaw, &asset.Auth)
	decodeJSONInto(paramsRaw, &asset.Params)
	decodeJSONInto(extraRaw, &asset.Extra)
	return asset, nil
}

func decodeJSONInto(raw string, target any) {
	if strings.TrimSpace(raw) == "" || raw == "null" {
		return
	}
	_ = json.Unmarshal([]byte(raw), target)
}

func addPageClause(sqlText string, params dbx.Params, limit, offset int) (string, dbx.Params) {
	if limit > 0 {
		params["limit"] = limit
		sqlText += ` LIMIT {:limit}`
	} else if offset > 0 {
		sqlText += ` LIMIT -1`
	}
	if offset > 0 {
		params["offset"] = offset
		sqlText += ` OFFSET {:offset}`
	}
	return sqlText, params
}

func encodeJSON(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func mergeTaskIDs(existing []string, taskID string) []string {
	if taskID == "" {
		return existing
	}
	return mergeUniqueStrings(existing, []string{taskID})
}

func mergeUniqueStrings(existing, additions []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(additions))
	out := make([]string, 0, len(existing)+len(additions))
	for _, value := range existing {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	for _, value := range additions {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func mergeCompanyAssignment(existing *Asset, resolved *string) (companyID, source string) {
	if existing != nil {
		if existing.CompanyID != nil {
			companyID = *existing.CompanyID
		}
		source = existing.CompanySource
		if source == "" {
			source = "scope"
		}
		if source == "explicit" && companyID != "" {
			return companyID, "explicit"
		}
		if resolved != nil {
			return *resolved, "scope"
		}
		return companyID, source
	}
	if resolved != nil {
		return *resolved, "scope"
	}
	return "", "scope"
}

func mergeAppCompanyAssignment(existing *Asset, resolved, explicit *string) (companyID, source string) {
	if explicit != nil {
		return *explicit, "explicit"
	}
	if existing != nil && existing.CompanySource == "explicit" && existing.CompanyID != nil && *existing.CompanyID != "" {
		return *existing.CompanyID, "explicit"
	}
	return mergeCompanyAssignment(existing, resolved)
}

func sentinelInt(value *int) int {
	if value == nil {
		return -1
	}
	return *value
}

func sentinelInt64(value *int64) int64 {
	if value == nil {
		return -1
	}
	return *value
}

func mergeOpenPorts(existing []map[string]any, incoming []PortService) []map[string]any {
	byPort := map[int]PortService{}
	for _, entry := range existing {
		port := 0
		switch typed := entry["port"].(type) {
		case float64:
			port = int(typed)
		case int:
			port = typed
		case int64:
			port = int(typed)
		}
		serviceName, _ := entry["service"].(string)
		if port == 0 {
			continue
		}
		byPort[port] = PortService{Port: port, Service: serviceName}
	}
	for _, item := range incoming {
		if item.Port == 0 {
			continue
		}
		if current, exists := byPort[item.Port]; !exists || (current.Service == "" && item.Service != "") {
			byPort[item.Port] = item
		}
	}
	ports := make([]int, 0, len(byPort))
	for port := range byPort {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	out := make([]map[string]any, 0, len(ports))
	for _, port := range ports {
		item := byPort[port]
		out = append(out, map[string]any{"port": item.Port, "service": item.Service})
	}
	return out
}

func mergeAuthEntries(existing, incoming []map[string]any) []map[string]any {
	seen := map[string]struct{}{}
	out := make([]map[string]any, 0, len(existing)+len(incoming))
	for _, entry := range append(append([]map[string]any{}, existing...), incoming...) {
		encoded, err := json.Marshal(entry)
		if err != nil {
			continue
		}
		key := string(encoded)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, entry)
	}
	return out
}

func mergeParamEntries(existing, incoming []map[string]any) []map[string]any {
	type paramEntry struct {
		encoded string
		value   map[string]any
	}
	entries := map[string]paramEntry{}
	order := map[string][2]string{}
	for _, entry := range append(append([]map[string]any{}, existing...), incoming...) {
		location, _ := entry["location"].(string)
		name, _ := entry["name"].(string)
		key := location + "\x00" + name
		encoded, err := json.Marshal(entry)
		if err != nil {
			continue
		}
		current, exists := entries[key]
		if exists && current.encoded >= string(encoded) {
			continue
		}
		entries[key] = paramEntry{encoded: string(encoded), value: entry}
		order[key] = [2]string{location, name}
	}
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := order[keys[i]], order[keys[j]]
		if left[0] != right[0] {
			return left[0] < right[0]
		}
		return left[1] < right[1]
	})
	out := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		out = append(out, entries[key].value)
	}
	return out
}

func calcCSegment(ipStr string) string {
	if ipStr == "" {
		return ""
	}
	address, err := netip.ParseAddr(ipStr)
	if err != nil {
		return ""
	}
	if address.Is4In6() {
		address = address.Unmap()
	}
	if address.Is4() {
		return netip.PrefixFrom(address, 24).Masked().String()
	}
	return netip.PrefixFrom(address, 48).Masked().String()
}

func StripURLUserinfo(raw string) string {
	if raw == "" {
		return raw
	}
	if parsed, err := url.Parse(raw); err == nil {
		if parsed.User == nil {
			return raw
		}
		parsed.User = nil
		return parsed.String()
	}
	prefixLength := -1
	if schemeIndex := strings.Index(raw, "://"); schemeIndex >= 0 {
		prefixLength = schemeIndex + 3
	} else if strings.HasPrefix(raw, "//") {
		prefixLength = 2
	}
	if prefixLength < 0 {
		return raw
	}
	remainder := raw[prefixLength:]
	authorityEnd := len(remainder)
	if cut := strings.IndexAny(remainder, "/?#"); cut >= 0 {
		authorityEnd = cut
	}
	authority := remainder[:authorityEnd]
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return raw
	}
	return raw[:prefixLength] + remainder[at+1:]
}

func normalizeURL(raw string) string {
	raw = StripURLUserinfo(raw)
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if parsed.User != nil {
		parsed.User = nil
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	normalized := parsed.String()
	if strings.HasSuffix(normalized, "/") && parsed.Path == "/" && parsed.RawQuery == "" {
		normalized = strings.TrimSuffix(normalized, "/")
	}
	return normalized
}

func parseURL(raw string) (domain string, port int, serviceName string) {
	parsed, err := url.Parse(StripURLUserinfo(raw))
	if err != nil {
		return "", 0, ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	domain = strings.ToLower(parsed.Hostname())
	port = defaultPort(scheme, parsed.Port())
	switch scheme {
	case "https":
		serviceName = "HTTPS"
	case "http":
		serviceName = "HTTP"
	default:
		serviceName = strings.ToUpper(parsed.Scheme)
	}
	return domain, port, serviceName
}

func defaultPort(scheme, rawPort string) int {
	if rawPort != "" {
		var port int
		if _, err := fmt.Sscanf(rawPort, "%d", &port); err == nil {
			return port
		}
	}
	switch scheme {
	case "https":
		return 443
	case "http":
		return 80
	default:
		return 0
	}
}
