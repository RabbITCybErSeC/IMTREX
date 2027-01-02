package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"ganigeorgiev.com/pocketbase/dbx"
)

var ErrInvalidChatMentionCursor = errors.New("the pagination position is invalid, please search again")

type chatMentionCursor struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Exact bool   `json:"exact"`
	Scope string `json:"scope"`
	Query string `json:"query"`
}

func ValidChatMentionKind(kind string) bool {
	switch kind {
	case "finding", "company", "asset", "endpoint", "ip", "app", "root_domain", "subdomain", "service":
		return true
	}
	return false
}

func (store *Store) SearchChatMentions(ctx context.Context, kind, query string) ([]ChatMention, error) {
	page, err := store.SearchChatMentionsPage(ctx, kind, query, "")
	return page.Items, err
}

func (store *Store) SearchChatMentionsPage(ctx context.Context, kind, query, cursor string) (ChatMentionPage, error) {
	page := ChatMentionPage{Items: make([]ChatMention, 0)}
	if err := ctx.Err(); err != nil {
		return page, err
	}
	if kind != "" && !ValidChatMentionKind(kind) {
		return page, fmt.Errorf("unsupported mention type")
	}
	var after chatMentionCursor
	if cursor != "" {
		if len(cursor) > 2048 {
			return page, ErrInvalidChatMentionCursor
		}
		blob, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(blob, &after) != nil || after.ID == "" ||
			!ValidChatMentionKind(after.Kind) || after.Scope != kind || after.Query != query {
			return page, ErrInvalidChatMentionCursor
		}
	}
	escaped := strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(query)
	params := dbx.Params{
		"kind": kind, "query": query, "pattern": "%" + escaped + "%",
		"afterID": after.ID, "afterKind": after.Kind,
	}
	rows, err := store.NonconcurrentDB().NewQuery(`
SELECT kind, id, substr(label, 1, 160), substr(description, 1, 240) FROM (
 SELECT * FROM (SELECT 'finding' AS kind, id, COALESCE(NULLIF(name, ''), vulnclass) AS label,
         TRIM(COALESCE(severity, '') || ' · ' || COALESCE(status, '') || ' · ' || substr(COALESCE(summary, ''), 1, 160)) AS description
  FROM findings
  WHERE ({:kind} = '' OR {:kind} = 'finding')
    AND ({:query} = '' OR id = {:query} OR LOWER(TRIM(COALESCE(name, '') || ' ' || COALESCE(vulnclass, '') || ' ' || COALESCE(summary, ''))) LIKE LOWER({:pattern}) ESCAPE '\')
    AND ({:afterID} = '' OR id < {:afterID} OR (id = {:afterID} AND 'finding' > {:afterKind}))
  ORDER BY (id = {:query}) DESC, id DESC LIMIT 21)
 UNION ALL
 SELECT * FROM (SELECT 'company' AS kind, id, name AS label, COALESCE(nkey, '') AS description
  FROM companies
  WHERE ({:kind} = '' OR {:kind} = 'company')
    AND ({:query} = '' OR id = {:query} OR LOWER(name) LIKE LOWER({:pattern}) ESCAPE '\' OR LOWER(COALESCE(nkey, '')) LIKE LOWER({:pattern}) ESCAPE '\')
    AND ({:afterID} = '' OR id < {:afterID} OR (id = {:afterID} AND 'company' > {:afterKind}))
  ORDER BY (id = {:query}) DESC, id DESC LIMIT 21)
 UNION ALL
 SELECT * FROM (SELECT type AS kind, id,
    CASE WHEN type = 'endpoint' THEN TRIM(COALESCE(method, '') || ' ' || COALESCE(url, ''))
         ELSE COALESCE(NULLIF(app_name, ''), NULLIF(url, ''), NULLIF(domain, ''), NULLIF(ip, ''), NULLIF(bundle_id, ''), 'asset #' || id) END AS label,
    TRIM(COALESCE(type, '') ||
         CASE WHEN COALESCE(page_title, '') != '' THEN ' · ' || page_title ELSE '' END ||
         CASE WHEN COALESCE(service_name, '') != '' THEN ' · ' || service_name ELSE '' END ||
         CASE WHEN COALESCE(bundle_id, '') != '' THEN ' · ' || bundle_id ELSE '' END ||
         CASE WHEN COALESCE(ip, '') != '' THEN ' · ' || ip ELSE '' END ||
         CASE WHEN port > 0 THEN ' · ' || port ELSE '' END) AS description
  FROM assets
  WHERE ({:kind} = '' OR {:kind} = 'asset' OR type = {:kind})
    AND ({:query} = '' OR id = {:query} OR LOWER(TRIM(COALESCE(domain, '') || ' ' || COALESCE(root_domain, '') || ' ' || COALESCE(ip, '') || ' ' || COALESCE(url, '') || ' ' || COALESCE(app_name, '') || ' ' || COALESCE(bundle_id, '') || ' ' || COALESCE(page_title, '') || ' ' || COALESCE(service_name, '') || ' ' || COALESCE(method, ''))) LIKE LOWER({:pattern}) ESCAPE '\')
    AND ({:afterID} = '' OR id < {:afterID} OR (id = {:afterID} AND type > {:afterKind}))
  ORDER BY (id = {:query}) DESC, id DESC LIMIT 21)
) matches ORDER BY (id = {:query}) DESC, id DESC, kind ASC LIMIT 21`).Bind(params).Rows()
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		item := ChatMention{}
		if err := rows.Scan(&item.Kind, &item.ID, &item.Label, &item.Description); err != nil {
			return page, err
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > 20 {
		page.Items = page.Items[:20]
		last := page.Items[19]
		blob, _ := json.Marshal(chatMentionCursor{last.ID, last.Kind, last.ID == query, kind, query})
		page.NextCursor = base64.RawURLEncoding.EncodeToString(blob)
	}
	return page, nil
}
