package db

import (
	"sort"

	"ganigeorgiev.com/pocketbase/dbx"
)

func (exploration *ExplorationStore) DirectSourceStores() ([]DirectSourceStore, error) {
	rows, err := exploration.store.NonconcurrentDB().NewQuery(`
SELECT source.id, source.exploration_id, COALESCE(source.description, ''), COALESCE(source.goal, ''), COALESCE(source.status, '')
FROM tasks owner
JOIN task_relations relation ON relation.task_id = owner.id
JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at = ''
WHERE owner.exploration_id = {:exp} AND owner.deleted_at = ''
ORDER BY relation.created, source.seq`).Bind(dbx.Params{"exp": exploration.explorationID}).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DirectSourceStore{}
	for rows.Next() {
		var source TaskSource
		if err := rows.Scan(&source.TaskID, &source.ExplorationID, &source.Description, &source.Goal, &source.Status); err != nil {
			return nil, err
		}
		out = append(out, DirectSourceStore{Task: source, Store: exploration.store.Exploration(source.ExplorationID)})
	}
	return out, rows.Err()
}

func (exploration *ExplorationStore) TaskID() (string, error) {
	var id string
	err := exploration.store.NonconcurrentDB().NewQuery(
		`SELECT id FROM tasks WHERE exploration_id = {:exp} AND deleted_at = '' LIMIT 1`,
	).Bind(dbx.Params{"exp": exploration.explorationID}).Row(&id)
	if err != nil {
		if isNoRows(err) {
			return "", nil
		}
		return "", err
	}
	return id, nil
}

func markInheritedNode(node *Node, taskID string) *Node {
	if node == nil {
		return nil
	}
	node.SourceTaskID = taskID
	node.Inherited = true
	return node
}

func markInheritedActivities(activities []Activity, taskID string) []Activity {
	for index := range activities {
		activities[index].SourceTaskID = taskID
		activities[index].Inherited = true
	}
	return activities
}

func inheritedIntentTerminal(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

func (exploration *ExplorationStore) ListByKindWithSources(kind string, limit int) ([]*Node, error) {
	out, err := exploration.ListByKind(kind, limit)
	if err != nil {
		return nil, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		nodes, err := source.Store.ListByKind(kind, limit)
		if err != nil {
			return nil, err
		}
		for _, node := range nodes {
			if kind == KindIntent && !inheritedIntentTerminal(node.State) {
				continue
			}
			out = append(out, markInheritedNode(node, source.Task.TaskID))
		}
	}
	return out, nil
}

func (exploration *ExplorationStore) ListByKindPageWithSources(kind string, beforeSeq int64, limit int, query string) ([]*Node, bool, int, error) {
	if limit <= 0 {
		limit = 20
	}
	merged, err := exploration.listByKindPageFiltered(kind, beforeSeq, limit, query)
	if err != nil {
		return nil, false, 0, err
	}
	total, err := exploration.countByKindFiltered(kind, query)
	if err != nil {
		return nil, false, 0, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, false, 0, err
	}
	for _, source := range sources {
		page, err := source.Store.listByKindPageFiltered(kind, beforeSeq, limit, query)
		if err != nil {
			return nil, false, 0, err
		}
		for _, node := range page {
			merged = append(merged, markInheritedNode(node, source.Task.TaskID))
		}
		count, err := source.Store.countByKindFiltered(kind, query)
		if err != nil {
			return nil, false, 0, err
		}
		total += count
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].Seq > merged[j].Seq })
	hasMore := len(merged) > limit
	if hasMore {
		merged = merged[:limit]
	}
	return merged, hasMore, total, nil
}

func (exploration *ExplorationStore) GetNodeWithSources(id string) (*Node, error) {
	node, err := exploration.GetNode(id)
	if err != nil || node != nil {
		return node, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		node, err = source.Store.GetNode(id)
		if err != nil {
			return nil, err
		}
		if node != nil {
			if node.Kind == KindIntent && !inheritedIntentTerminal(node.State) {
				continue
			}
			return markInheritedNode(node, source.Task.TaskID), nil
		}
	}
	return nil, nil
}

func (exploration *ExplorationStore) FindingIntentsWithSources() (map[string]string, error) {
	out, err := exploration.FindingIntents()
	if err != nil {
		return nil, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		items, err := source.Store.FindingIntentsTerminal()
		if err != nil {
			return nil, err
		}
		for findingID, intentID := range items {
			out[findingID] = intentID
		}
	}
	return out, nil
}

func (exploration *ExplorationStore) ActivityTraceWithSources(nodeID string, limit int) ([]Activity, error) {
	activities, err := exploration.ActivityTrace(nodeID, limit)
	if err != nil || len(activities) > 0 {
		return activities, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		node, nodeErr := source.Store.GetNode(nodeID)
		if nodeErr != nil {
			return nil, nodeErr
		}
		if node == nil || node.Kind != KindIntent {
			continue
		}
		activities, err = source.Store.ActivityTraceForTerminalIntent(nodeID, limit)
		if err != nil {
			return nil, err
		}
		if len(activities) > 0 {
			return markInheritedActivities(activities, source.Task.TaskID), nil
		}
	}
	return []Activity{}, nil
}

func (exploration *ExplorationStore) ActivityListWithSources(nodeID string, sinceSeq int64, limit int) ([]Activity, int64, error) {
	node, err := exploration.GetNode(nodeID)
	if err != nil {
		return nil, sinceSeq, err
	}
	if node != nil {
		return exploration.ActivityList(&nodeID, sinceSeq, limit)
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, sinceSeq, err
	}
	for _, source := range sources {
		node, err = source.Store.GetNode(nodeID)
		if err != nil {
			return nil, sinceSeq, err
		}
		if node == nil || node.Kind != KindIntent {
			continue
		}
		activities, cursor, err := source.Store.ActivityListForTerminalIntent(nodeID, sinceSeq, limit)
		if err != nil {
			return nil, sinceSeq, err
		}
		return markInheritedActivities(activities, source.Task.TaskID), cursor, nil
	}
	return []Activity{}, sinceSeq, nil
}

func (exploration *ExplorationStore) ActivityDetailBySeqWithSources(seq int64) (string, error) {
	detail, err := exploration.ActivityDetailBySeq(seq)
	if err != nil || detail != "" {
		return detail, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return "", err
	}
	for _, source := range sources {
		detail, err := source.Store.ActivityDetailBySeq(seq)
		if err != nil || detail != "" {
			return detail, err
		}
	}
	return "", nil
}

func (exploration *ExplorationStore) ActivityDetailWithSources(id string) (string, error) {
	detail, err := exploration.ActivityDetail(id)
	if err != nil || detail != "" {
		return detail, err
	}
	activities, err := exploration.ActivityByIDsWithSources([]string{id})
	if err != nil || len(activities) == 0 {
		return "", err
	}
	return activities[0].Detail, nil
}

func (exploration *ExplorationStore) ActivityTraceSearchWithSources(nodeID, query string, limit int) ([]Activity, error) {
	activities, err := exploration.ActivityTraceSearch(&nodeID, query, limit)
	if err != nil || len(activities) > 0 {
		return activities, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		node, nodeErr := source.Store.GetNode(nodeID)
		if nodeErr != nil {
			return nil, nodeErr
		}
		if node == nil || node.Kind != KindIntent {
			continue
		}
		activities, err = source.Store.ActivityTraceSearchForTerminalIntent(nodeID, query, limit)
		if err != nil {
			return nil, err
		}
		if len(activities) > 0 {
			return markInheritedActivities(activities, source.Task.TaskID), nil
		}
	}
	return []Activity{}, nil
}

func (exploration *ExplorationStore) ActivityTraceSearchAllWithSources(excludeNodeID, query string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	out, err := exploration.ActivityTraceSearchExcluding(excludeNodeID, query, limit)
	if err != nil {
		return nil, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		activities, err := source.Store.ActivityTraceSearchTerminalIntents(query, limit)
		if err != nil {
			return nil, err
		}
		out = append(out, markInheritedActivities(activities, source.Task.TaskID)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (exploration *ExplorationStore) ActivityByIDsWithSources(ids []string) ([]Activity, error) {
	out, err := exploration.ActivityByIDs(ids)
	if err != nil {
		return nil, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		activities, err := source.Store.ActivityByIDsForTerminalIntents(ids)
		if err != nil {
			return nil, err
		}
		out = append(out, markInheritedActivities(activities, source.Task.TaskID)...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (exploration *ExplorationStore) AssetRefsWithSources(assetID string) ([]AssetRef, error) {
	out, err := exploration.AssetRefs(assetID)
	if err != nil {
		return nil, err
	}
	sources, err := exploration.DirectSourceStores()
	if err != nil {
		return nil, err
	}
	for _, source := range sources {
		refs, err := source.Store.AssetRefs(assetID)
		if err != nil {
			return nil, err
		}
		for i := range refs {
			if refs[i].Kind == KindIntent && !inheritedIntentTerminal(refs[i].State) {
				continue
			}
			refs[i].SourceTaskID = source.Task.TaskID
			refs[i].Inherited = true
			out = append(out, refs[i])
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}
