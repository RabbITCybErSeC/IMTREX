package db

import (
	"slices"
	"testing"

	"ganigeorgiev.com/pocketbase/dbx"
)

func TestDigestColdSentinelStampsAndVersions(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("digest", "cold digest persistence")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "cold intent")
	assetID, err := store.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "digest-cold.example"})
	if err != nil {
		t.Fatal(err)
	}
	factID, err := exploration.AddNode(KindFact, map[string]any{"summary": "cold fact"}, 0, "confirmed", "worker", []string{assetID})
	if err != nil {
		t.Fatal(err)
	}
	var coldValue int64
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT cold_since_round FROM exploration_nodes WHERE id = {:id}`,
	).Bind(dbx.Params{"id": factID}).Row(&coldValue); err != nil {
		t.Fatal(err)
	}
	if coldValue != -1 {
		t.Fatalf("new node cold_since_round = %d, want -1 hot sentinel", coldValue)
	}
	stamps, err := exploration.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	if len(stamps) != 2 || stamps[factID] != nil || stamps[intentID] != nil {
		t.Fatalf("initial cold stamps = %+v, want both hot", stamps)
	}
	if round, err := exploration.BumpRound(); err != nil || round != 1 {
		t.Fatalf("BumpRound = %d, %v", round, err)
	}
	if round, err := exploration.BumpRound(); err != nil || round != 2 {
		t.Fatalf("BumpRound second = %d, %v", round, err)
	}
	if round, err := exploration.RoundNo(); err != nil || round != 2 {
		t.Fatalf("RoundNo = %d, %v", round, err)
	}
	if err := exploration.ApplyStampOps([]StampOp{{ID: factID, Set: true, Round: 2}, {ID: intentID, Set: false}}); err != nil {
		t.Fatal(err)
	}
	stamps, err = exploration.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	if stamps[factID] == nil || *stamps[factID] != 2 || stamps[intentID] != nil {
		t.Fatalf("cold stamps after ops = %+v", stamps)
	}
	if err := exploration.ApplyStampOps([]StampOp{{ID: factID, Set: false}}); err != nil {
		t.Fatal(err)
	}
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT cold_since_round FROM exploration_nodes WHERE id = {:id}`,
	).Bind(dbx.Params{"id": factID}).Row(&coldValue); err != nil {
		t.Fatal(err)
	}
	if coldValue != -1 {
		t.Fatalf("cleared cold_since_round = %d, want -1", coldValue)
	}
	beforeVersions, err := exploration.ContentVersions()
	if err != nil {
		t.Fatal(err)
	}
	if err := exploration.SetNodeState(factID, "dismissed"); err != nil {
		t.Fatal(err)
	}
	afterVersions, err := exploration.ContentVersions()
	if err != nil {
		t.Fatal(err)
	}
	if afterVersions[factID] != beforeVersions[factID]+1 {
		t.Fatalf("content_version = %d, want %d", afterVersions[factID], beforeVersions[factID]+1)
	}
	nodeAssets, err := exploration.NodeAssets([]string{factID})
	if err != nil || !slices.Equal(nodeAssets[factID], []string{assetID}) {
		t.Fatalf("NodeAssets = %+v err=%v", nodeAssets, err)
	}
}

func TestDigestLifecycleCoverageAndSupersede(t *testing.T) {
	store := OpenTest(t)
	expID, err := store.CreateExploration("digest lifecycle", "fold cold nodes")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "member intent")
	factID := mustExplorationNode(t, exploration, KindFact, "member fact")
	digestID, err := exploration.AddDigest(map[string]any{"summary": "folded"}, []string{intentID, factID})
	if err != nil {
		t.Fatal(err)
	}
	if len(digestID) != 15 {
		t.Fatalf("digest id length = %d, want 15", len(digestID))
	}
	active, err := exploration.ActiveDigests()
	if err != nil || len(active) != 1 || active[0].ID != digestID {
		t.Fatalf("active digests = %+v err=%v", active, err)
	}
	if active[0].Kind != KindDigest || active[0].State != StateDigestActive || active[0].Origin != "compactor" {
		t.Fatalf("digest node = %+v", active[0])
	}
	members, err := exploration.DigestMembers(digestID)
	if err != nil {
		t.Fatal(err)
	}
	expectedMembers := []string{factID, intentID}
	slices.Sort(expectedMembers)
	if !slices.Equal(members, expectedMembers) {
		t.Fatalf("DigestMembers = %v, want %v", members, expectedMembers)
	}
	covered, err := exploration.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	if covered[intentID] != digestID || covered[factID] != digestID || len(covered) != 2 {
		t.Fatalf("CoveredMembers = %+v", covered)
	}
	if err := exploration.SupersedeDigests([]string{digestID}); err != nil {
		t.Fatal(err)
	}
	active, err = exploration.ActiveDigests()
	if err != nil || len(active) != 0 {
		t.Fatalf("active digests after supersede = %+v err=%v", active, err)
	}
	covered, err = exploration.CoveredMembers()
	if err != nil || len(covered) != 0 {
		t.Fatalf("covered members after supersede = %+v err=%v", covered, err)
	}
	node, err := exploration.GetNode(digestID)
	if err != nil || node == nil || node.State != StateDigestSuperseded {
		t.Fatalf("superseded digest node = %+v err=%v", node, err)
	}
}
