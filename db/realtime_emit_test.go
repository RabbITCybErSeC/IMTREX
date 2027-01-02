package db

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/subscriptions"
)

type testRealtimeClient struct {
	mutex         sync.RWMutex
	id            string
	channel       chan subscriptions.Message
	subscriptions map[string]subscriptions.SubscriptionOptions
	values        map[string]any
	discarded     bool
}

func newTestRealtimeClient() *testRealtimeClient {
	return &testRealtimeClient{
		id:            core.GenerateDefaultRandomId(),
		channel:       make(chan subscriptions.Message, 4096),
		subscriptions: map[string]subscriptions.SubscriptionOptions{},
		values:        map[string]any{},
	}
}

func (client *testRealtimeClient) Id() string { return client.id }

func (client *testRealtimeClient) Channel() chan subscriptions.Message { return client.channel }

func (client *testRealtimeClient) Subscriptions(prefixes ...string) map[string]subscriptions.SubscriptionOptions {
	client.mutex.RLock()
	defer client.mutex.RUnlock()
	out := map[string]subscriptions.SubscriptionOptions{}
	for subscription, options := range client.subscriptions {
		if len(prefixes) == 0 {
			out[subscription] = options
			continue
		}
		for _, prefix := range prefixes {
			if strings.HasPrefix(subscription+"?", prefix) {
				out[subscription] = options
				break
			}
		}
	}
	return out
}

func (client *testRealtimeClient) Subscribe(subscriptionsList ...string) {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	for _, subscription := range subscriptionsList {
		if subscription == "" {
			continue
		}
		client.subscriptions[subscription] = subscriptions.SubscriptionOptions{Query: map[string]string{}, Headers: map[string]string{}}
	}
}

func (client *testRealtimeClient) Unsubscribe(subscriptionsList ...string) {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	if len(subscriptionsList) == 0 {
		client.subscriptions = map[string]subscriptions.SubscriptionOptions{}
		return
	}
	for _, subscription := range subscriptionsList {
		delete(client.subscriptions, subscription)
	}
}

func (client *testRealtimeClient) HasSubscription(subscription string) bool {
	client.mutex.RLock()
	defer client.mutex.RUnlock()
	_, ok := client.subscriptions[subscription]
	return ok
}

func (client *testRealtimeClient) Set(key string, value any) {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	client.values[key] = value
}

func (client *testRealtimeClient) Unset(key string) {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	delete(client.values, key)
}

func (client *testRealtimeClient) Get(key string) any {
	client.mutex.RLock()
	defer client.mutex.RUnlock()
	return client.values[key]
}

func (client *testRealtimeClient) Discard() {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	client.discarded = true
}

func (client *testRealtimeClient) IsDiscarded() bool {
	client.mutex.RLock()
	defer client.mutex.RUnlock()
	return client.discarded
}

func (client *testRealtimeClient) Send(message subscriptions.Message) {
	if client.IsDiscarded() {
		return
	}
	select {
	case client.channel <- message:
	default:
	}
}

type realtimeEnvelope struct {
	Action string         `json:"action"`
	Record map[string]any `json:"record"`
}

func TestRealtimeEmit(t *testing.T) {
	store := OpenTest(t)
	if _, err := apis.NewRouter(store); err != nil {
		t.Fatalf("build pocketbase router: %v", err)
	}
	user := saveTestRecord(t, store, "users", map[string]any{
		"username": "realtime-operator",
		"password": "correct-horse-battery",
		"source":   "local",
	})
	registerClient := func(topics ...string) *testRealtimeClient {
		client := newTestRealtimeClient()
		client.Set(apis.RealtimeClientAuthKey, user)
		client.Subscribe(topics...)
		store.SubscriptionsBroker().Register(client)
		t.Cleanup(func() { store.SubscriptionsBroker().Unregister(client.Id()) })
		return client
	}
	waitFor := func(client *testRealtimeClient, label string, match func(realtimeEnvelope) bool) realtimeEnvelope {
		t.Helper()
		timeout := time.After(5 * time.Second)
		for {
			select {
			case message, ok := <-client.Channel():
				if !ok {
					t.Fatalf("%s: realtime channel closed", label)
				}
				var envelope realtimeEnvelope
				if err := json.Unmarshal(message.Data, &envelope); err != nil {
					continue
				}
				if match(envelope) {
					return envelope
				}
			case <-timeout:
				t.Fatalf("%s: timed out waiting for realtime message", label)
			}
		}
	}

	expID, err := store.CreateExploration("realtime emit", "assert pocketbase broadcasts")
	if err != nil {
		t.Fatal(err)
	}
	exploration := store.Exploration(expID)
	intentID := mustExplorationIntent(t, exploration, "lease broadcast")
	nodeClient := registerClient("exploration_nodes/*", "exploration_edges/*", "activity/*")

	lease, claimed, err := exploration.ClaimIntentLease(intentID, "work#1")
	if err != nil || !claimed {
		t.Fatalf("claim: lease=%+v claimed=%v err=%v", lease, claimed, err)
	}
	claimEnvelope := waitFor(nodeClient, "claim update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "id") == intentID
	})
	if stringField(claimEnvelope.Record, "state") != "running" || stringField(claimEnvelope.Record, "claim_owner") != lease.Owner {
		t.Fatalf("claim broadcast record = %+v", claimEnvelope.Record)
	}
	if updated, err := exploration.HeartbeatIntentLease(intentID, lease.Owner); err != nil || !updated {
		t.Fatalf("heartbeat: updated=%v err=%v", updated, err)
	}
	waitFor(nodeClient, "heartbeat update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "id") == intentID
	})
	if changed, err := exploration.CompareAndSetIntentStateFenced(intentID, "running", "paused", lease.Owner); err != nil || !changed {
		t.Fatalf("fenced CAS: changed=%v err=%v", changed, err)
	}
	pausedEnvelope := waitFor(nodeClient, "fenced CAS update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "id") == intentID
	})
	if stringField(pausedEnvelope.Record, "state") != "paused" || stringField(pausedEnvelope.Record, "claim_owner") != "" {
		t.Fatalf("CAS broadcast record = %+v", pausedEnvelope.Record)
	}

	expiredIntent := mustExplorationIntent(t, exploration, "expired lease broadcast")
	waitFor(nodeClient, "intent create", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "create" && stringField(envelope.Record, "id") == expiredIntent
	})
	if _, claimed, err := exploration.ClaimIntentLease(expiredIntent, "work#2"); err != nil || !claimed {
		t.Fatalf("claim expired candidate: claimed=%v err=%v", claimed, err)
	}
	waitFor(nodeClient, "second claim update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "id") == expiredIntent
	})
	if _, err := store.NonconcurrentDB().NewQuery(
		`UPDATE exploration_nodes SET claim_expires_at = {:past} WHERE id = {:id}`,
	).Bind(map[string]any{"past": formatPBTime(time.Now().UTC().Add(-time.Minute)), "id": expiredIntent}).Execute(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := exploration.ReopenExpiredIntentLeases(); err != nil || reopened != 1 {
		t.Fatalf("reopen expired: reopened=%d err=%v", reopened, err)
	}
	reopenedEnvelope := waitFor(nodeClient, "reopen update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "id") == expiredIntent
	})
	if stringField(reopenedEnvelope.Record, "state") != "open" || stringField(reopenedEnvelope.Record, "claim_owner") != "" {
		t.Fatalf("reopen broadcast record = %+v", reopenedEnvelope.Record)
	}

	activityID, err := exploration.AppendActivity(Activity{NodeID: &expiredIntent, Worker: "worker", Kind: "text", Summary: "live step"})
	if err != nil {
		t.Fatal(err)
	}
	activityEnvelope := waitFor(nodeClient, "activity create", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "create" && stringField(envelope.Record, "id") == activityID
	})
	if stringField(activityEnvelope.Record, "kind") != "text" {
		t.Fatalf("activity broadcast record = %+v", activityEnvelope.Record)
	}
	factID := mustExplorationNode(t, exploration, KindFact, "edge target")
	waitFor(nodeClient, "fact create", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "create" && stringField(envelope.Record, "id") == factID
	})
	mustExplorationLink(t, exploration, expiredIntent, RelYields, factID)
	var edgeID string
	if err := store.NonconcurrentDB().NewQuery(
		`SELECT id FROM exploration_edges WHERE src_id = {:src} AND rel = {:rel} AND dst_id = {:dst}`,
	).Bind(map[string]any{"src": expiredIntent, "rel": RelYields, "dst": factID}).Row(&edgeID); err != nil {
		t.Fatal(err)
	}
	edgeEnvelope := waitFor(nodeClient, "edge create", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "create" && stringField(envelope.Record, "id") == edgeID
	})
	if stringField(edgeEnvelope.Record, "src_id") != expiredIntent || stringField(edgeEnvelope.Record, "dst_id") != factID {
		t.Fatalf("edge broadcast record = %+v", edgeEnvelope.Record)
	}

	coverageTaskID, coverageAssetID := setupCoverageTask(t, store)
	if err := store.SetTaskMode(coverageTaskID, TaskModeCoverage); err != nil {
		t.Fatal(err)
	}
	coverageClient := registerClient("task_coverage/*", "coverage_frontier/*")
	entry, err := store.RecordCoverageEntry(CoverageEntryInput{
		TaskID: coverageTaskID, AssetID: &coverageAssetID, Surface: "realtime-surface",
		RiskClass: "injection", Status: CoverageStatusVulnerable, UpdatedBy: "worker-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(coverageClient, "task coverage create", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "create" && stringField(envelope.Record, "id") == entry.ID
	})
	frontierEnvelope := waitFor(coverageClient, "frontier update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "task_id") == coverageTaskID &&
			stringField(envelope.Record, "risk_area") == "injection"
	})
	if stringField(frontierEnvelope.Record, "status") != FrontierStatusVulnerable {
		t.Fatalf("frontier broadcast record = %+v", frontierEnvelope.Record)
	}

	lessonTaskID := createTestTask(t, store, "realtime lesson task", expID)
	findingID, err := exploration.AddStandaloneFinding(
		lessonTaskID, "", "sqli", "Realtime finding", "high", "summary", "evidence", "worker", nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	lessonClient := registerClient("lessons/*")
	lesson, err := store.StoreShadowLesson(t.Context(), ShadowLessonInput{
		TaskID: lessonTaskID, FindingID: findingID, Cue: "cue", Summary: "realtime lesson summary",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(lessonClient, "lesson create", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "create" && stringField(envelope.Record, "id") == lesson.ID
	})
	if _, err := store.PromoteLesson(t.Context(), lesson.ID); err != nil {
		t.Fatal(err)
	}
	promotedEnvelope := waitFor(lessonClient, "lesson promote update", func(envelope realtimeEnvelope) bool {
		return envelope.Action == "update" && stringField(envelope.Record, "id") == lesson.ID
	})
	if promoted, _ := promotedEnvelope.Record["promoted"].(bool); !promoted {
		t.Fatalf("lesson broadcast record = %+v", promotedEnvelope.Record)
	}
}

func stringField(record map[string]any, key string) string {
	value, _ := record[key].(string)
	return value
}
