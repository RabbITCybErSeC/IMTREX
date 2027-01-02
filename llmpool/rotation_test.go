package llmpool

import (
	"sync"
	"testing"
)

func TestRotationAssignsConcurrentIntentsRoundRobin(t *testing.T) {
	router := NewRotationRouter()
	keys := []string{"intent-1", "intent-2", "intent-3", "intent-4"}
	results := make(chan string, len(keys))
	var waitGroup sync.WaitGroup
	for _, key := range keys {
		waitGroup.Add(1)
		go func(key string) {
			defer waitGroup.Done()
			results <- router.Assign(key, []string{"p10", "p20"})
		}(key)
	}
	waitGroup.Wait()
	close(results)

	counts := map[string]int{}
	for id := range results {
		counts[id]++
	}
	if counts["p10"] != 2 || counts["p20"] != 2 {
		t.Fatalf("round-robin counts = %v, want two p10s and two p20s", counts)
	}
	for _, key := range keys {
		first := router.Assign(key, []string{"p10", "p20"})
		second := router.Assign(key, []string{"p10", "p20"})
		if first != second || (first != "p10" && first != "p20") {
			t.Fatalf("intent %q was not pinned: first=%s second=%s", key, first, second)
		}
	}
}

func TestRotationSkipsExhaustedProfile(t *testing.T) {
	registry := NewRegistry(nil, nil)
	registry.Trip("p10", "status 402: out of quota", true)
	router := NewRotationRouter(registry)
	for _, key := range []string{"intent-1", "intent-2", "intent-3"} {
		if got := router.Assign(key, []string{"p10", "p20"}); got != "p20" {
			t.Fatalf("intent %q assigned exhausted profile %s, want p20", key, got)
		}
	}
}

func TestRotationReassignsWhenPinIsExhausted(t *testing.T) {
	registry := NewRegistry(nil, nil)
	router := NewRotationRouter(registry)
	if got := router.Assign("intent-1", []string{"p10", "p20"}); got != "p10" {
		t.Fatalf("first assignment = %s, want p10", got)
	}
	registry.Trip("p10", "status 402: out of quota", true)
	if got := router.Assign("intent-1", []string{"p10", "p20"}); got != "p20" {
		t.Fatalf("reassignment after exhaustion = %s, want p20", got)
	}
}

func TestRotationFallsBackWithoutUsableCandidates(t *testing.T) {
	registry := NewRegistry(nil, nil)
	registry.Trip("p10", "status 402: out of quota", true)
	router := NewRotationRouter(registry)
	if got := router.Assign("intent-1", []string{"p10"}); got != "" {
		t.Fatalf("all-exhausted assignment = %s, want empty so the caller can fall back", got)
	}
	if got := router.Assign("intent-1", nil); got != "" {
		t.Fatalf("empty candidate assignment = %s, want empty", got)
	}
}
