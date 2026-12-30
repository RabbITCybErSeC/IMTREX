package llmpool

import (
	"sync"
	"testing"
)

func TestRotationAssignsConcurrentIntentsRoundRobin(t *testing.T) {
	router := NewRotationRouter()
	keys := []string{"intent-1", "intent-2", "intent-3", "intent-4"}
	results := make(chan int64, len(keys))
	var waitGroup sync.WaitGroup
	for _, key := range keys {
		waitGroup.Add(1)
		go func(key string) {
			defer waitGroup.Done()
			results <- router.Assign(key, []int64{10, 20})
		}(key)
	}
	waitGroup.Wait()
	close(results)

	counts := map[int64]int{}
	for id := range results {
		counts[id]++
	}
	if counts[10] != 2 || counts[20] != 2 {
		t.Fatalf("round-robin counts = %v, want two 10s and two 20s", counts)
	}
	for _, key := range keys {
		first := router.Assign(key, []int64{10, 20})
		second := router.Assign(key, []int64{10, 20})
		if first != second || (first != 10 && first != 20) {
			t.Fatalf("intent %q was not pinned: first=%d second=%d", key, first, second)
		}
	}
}

func TestRotationSkipsExhaustedProfile(t *testing.T) {
	registry := NewRegistry(nil, nil)
	registry.Trip(10, "status 402: out of quota", true)
	router := NewRotationRouter(registry)
	for _, key := range []string{"intent-1", "intent-2", "intent-3"} {
		if got := router.Assign(key, []int64{10, 20}); got != 20 {
			t.Fatalf("intent %q assigned exhausted profile %d, want 20", key, got)
		}
	}
}

func TestRotationReassignsWhenPinIsExhausted(t *testing.T) {
	registry := NewRegistry(nil, nil)
	router := NewRotationRouter(registry)
	if got := router.Assign("intent-1", []int64{10, 20}); got != 10 {
		t.Fatalf("first assignment = %d, want 10", got)
	}
	registry.Trip(10, "status 402: out of quota", true)
	if got := router.Assign("intent-1", []int64{10, 20}); got != 20 {
		t.Fatalf("reassignment after exhaustion = %d, want 20", got)
	}
}

func TestRotationFallsBackWithoutUsableCandidates(t *testing.T) {
	registry := NewRegistry(nil, nil)
	registry.Trip(10, "status 402: out of quota", true)
	router := NewRotationRouter(registry)
	if got := router.Assign("intent-1", []int64{10}); got != 0 {
		t.Fatalf("all-exhausted assignment = %d, want 0 so the caller can fall back", got)
	}
	if got := router.Assign("intent-1", nil); got != 0 {
		t.Fatalf("empty candidate assignment = %d, want 0", got)
	}
}
