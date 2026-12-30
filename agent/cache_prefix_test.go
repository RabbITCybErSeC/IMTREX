package agent

import (
	"strings"
	"testing"
)

func joinPromptSegmentsForTest(segments []string) string {
	parts := make([]string, 0, len(segments))
	for _, segment := range segments {
		trimmed := strings.TrimSpace(segment)
		if trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return strings.Join(parts, "\n\n")
}

func TestCachePrefixSplitMatchesUnsplitPromptText(t *testing.T) {
	staticPrefix := workerStaticSystem("127.0.0.1:8080", "/ca.pem", "/data")
	dynamicTail := workerArtifactSpec("/data/tasks/1/i2") + UntrustedContentTail +
		"\n\n[Operating constraints]: none" +
		"\n\n[The intent you claimed]: probe only this" +
		"\n\nStart executing the intent above: do only it, produce only facts, assets and findings, and stop when done."
	cases := []struct {
		name      string
		def       DeferredInfo
		wantBlock bool
	}{
		{
			name: "without deferred tools",
			def:  DeferredInfo{FindingGuidance: "\n\n**Finding guidance**"},
		},
		{
			name: "with deferred tools",
			def: DeferredInfo{
				Deferred:        []string{"mcp__browser__navigate"},
				GlobalNames:     []string{"mcp__browser__navigate"},
				FindingGuidance: "\n\n**Finding guidance**",
			},
			wantBlock: true,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv("IMTREX_CACHE_PREFIX", "0")
			unsplit, _ := buildWorkerSystem(staticPrefix, dynamicTail, testCase.def)

			t.Setenv("IMTREX_CACHE_PREFIX", "1")
			split, boundary := buildWorkerSystem(staticPrefix, dynamicTail, testCase.def)
			if boundary != 1 {
				t.Fatalf("DynamicBoundary = %d, want 1", boundary)
			}
			if len(split) != 2 {
				t.Fatalf("split system segments = %d, want 2", len(split))
			}
			if split[0] != staticPrefix {
				t.Fatalf("static prefix changed:\n%q\nwant:\n%q", split[0], staticPrefix)
			}
			if strings.Contains(split[0], "Intermediate artifact output rule") ||
				strings.Contains(split[0], "/data/tasks/1/i2") {
				t.Fatalf("per-intent artifact spec leaked into static prefix: %q", split[0])
			}
			joinedSplit := joinPromptSegmentsForTest(split)
			joinedUnsplit := joinPromptSegmentsForTest(unsplit)
			if joinedSplit != joinedUnsplit {
				t.Fatalf("joined split prompt differs from unsplit:\nsplit:\n%s\nunsplit:\n%s", joinedSplit, joinedUnsplit)
			}
			if !strings.Contains(split[1], "Intermediate artifact output rule") ||
				!strings.Contains(split[1], "/data/tasks/1/i2") {
				t.Fatalf("dynamic suffix missing artifact spec: %q", split[1])
			}
			hasBlock := strings.Contains(joinedSplit, "<available-deferred-tools>")
			if hasBlock != testCase.wantBlock {
				t.Fatalf("deferred tools block present=%v want %v", hasBlock, testCase.wantBlock)
			}
		})
	}
}

func TestCachePrefixOnlyActiveForOne(t *testing.T) {
	for _, value := range []string{"", "0", "true", "yes"} {
		t.Setenv("IMTREX_CACHE_PREFIX", value)
		system, boundary := buildWorkerSystem("STATIC", "DYNAMIC", DeferredInfo{})
		if len(system) != 1 || system[0] != "STATICDYNAMIC" || boundary != 0 {
			t.Fatalf("IMTREX_CACHE_PREFIX=%q gave system=%q boundary=%d", value, system, boundary)
		}
	}
	t.Setenv("IMTREX_CACHE_PREFIX", "1")
	system, boundary := buildWorkerSystem("STATIC", "DYNAMIC", DeferredInfo{})
	if len(system) != 2 || system[0] != "STATIC" || system[1] != "DYNAMIC" || boundary != 1 {
		t.Fatalf("IMTREX_CACHE_PREFIX=1 gave system=%q boundary=%d", system, boundary)
	}
}
