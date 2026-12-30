package hookvm

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func compileTestHook(t *testing.T, source string, limits ...HookLimits) *CompiledHook {
	t.Helper()
	compiled, err := Compile(HookSpec{Name: "test", Phase: PhaseResponse, Source: source}, limits...)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return compiled
}

func TestHookEnabledDefaultOff(t *testing.T) {
	t.Setenv(EnvTrafficHooks, "")
	t.Setenv(LegacyHooksEnv, "")
	if Enabled() {
		t.Fatal("hooks must be disabled by default")
	}
	t.Setenv(EnvTrafficHooks, "1")
	if !Enabled() {
		t.Fatal("IMTREX_TRAFFIC_HOOKS=1 did not enable hooks")
	}
	t.Setenv(EnvTrafficHooks, "")
	t.Setenv(LegacyHooksEnv, "1")
	if !Enabled() {
		t.Fatal("legacy hook env flag did not enable hooks")
	}
}

func TestHookASTValidatorRejectsForbiddenConstructs(t *testing.T) {
	rejected := []struct {
		name   string
		source string
	}{
		{"os import and Open", "package hook\nimport \"os\"\nfunc apply(ctx HookContext) HookContext { os.Open(\"x\"); return ctx }"},
		{"os exec", "package hook\nimport \"os/exec\"\nfunc apply(ctx HookContext) HookContext { exec.Command(\"sh\"); return ctx }"},
		{"net import", "package hook\nimport \"net\"\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"reflect import", "package hook\nimport \"reflect\"\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"unsafe import", "package hook\nimport \"unsafe\"\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"syscall import", "package hook\nimport \"syscall\"\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"plugin import", "package hook\nimport \"plugin\"\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"goroutine", "package hook\nfunc helper(ctx HookContext) HookContext { return ctx }\nfunc apply(ctx HookContext) HookContext { go helper(ctx); return ctx }"},
		{"channel", "package hook\nfunc apply(ctx HookContext) HookContext { var ch chan int; return ctx }"},
		{"channel send", "package hook\nfunc apply(ctx HookContext) HookContext { var ch chan int; ch <- 1; return ctx }"},
		{"pointer type", "package hook\nfunc apply(ctx HookContext) HookContext { var value *int; return ctx }"},
		{"address of", "package hook\nfunc apply(ctx HookContext) HookContext { value := 1; pointer := &value; return ctx }"},
		{"defer", "package hook\nfunc helper(ctx HookContext) HookContext { return ctx }\nfunc apply(ctx HookContext) HookContext { defer helper(ctx); return ctx }"},
		{"global variable", "package hook\nvar globalValue = 1\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"closure", "package hook\nfunc apply(ctx HookContext) HookContext { closure := func() int { return 1 }; closure(); return ctx }"},
		{"switch", "package hook\nfunc apply(ctx HookContext) HookContext { switch ctx.Phase { case \"response\": return ctx }; return ctx }"},
		{"select", "package hook\nfunc apply(ctx HookContext) HookContext { select {}; return ctx }"},
		{"goto", "package hook\nfunc apply(ctx HookContext) HookContext { goto done; done: return ctx }"},
		{"global const", "package hook\nconst globalValue = 1\nfunc apply(ctx HookContext) HookContext { return ctx }"},
		{"unknown package call", "package hook\nimport \"strings\"\nfunc apply(ctx HookContext) HookContext { strings.Nope(\"x\"); return ctx }"},
	}
	for _, testCase := range rejected {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := Compile(HookSpec{Name: "bad", Phase: PhaseResponse, Source: testCase.source})
			if err == nil {
				t.Fatal("unsafe source compiled successfully")
			}
			var compileErr *CompileError
			if !errors.As(err, &compileErr) {
				t.Fatalf("error type = %T, want *CompileError: %v", err, err)
			}
		})
	}
	allowed := "package hook\nimport \"strings\"\nfunc apply(ctx HookContext) HookContext {\n\tctx.Response.Body = strings.ReplaceAll(ctx.Response.Body, \"a\", \"b\")\n\treturn ctx\n}"
	if _, err := Compile(HookSpec{Name: "ok", Phase: PhaseResponse, Source: allowed}); err != nil {
		t.Fatalf("safe hook rejected: %v", err)
	}
}

func TestHookInfiniteLoopStopsAtStepBudget(t *testing.T) {
	compiled := compileTestHook(t, "package hook\nfunc apply(ctx HookContext) HookContext {\n\tfor {\n\t}\n\treturn ctx\n}")
	input := HookContext{Phase: PhaseResponse, Response: HookResponse{Status: 200, Body: "original"}}
	start := time.Now()
	output, trace, err := compiled.Run(context.Background(), input)
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, ErrStepLimit) && !errors.Is(err, ErrTimeout) {
		t.Fatalf("infinite loop error = %v", err)
	}
	if trace.Steps > MaxSteps {
		t.Fatalf("steps = %d, want <= %d", trace.Steps, MaxSteps)
	}
	if output.Response.Body != "original" {
		t.Fatalf("fail-open output body = %q", output.Response.Body)
	}
	if elapsed > time.Second {
		t.Fatalf("infinite loop took %s", elapsed)
	}
	small := compileTestHook(t, "package hook\nfunc apply(ctx HookContext) HookContext {\n\tfor {\n\t}\n\treturn ctx\n}", HookLimits{MaxSteps: 50})
	_, trace, err = small.Run(context.Background(), input)
	if !errors.Is(err, ErrStepLimit) {
		t.Fatalf("small step limit error = %v, want ErrStepLimit", err)
	}
	if trace.Steps > 50 {
		t.Fatalf("small step count = %d, want <= 50", trace.Steps)
	}
}

func TestHookReplaceAllMemoryPrechargeHaltsExpansion(t *testing.T) {
	source := `package hook
import "strings"
func apply(ctx HookContext) HookContext {
	ctx.Response.Body = strings.ReplaceAll(ctx.Response.Body, "a", strings.Repeat("b", 1024))
	return ctx
}`
	compiled := compileTestHook(t, source)
	input := HookContext{
		Phase:    PhaseResponse,
		Response: HookResponse{Status: 200, Body: strings.Repeat("a", 1<<20)},
	}
	output, trace, err := compiled.Run(context.Background(), input)
	if !errors.Is(err, ErrMemoryLimit) && !errors.Is(err, ErrStringLimit) {
		t.Fatalf("expansion error = %v, want memory or string limit", err)
	}
	if output.Response.Body != input.Response.Body {
		t.Fatal("failed hook did not fail open to the original body")
	}
	if trace.MemoryBytes > MaxMemoryBytes {
		t.Fatalf("memory = %d, want <= %d", trace.MemoryBytes, MaxMemoryBytes)
	}
}

func TestHookFloatIntComparisonAndTrace(t *testing.T) {
	source := `package hook
import "strings"
func apply(ctx HookContext) HookContext {
	if 1.5 == 1 {
		ctx.Response.Body = "bad"
		return ctx
	}
	ctx.Response.Body = strings.ReplaceAll(ctx.Response.Body, "old", "new")
	ctx.Response.Headers["X-Hook"] = "applied"
	return ctx
}`
	compiled := compileTestHook(t, source)
	input := HookContext{
		Phase:    PhaseResponse,
		Response: HookResponse{Status: 200, Headers: map[string]string{}, Body: "old-body"},
	}
	output, trace, err := compiled.Run(context.Background(), input)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if output.Response.Body != "new-body" || output.Response.Headers["X-Hook"] != "applied" {
		t.Fatalf("output = %+v", output)
	}
	if output.Request.Headers == nil || output.Response.Headers == nil {
		t.Fatal("headers must not become nil")
	}
	if len(trace.Entries) == 0 {
		t.Fatal("trace has no entries")
	}
	for _, entry := range trace.Entries {
		if entry.Line <= 0 || entry.Statement == "" {
			t.Fatalf("trace entry = %+v", entry)
		}
	}
	if trace.Steps == 0 || trace.Steps > MaxSteps {
		t.Fatalf("trace steps = %d", trace.Steps)
	}
}

func TestHookMapRangeIsDeterministicAndBounded(t *testing.T) {
	source := `package hook
func apply(ctx HookContext) HookContext {
	order := ""
	for key := range ctx.Response.Headers {
		order = order + key + ","
	}
	ctx.Response.Body = order
	return ctx
}`
	compiled := compileTestHook(t, source)
	input := HookContext{
		Phase: PhaseResponse,
		Response: HookResponse{
			Status: 200,
			Headers: map[string]string{
				"Zebra":  "1",
				"Alpha":  "2",
				"Middle": "3",
			},
		},
	}
	firstOutput, _, err := compiled.Run(context.Background(), input)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if firstOutput.Response.Body != "Alpha,Middle,Zebra," {
		t.Fatalf("map range order = %q", firstOutput.Response.Body)
	}
	for range 5 {
		nextOutput, _, nextErr := compiled.Run(context.Background(), input)
		if nextErr != nil || nextOutput.Response.Body != firstOutput.Response.Body {
			t.Fatalf("map range not deterministic: %q err=%v", nextOutput.Response.Body, nextErr)
		}
	}
	manyHeaders := map[string]string{}
	for index := range 200_000 {
		manyHeaders["k"+strconv.Itoa(index)] = "v"
	}
	_, _, err = compiled.Run(context.Background(), HookContext{
		Phase:    PhaseResponse,
		Response: HookResponse{Status: 200, Headers: manyHeaders},
	})
	if !errors.Is(err, ErrMemoryLimit) && !errors.Is(err, ErrStepLimit) {
		t.Fatalf("large range error = %v, want memory or step limit", err)
	}
}

func TestHookRecursionDepthAndContextTimeout(t *testing.T) {
	recursive := `package hook
func recurse(depth int) int {
	return recurse(depth + 1)
}
func apply(ctx HookContext) HookContext {
	recurse(0)
	return ctx
}`
	compiled := compileTestHook(t, recursive, HookLimits{MaxRecursionDepth: 8})
	input := HookContext{Phase: PhaseResponse, Response: HookResponse{Status: 200, Body: "kept"}}
	output, _, err := compiled.Run(context.Background(), input)
	if !errors.Is(err, ErrRecursionLimit) {
		t.Fatalf("recursion error = %v, want ErrRecursionLimit", err)
	}
	if output.Response.Body != "kept" {
		t.Fatal("recursion failure did not preserve the original context")
	}
	normal := compileTestHook(t, "package hook\nfunc apply(ctx HookContext) HookContext { return ctx }")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, timeoutErr := normal.Run(cancelled, input); !errors.Is(timeoutErr, ErrTimeout) {
		t.Fatalf("cancelled context error = %v, want ErrTimeout", timeoutErr)
	}
	deadlineContext, cancelDeadline := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelDeadline()
	if _, _, timeoutErr := normal.Run(deadlineContext, input); !errors.Is(timeoutErr, ErrTimeout) {
		t.Fatalf("expired deadline error = %v, want ErrTimeout", timeoutErr)
	}
}

func TestHookBytesRegexpBase64AndJSONSubset(t *testing.T) {
	source := `package hook
import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)
func apply(ctx HookContext) HookContext {
	body := string(bytes.ReplaceAll([]byte(ctx.Response.Body), []byte("cat"), []byte("dog")))
	pattern := regexp.MustCompile("d.g")
	if pattern.MatchString(body) {
		body = pattern.ReplaceAllString(body, "animal")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(body))
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ctx
	}
	data, marshalErr := json.Marshal(map[string]string{"body": strings.ToUpper(string(decoded))})
	if marshalErr != nil {
		return ctx
	}
	ctx.Response.Body = string(data)
	return ctx
}`
	compiled := compileTestHook(t, source)
	input := HookContext{Phase: PhaseResponse, Response: HookResponse{Status: 200, Body: "cat-value"}}
	output, _, err := compiled.Run(context.Background(), input)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if output.Response.Body != `{"body":"ANIMAL-VALUE"}` {
		t.Fatalf("body = %q", output.Response.Body)
	}
}
