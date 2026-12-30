package llmrec

import (
	"context"
	"encoding/json"
	"iter"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
	"github.com/google/uuid"
)

func TestContextTelemetrySectionBytesWithoutContent(t *testing.T) {
	request := llm.CompletionRequest{
		System:          []string{"SECRET_STATIC_TEXT", "SECRET_DYNAMIC_TEXT"},
		DynamicBoundary: 1,
		Tools: []llm.ToolSchema{{
			Name:        "probe",
			Description: "SECRET_TOOL_DESCRIPTION",
			InputSchema: map[string]any{"type": "object"},
		}},
		Messages: []llm.Message{
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("SECRET_MESSAGE")}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type: llm.BlockToolUse, Name: "probe", Input: json.RawMessage(`{"key":"value"}`),
			}}},
			{Role: llm.RoleUser, Content: []llm.ContentBlock{{
				Type: llm.BlockToolResult, ToolUseID: "call-1",
				Content: []llm.ContentBlock{llm.TextBlock("SECRET_RESULT")},
			}}},
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("SECRET_LAST")}},
		},
	}
	row := buildContextTelemetryRow("42", "worker", "model-x", request, llm.Usage{
		InputTokens: 100, CacheReadTokens: 40,
	})
	if row.TaskID != 42 || row.Role != "worker" || row.Model != "model-x" {
		t.Fatalf("row identity=%+v", row)
	}
	if row.SystemStaticBytes != len("SECRET_STATIC_TEXT") ||
		row.SystemDynamicBytes != len("SECRET_DYNAMIC_TEXT") {
		t.Fatalf("system bytes static=%d dynamic=%d", row.SystemStaticBytes, row.SystemDynamicBytes)
	}
	toolsJSON, err := json.Marshal(request.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if row.ToolsBytes != len(toolsJSON) || row.ToolCount != 1 {
		t.Fatalf("tools bytes=%d count=%d want %d and 1", row.ToolsBytes, row.ToolCount, len(toolsJSON))
	}
	wantMessagesBytes := len("SECRET_MESSAGE") + len("probe") + len(`{"key":"value"}`) + len("SECRET_LAST")
	if row.MessagesBytes != wantMessagesBytes || row.ToolResultBytes != len("SECRET_RESULT") {
		t.Fatalf("messages bytes=%d tool_result=%d want %d and %d",
			row.MessagesBytes, row.ToolResultBytes, wantMessagesBytes, len("SECRET_RESULT"))
	}
	if row.LastMessageBytes != len("SECRET_LAST") || row.MessageCount != 4 {
		t.Fatalf("last message bytes=%d count=%d", row.LastMessageBytes, row.MessageCount)
	}
	if row.InputTokens != 100 || row.CacheReadTokens != 40 {
		t.Fatalf("token usage input=%d cache_read=%d", row.InputTokens, row.CacheReadTokens)
	}
	encoded, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SECRET_STATIC_TEXT", "SECRET_DYNAMIC_TEXT", "SECRET_MESSAGE", "SECRET_RESULT", "SECRET_LAST", "SECRET_TOOL_DESCRIPTION"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("telemetry row contains prompt content %q: %s", forbidden, encoded)
		}
	}
}

func TestContextTelemetrySummaryPercentilesSharesAndRatios(t *testing.T) {
	rows := []ContextTelemetryRow{
		{TaskID: 7, Role: "worker", Model: "m", SystemStaticBytes: 10, InputTokens: 100, CacheReadTokens: 50},
		{TaskID: 7, Role: "worker", Model: "m", SystemDynamicBytes: 20, ToolsBytes: 10, InputTokens: 200, CacheReadTokens: 100},
		{TaskID: 8, Role: "worker", Model: "m", MessagesBytes: 30, ToolResultBytes: 10, InputTokens: 300, CacheReadTokens: 0},
		{TaskID: 8, Role: "worker", Model: "m", ToolResultBytes: 50, InputTokens: 400, CacheReadTokens: 200},
	}
	summary := summarizeContextRows(rows, true)
	if !summary.Enabled || summary.Calls != 4 {
		t.Fatalf("enabled=%v calls=%d", summary.Enabled, summary.Calls)
	}
	if math.Abs(summary.InputBytes.P50-35) > 1e-9 ||
		math.Abs(summary.InputBytes.P90-47) > 1e-9 ||
		math.Abs(summary.InputBytes.P99-49.7) > 1e-9 {
		t.Fatalf("percentiles=%+v want p50=35 p90=47 p99=49.7", summary.InputBytes)
	}
	shares := summary.SectionShares
	const totalBytes = 130.0
	checks := []struct {
		name string
		got  float64
		want float64
	}{
		{"system_static", shares.SystemStatic, 10 / totalBytes},
		{"system_dynamic", shares.SystemDynamic, 20 / totalBytes},
		{"tools", shares.Tools, 10 / totalBytes},
		{"messages", shares.Messages, 30 / totalBytes},
		{"tool_result", shares.ToolResult, 60 / totalBytes},
	}
	for _, check := range checks {
		if math.Abs(check.got-check.want) > 1e-9 {
			t.Errorf("%s share=%v want %v", check.name, check.got, check.want)
		}
	}
	if len(summary.Ratios) != 1 {
		t.Fatalf("ratios=%+v", summary.Ratios)
	}
	if summary.Ratios[0].Role != "worker" || summary.Ratios[0].Model != "m" ||
		summary.Ratios[0].Calls != 4 || math.Abs(summary.Ratios[0].CacheReadRatio-0.35) > 1e-9 {
		t.Fatalf("ratio=%+v", summary.Ratios[0])
	}
	if len(summary.TopTasks) != 2 || summary.TopTasks[0].TaskID != 8 || summary.TopTasks[1].TaskID != 7 {
		t.Fatalf("top tasks=%+v", summary.TopTasks)
	}
	if summary.TopTasks[0].TotalInputBytes != 90 || math.Abs(summary.TopTasks[0].CacheReadRatio-200.0/700.0) > 1e-9 {
		t.Fatalf("top task 8=%+v", summary.TopTasks[0])
	}
	if summary.TopTasks[1].TotalInputBytes != 40 || math.Abs(summary.TopTasks[1].CacheReadRatio-0.5) > 1e-9 {
		t.Fatalf("top task 7=%+v", summary.TopTasks[1])
	}
	empty := summarizeContextRows(nil, false)
	if empty.Enabled || empty.Calls != 0 || empty.Ratios == nil || empty.TopTasks == nil {
		t.Fatalf("empty summary=%+v", empty)
	}
}

func TestContextTelemetryFlagOnlyEnabledForOne(t *testing.T) {
	for _, testCase := range []struct {
		value string
		want  bool
	}{
		{"1", true},
		{" 1 ", true},
		{"true", false},
		{"0", false},
		{"", false},
	} {
		t.Setenv("IMTREX_CONTEXT_TELEMETRY", testCase.value)
		if got := contextTelemetryEnabled(); got != testCase.want {
			t.Errorf("IMTREX_CONTEXT_TELEMETRY=%q enabled=%v want %v", testCase.value, got, testCase.want)
		}
	}
}

type contextTelemetryProvider struct{}

func (contextTelemetryProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (contextTelemetryProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("answer")},
	}, "stop", llm.Usage{
		InputTokens: 100, OutputTokens: 10, CacheReadTokens: 40, CacheWriteTokens: 5,
	}, nil
}

func TestContextTelemetryDatabaseWritesOnlyWhenEnabled(t *testing.T) {
	pg := openContextTestDB(t)
	role := "ctx-test-" + uuid.NewString()
	model := "ctx-model-" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM llm_context WHERE role=$1`, role)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE worker=$1`, role)
	})

	request := llm.CompletionRequest{
		System:          []string{"STATIC_PROMPT", "DYNAMIC_PROMPT"},
		DynamicBoundary: 1,
		Messages:        []llm.Message{llm.UserText("hello secret")},
	}
	recorder := Wrap(contextTelemetryProvider{}, pg, model, "profile", "", "", func() bool { return false })
	ctx := WithWorker(WithTaskID(context.Background(), "42"), role)

	t.Setenv("IMTREX_CONTEXT_TELEMETRY", "0")
	if _, _, _, err := recorder.Complete(ctx, request); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pg.QueryRow(`SELECT count(*) FROM llm_context WHERE role=$1`, role).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("rows written while flag off = %d", count)
	}

	t.Setenv("IMTREX_CONTEXT_TELEMETRY", "1")
	if _, _, _, err := recorder.Complete(ctx, request); err != nil {
		t.Fatal(err)
	}
	var taskID int64
	var roleValue, modelValue string
	var staticBytes, dynamicBytes, messageBytes, inputTokens, cacheReadTokens int
	err := pg.QueryRow(`SELECT task_id, role, model, system_static_bytes, system_dynamic_bytes, messages_bytes, input_tokens, cache_read_tokens
FROM llm_context WHERE role=$1`, role).Scan(&taskID, &roleValue, &modelValue, &staticBytes, &dynamicBytes, &messageBytes, &inputTokens, &cacheReadTokens)
	if err != nil {
		t.Fatal(err)
	}
	if taskID != 42 || roleValue != role || modelValue != model ||
		staticBytes != len("STATIC_PROMPT") || dynamicBytes != len("DYNAMIC_PROMPT") ||
		messageBytes != len("hello secret") || inputTokens != 100 || cacheReadTokens != 40 {
		t.Fatalf("stored row task=%d role=%q model=%q static=%d dynamic=%d messages=%d input=%d cache=%d",
			taskID, roleValue, modelValue, staticBytes, dynamicBytes, messageBytes, inputTokens, cacheReadTokens)
	}
	summary, err := ContextSummaryFor(pg)
	if err != nil {
		t.Fatal(err)
	}
	foundRatio := false
	for _, ratio := range summary.Ratios {
		if ratio.Role == role && ratio.Model == model {
			foundRatio = true
			if ratio.CacheReadRatio != 0.4 {
				t.Fatalf("cache_read_ratio=%v want 0.4", ratio.CacheReadRatio)
			}
		}
	}
	if !foundRatio {
		t.Fatalf("summary ratios missing %s/%s: %+v", role, model, summary.Ratios)
	}
	if summary.InputBytes.P50 > summary.InputBytes.P90 || summary.InputBytes.P90 > summary.InputBytes.P99 {
		t.Fatalf("percentiles not ordered: %+v", summary.InputBytes)
	}
}

func TestPricingProfileRoundTripPreserveAndClear(t *testing.T) {
	pg := openContextTestDB(t)
	profileID, err := pg.SaveProfile(&db.LLMProfile{
		Name: "price-" + uuid.NewString(), Format: "openai", Model: "m", APIKey: "k",
		InputPricePer1M: floatPtr(1.5), OutputPricePer1M: floatPtr(8),
		CacheReadPricePer1M: floatPtr(0), CacheWritePricePer1M: floatPtr(2.25),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID) })

	loaded, err := pg.ProfileByID(profileID)
	if err != nil || loaded == nil {
		t.Fatalf("ProfileByID: %v %v", loaded, err)
	}
	assertPrices(t, "insert", loaded, floatPtr(1.5), floatPtr(8), floatPtr(0), floatPtr(2.25))
	list, err := pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var listed *db.LLMProfile
	for _, profile := range list {
		if profile.ID == profileID {
			listed = profile
		}
	}
	if listed == nil {
		t.Fatal("profile missing from ListProfiles")
	}
	assertPrices(t, "list", listed, floatPtr(1.5), floatPtr(8), floatPtr(0), floatPtr(2.25))

	// Omitted prices (nil pointers) keep the stored values on update.
	loaded.APIKey = ""
	loaded.InputPricePer1M = nil
	loaded.OutputPricePer1M = nil
	loaded.CacheReadPricePer1M = nil
	loaded.CacheWritePricePer1M = nil
	if _, err := pg.SaveProfile(loaded); err != nil {
		t.Fatal(err)
	}
	preserved, err := pg.ProfileByID(profileID)
	if err != nil {
		t.Fatal(err)
	}
	assertPrices(t, "omitted update", preserved, floatPtr(1.5), floatPtr(8), floatPtr(0), floatPtr(2.25))

	// Negative clears to unset; omitted keeps; non-negative (including 0) sets.
	preserved.InputPricePer1M = floatPtr(-1)
	preserved.OutputPricePer1M = nil
	preserved.CacheReadPricePer1M = floatPtr(0)
	preserved.CacheWritePricePer1M = floatPtr(3.5)
	if _, err := pg.SaveProfile(preserved); err != nil {
		t.Fatal(err)
	}
	cleared, err := pg.ProfileByID(profileID)
	if err != nil {
		t.Fatal(err)
	}
	assertPrices(t, "negative update", cleared, nil, floatPtr(8), floatPtr(0), floatPtr(3.5))

	cleared.APIKey = "k2"
	cleared.OutputPricePer1M = floatPtr(-0.01)
	if _, err := pg.SaveProfile(cleared); err != nil {
		t.Fatal(err)
	}
	reloaded, err := pg.ProfileByID(profileID)
	if err != nil {
		t.Fatal(err)
	}
	assertPrices(t, "keyed negative update", reloaded, nil, nil, floatPtr(0), floatPtr(3.5))

	negativeCreateID, err := pg.SaveProfile(&db.LLMProfile{
		Name: "price-neg-" + uuid.NewString(), Format: "openai", Model: "m", APIKey: "k",
		InputPricePer1M: floatPtr(-5),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, negativeCreateID) })
	negativeCreate, err := pg.ProfileByID(negativeCreateID)
	if err != nil {
		t.Fatal(err)
	}
	assertPrices(t, "negative create", negativeCreate, nil, nil, nil, nil)
}

func openContextTestDB(t *testing.T) *db.DB {
	t.Helper()
	if dsn := strings.TrimSpace(os.Getenv("IMTREX_PG_DSN")); dsn != "" {
		pg, err := db.Open(dsn)
		if err != nil {
			t.Skipf("postgres unavailable (%v) - skipping", err)
		}
		t.Cleanup(func() { _ = pg.Close() })
		return pg
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func floatPtr(value float64) *float64 { return &value }

func assertPrices(t *testing.T, label string, profile *db.LLMProfile, input, output, cacheRead, cacheWrite *float64) {
	t.Helper()
	checks := []struct {
		name string
		got  *float64
		want *float64
	}{
		{"input_price_per_1m", profile.InputPricePer1M, input},
		{"output_price_per_1m", profile.OutputPricePer1M, output},
		{"cache_read_price_per_1m", profile.CacheReadPricePer1M, cacheRead},
		{"cache_write_price_per_1m", profile.CacheWritePricePer1M, cacheWrite},
	}
	for _, check := range checks {
		switch {
		case check.got == nil && check.want == nil:
		case check.got == nil || check.want == nil:
			t.Errorf("%s %s=%v want %v", label, check.name, check.got, check.want)
		case *check.got != *check.want:
			t.Errorf("%s %s=%v want %v", label, check.name, *check.got, *check.want)
		}
	}
}
