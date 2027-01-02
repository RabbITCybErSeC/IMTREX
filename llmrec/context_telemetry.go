package llmrec

import (
	"encoding/json"
	"log"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/llm"
)

const contextTelemetryEnv = "IMTREX_CONTEXT_TELEMETRY"

// ContextTelemetryRow is one LLM call's section byte sizes and token/cache
// counts. It carries no prompt or message content.
type ContextTelemetryRow struct {
	ID                 string    `json:"id,omitempty"`
	TaskID             string    `json:"task_id,omitempty"`
	Role               string    `json:"role"`
	Model              string    `json:"model"`
	SystemStaticBytes  int       `json:"system_static_bytes"`
	SystemDynamicBytes int       `json:"system_dynamic_bytes"`
	ToolsBytes         int       `json:"tools_bytes"`
	MessagesBytes      int       `json:"messages_bytes"`
	ToolResultBytes    int       `json:"tool_result_bytes"`
	LastMessageBytes   int       `json:"last_message_bytes"`
	ToolCount          int       `json:"tool_count"`
	MessageCount       int       `json:"message_count"`
	InputTokens        int       `json:"input_tokens"`
	CacheReadTokens    int       `json:"cache_read_tokens"`
	CreatedAt          time.Time `json:"created_at"`
}

// ContextSummary is the aggregate view returned by GET /api/llm/context/summary.
type ContextSummary struct {
	Enabled       bool                 `json:"enabled"`
	Calls         int                  `json:"calls"`
	InputBytes    ContextPercentiles   `json:"input_bytes"`
	SectionShares ContextSectionShares `json:"section_shares"`
	Ratios        []ContextModelUsage  `json:"ratios"`
	TopTasks      []ContextTaskUsage   `json:"top_tasks"`
}

type ContextPercentiles struct {
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P99 float64 `json:"p99"`
}

type ContextSectionShares struct {
	SystemStatic  float64 `json:"system_static"`
	SystemDynamic float64 `json:"system_dynamic"`
	Tools         float64 `json:"tools"`
	Messages      float64 `json:"messages"`
	ToolResult    float64 `json:"tool_result"`
}

type ContextModelUsage struct {
	Role            string  `json:"role"`
	Model           string  `json:"model"`
	Calls           int     `json:"calls"`
	InputTokens     int     `json:"input_tokens"`
	CacheReadTokens int     `json:"cache_read_tokens"`
	CacheReadRatio  float64 `json:"cache_read_ratio"`
}

type ContextTaskUsage struct {
	TaskID          string  `json:"task_id"`
	Calls           int     `json:"calls"`
	TotalInputBytes int64   `json:"total_input_bytes"`
	InputTokens     int     `json:"input_tokens"`
	CacheReadTokens int     `json:"cache_read_tokens"`
	CacheReadRatio  float64 `json:"cache_read_ratio"`
}

func contextTelemetryEnabled() bool {
	return strings.TrimSpace(os.Getenv(contextTelemetryEnv)) == "1"
}

func buildContextTelemetryRow(taskID, role, model string, request llm.CompletionRequest, usage llm.Usage) ContextTelemetryRow {
	staticBytes, dynamicBytes := systemSectionBytes(request.System, request.DynamicBoundary)
	messagesBytes, toolResultBytes, lastMessageBytes := messageSectionBytes(request.Messages)
	return ContextTelemetryRow{
		TaskID:             strings.TrimSpace(taskID),
		Role:               role,
		Model:              model,
		SystemStaticBytes:  staticBytes,
		SystemDynamicBytes: dynamicBytes,
		ToolsBytes:         toolsSectionBytes(request.Tools),
		MessagesBytes:      messagesBytes,
		ToolResultBytes:    toolResultBytes,
		LastMessageBytes:   lastMessageBytes,
		ToolCount:          len(request.Tools),
		MessageCount:       len(request.Messages),
		InputTokens:        usage.InputTokens,
		CacheReadTokens:    usage.CacheReadTokens,
	}
}

func systemSectionBytes(segments []string, boundary int) (staticBytes, dynamicBytes int) {
	if len(segments) == 0 {
		return 0, 0
	}
	if boundary <= 0 || boundary >= len(segments) {
		return joinedPromptBytes(segments), 0
	}
	return joinedPromptBytes(segments[:boundary]), joinedPromptBytes(segments[boundary:])
}

func joinedPromptBytes(segments []string) int {
	parts := make([]string, 0, len(segments))
	for _, segment := range segments {
		trimmed := strings.TrimSpace(segment)
		if trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return len(strings.Join(parts, "\n\n"))
}

func toolsSectionBytes(tools []llm.ToolSchema) int {
	if len(tools) == 0 {
		return 0
	}
	encoded, err := json.Marshal(tools)
	if err != nil {
		return 0
	}
	return len(encoded)
}

func messageSectionBytes(messages []llm.Message) (messagesBytes, toolResultBytes, lastMessageBytes int) {
	for index, message := range messages {
		for _, block := range message.Content {
			size := contentBlockBytes(block)
			if block.Type == llm.BlockToolResult {
				toolResultBytes += size
			} else {
				messagesBytes += size
			}
			if index == len(messages)-1 {
				lastMessageBytes += size
			}
		}
	}
	return messagesBytes, toolResultBytes, lastMessageBytes
}

func contentBlockBytes(block llm.ContentBlock) int {
	switch block.Type {
	case llm.BlockText:
		return len(block.Text)
	case llm.BlockThinking:
		return len(block.Thinking)
	case llm.BlockToolUse:
		return len(block.Name) + len(block.Input)
	case llm.BlockToolResult:
		total := 0
		for _, inner := range block.Content {
			total += contentBlockBytes(inner)
		}
		return total
	default:
		encoded, err := json.Marshal(block)
		if err != nil {
			return 0
		}
		return len(encoded)
	}
}

func (recorder *Recorder) recordContext(taskID, worker string, request llm.CompletionRequest, usage llm.Usage) {
	if recorder.pg == nil || !contextTelemetryEnabled() {
		return
	}
	row := buildContextTelemetryRow(taskID, worker, recorder.model, request, usage)
	if err := insertContextTelemetry(recorder.pg, &row); err != nil {
		log.Printf("[llmrec] context telemetry insert: %v", err)
	}
}

func insertContextTelemetry(pg *db.Store, row *ContextTelemetryRow) error {
	return pg.InsertLLMContext(db.LLMContextRecord{
		TaskID: row.TaskID, Role: row.Role, Model: row.Model,
		SystemStaticBytes: row.SystemStaticBytes, SystemDynamicBytes: row.SystemDynamicBytes,
		ToolsBytes: row.ToolsBytes, MessagesBytes: row.MessagesBytes,
		ToolResultBytes: row.ToolResultBytes, LastMessageBytes: row.LastMessageBytes,
		ToolCount: row.ToolCount, MessageCount: row.MessageCount,
		InputTokens: row.InputTokens, CacheReadTokens: row.CacheReadTokens,
	})
}

func ContextSummaryFor(pg *db.Store) (ContextSummary, error) {
	summary := ContextSummary{
		Enabled:  contextTelemetryEnabled(),
		Ratios:   []ContextModelUsage{},
		TopTasks: []ContextTaskUsage{},
	}
	if pg == nil {
		return summary, nil
	}
	records, err := pg.ListLLMContextRecords()
	if err != nil {
		return summary, err
	}
	telemetryRows := make([]ContextTelemetryRow, 0, len(records))
	for _, record := range records {
		telemetryRows = append(telemetryRows, ContextTelemetryRow{
			ID: record.ID, TaskID: record.TaskID, Role: record.Role, Model: record.Model,
			SystemStaticBytes: record.SystemStaticBytes, SystemDynamicBytes: record.SystemDynamicBytes,
			ToolsBytes: record.ToolsBytes, MessagesBytes: record.MessagesBytes,
			ToolResultBytes: record.ToolResultBytes, LastMessageBytes: record.LastMessageBytes,
			ToolCount: record.ToolCount, MessageCount: record.MessageCount,
			InputTokens: record.InputTokens, CacheReadTokens: record.CacheReadTokens,
			CreatedAt: record.CreatedAt,
		})
	}
	summary = summarizeContextRows(telemetryRows, contextTelemetryEnabled())
	return summary, nil
}

func summarizeContextRows(rows []ContextTelemetryRow, enabled bool) ContextSummary {
	summary := ContextSummary{
		Enabled:  enabled,
		Calls:    len(rows),
		Ratios:   []ContextModelUsage{},
		TopTasks: []ContextTaskUsage{},
	}
	if len(rows) == 0 {
		return summary
	}
	inputSizes := make([]int64, 0, len(rows))
	var staticTotal, dynamicTotal, toolsTotal, messagesTotal, toolResultTotal int64
	type ratioKey struct {
		role  string
		model string
	}
	ratios := map[ratioKey]*ContextModelUsage{}
	tasks := map[string]*ContextTaskUsage{}
	for _, row := range rows {
		total := int64(row.SystemStaticBytes + row.SystemDynamicBytes + row.ToolsBytes +
			row.MessagesBytes + row.ToolResultBytes)
		inputSizes = append(inputSizes, total)
		staticTotal += int64(row.SystemStaticBytes)
		dynamicTotal += int64(row.SystemDynamicBytes)
		toolsTotal += int64(row.ToolsBytes)
		messagesTotal += int64(row.MessagesBytes)
		toolResultTotal += int64(row.ToolResultBytes)

		key := ratioKey{role: row.Role, model: row.Model}
		ratio := ratios[key]
		if ratio == nil {
			ratio = &ContextModelUsage{Role: row.Role, Model: row.Model}
			ratios[key] = ratio
		}
		ratio.Calls++
		ratio.InputTokens += row.InputTokens
		ratio.CacheReadTokens += row.CacheReadTokens

		if row.TaskID != "" {
			task := tasks[row.TaskID]
			if task == nil {
				task = &ContextTaskUsage{TaskID: row.TaskID}
				tasks[row.TaskID] = task
			}
			task.Calls++
			task.TotalInputBytes += total
			task.InputTokens += row.InputTokens
			task.CacheReadTokens += row.CacheReadTokens
		}
	}
	sort.Slice(inputSizes, func(left, right int) bool { return inputSizes[left] < inputSizes[right] })
	summary.InputBytes = ContextPercentiles{
		P50: contextPercentile(inputSizes, 0.50),
		P90: contextPercentile(inputSizes, 0.90),
		P99: contextPercentile(inputSizes, 0.99),
	}
	allSectionBytes := staticTotal + dynamicTotal + toolsTotal + messagesTotal + toolResultTotal
	summary.SectionShares = ContextSectionShares{
		SystemStatic:  sectionShare(staticTotal, allSectionBytes),
		SystemDynamic: sectionShare(dynamicTotal, allSectionBytes),
		Tools:         sectionShare(toolsTotal, allSectionBytes),
		Messages:      sectionShare(messagesTotal, allSectionBytes),
		ToolResult:    sectionShare(toolResultTotal, allSectionBytes),
	}
	for _, ratio := range ratios {
		ratio.CacheReadRatio = cacheReadRatio(ratio.CacheReadTokens, ratio.InputTokens)
		summary.Ratios = append(summary.Ratios, *ratio)
	}
	sort.Slice(summary.Ratios, func(left, right int) bool {
		if summary.Ratios[left].Calls != summary.Ratios[right].Calls {
			return summary.Ratios[left].Calls > summary.Ratios[right].Calls
		}
		if summary.Ratios[left].Role != summary.Ratios[right].Role {
			return summary.Ratios[left].Role < summary.Ratios[right].Role
		}
		return summary.Ratios[left].Model < summary.Ratios[right].Model
	})
	for _, task := range tasks {
		task.CacheReadRatio = cacheReadRatio(task.CacheReadTokens, task.InputTokens)
		summary.TopTasks = append(summary.TopTasks, *task)
	}
	sort.Slice(summary.TopTasks, func(left, right int) bool {
		if summary.TopTasks[left].TotalInputBytes != summary.TopTasks[right].TotalInputBytes {
			return summary.TopTasks[left].TotalInputBytes > summary.TopTasks[right].TotalInputBytes
		}
		return summary.TopTasks[left].TaskID < summary.TopTasks[right].TaskID
	})
	if len(summary.TopTasks) > 10 {
		summary.TopTasks = summary.TopTasks[:10]
	}
	return summary
}

func contextPercentile(sortedValues []int64, fraction float64) float64 {
	if len(sortedValues) == 0 {
		return 0
	}
	if len(sortedValues) == 1 {
		return float64(sortedValues[0])
	}
	position := fraction * float64(len(sortedValues)-1)
	lower := int(math.Floor(position))
	upper := int(math.Ceil(position))
	if lower == upper {
		return float64(sortedValues[lower])
	}
	weight := position - float64(lower)
	return float64(sortedValues[lower])*(1-weight) + float64(sortedValues[upper])*weight
}

func sectionShare(part, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return float64(part) / float64(total)
}

func cacheReadRatio(cacheReadTokens, inputTokens int) float64 {
	if inputTokens <= 0 {
		return 0
	}
	return float64(cacheReadTokens) / float64(inputTokens)
}
