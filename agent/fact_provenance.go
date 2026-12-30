package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// FactSource is the closed provenance enum accepted by record_fact.
type FactSource string

const (
	FactSourceToolOutput FactSource = "tool_output"
	FactSourceTraffic    FactSource = "traffic"
	FactSourceInference  FactSource = "inference"
	FactSourceOperator   FactSource = "operator"
)

const maxEvidenceLines = 20
const shortEvidenceLineRunes = 12

func (source FactSource) Valid() bool {
	switch source {
	case FactSourceToolOutput, FactSourceTraffic, FactSourceInference, FactSourceOperator:
		return true
	}
	return false
}

func ParseFactSource(raw string) (FactSource, error) {
	source := FactSource(strings.ToLower(strings.TrimSpace(raw)))
	if source == "" {
		source = FactSourceInference
	}
	if !source.Valid() {
		return "", fmt.Errorf("source must be one of tool_output, traffic, inference, operator (got %q)", raw)
	}
	return source, nil
}

// ProvenanceResult is the outcome of anti-echo evidence verification.
type ProvenanceResult struct {
	Verified     bool
	ToolResultID string
	Note         string
}

// ToolCallRecord is one paired tool call from a task's recorded activity trace:
// the raw JSON input of the tool_use and the output text of its tool_result.
type ToolCallRecord struct {
	ToolUseID        string
	Tool             string
	Input            string
	Output           string
	IsError          bool
	UseActivityID    int64
	ResultActivityID int64
}

// VerifyEvidenceLines checks whether evidence lines are grounded in one recorded
// non-echoed tool_result. Non-blank trimmed lines are capped at 20; a line shorter
// than 12 characters must match a whole output line. A candidate result is rejected
// when any evidence line also appears in the JSON-decoded input of that tool call
// or any earlier tool call of the same task.
func VerifyEvidenceLines(evidence string, calls []ToolCallRecord) ProvenanceResult {
	lines, note := normalizedEvidenceLines(evidence)
	if note != "" {
		return ProvenanceResult{Note: note}
	}
	echoedLine := ""
	for index := range calls {
		if calls[index].Output == "" {
			continue
		}
		if !outputContainsAllLines(calls[index].Output, lines) {
			continue
		}
		if line := firstEchoedEvidenceLine(lines, calls[:index+1]); line != "" {
			if echoedLine == "" {
				echoedLine = line
			}
			continue
		}
		return ProvenanceResult{Verified: true, ToolResultID: toolResultID(calls[index])}
	}
	if echoedLine != "" {
		return ProvenanceResult{Note: fmt.Sprintf("unverified: evidence line %q also appeared in tool call input (echoed output is rejected)", echoedLine)}
	}
	return ProvenanceResult{Note: "unverified: no recorded tool_result in this task contains every evidence line"}
}

func normalizedEvidenceLines(evidence string) ([]string, string) {
	lines := evidenceLines(evidence)
	if len(lines) == 0 {
		return nil, "unverified: evidence has no non-blank lines"
	}
	if len(lines) > maxEvidenceLines {
		return nil, fmt.Sprintf("unverified: evidence has %d non-blank lines (maximum %d)", len(lines), maxEvidenceLines)
	}
	return lines, ""
}

func evidenceLines(evidence string) []string {
	var lines []string
	for _, rawLine := range strings.Split(evidence, "\n") {
		line := strings.TrimSpace(rawLine)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func outputContainsAllLines(output string, lines []string) bool {
	for _, line := range lines {
		if !outputContainsLine(output, line) {
			return false
		}
	}
	return true
}

func outputContainsLine(output string, line string) bool {
	if utf8.RuneCountInString(line) < shortEvidenceLineRunes {
		for _, outputLine := range strings.Split(output, "\n") {
			if strings.TrimSpace(outputLine) == line {
				return true
			}
		}
		return false
	}
	return strings.Contains(output, line)
}

func firstEchoedEvidenceLine(lines []string, calls []ToolCallRecord) string {
	for _, call := range calls {
		for _, line := range lines {
			if toolInputContainsLine(call.Input, line) {
				return line
			}
		}
	}
	return ""
}

func toolInputContainsLine(input string, line string) bool {
	input = strings.TrimSpace(input)
	if input == "" {
		return false
	}
	var decoded any
	if err := json.Unmarshal([]byte(input), &decoded); err == nil {
		return decodedValueContainsLine(decoded, line)
	}
	return strings.Contains(input, line)
}

func decodedValueContainsLine(value any, line string) bool {
	switch typed := value.(type) {
	case string:
		return strings.Contains(typed, line)
	case []any:
		for _, item := range typed {
			if decodedValueContainsLine(item, line) {
				return true
			}
		}
	case map[string]any:
		for _, item := range typed {
			if decodedValueContainsLine(item, line) {
				return true
			}
		}
	}
	return false
}

func toolResultID(call ToolCallRecord) string {
	if call.ResultActivityID > 0 {
		return strconv.FormatInt(call.ResultActivityID, 10)
	}
	if call.ToolUseID != "" {
		return call.ToolUseID
	}
	if call.UseActivityID > 0 {
		return strconv.FormatInt(call.UseActivityID, 10)
	}
	return ""
}

func verifyEvidenceAgainstResult(evidence string, calls []ToolCallRecord, resultID string) ProvenanceResult {
	lines, note := normalizedEvidenceLines(evidence)
	if note != "" {
		return ProvenanceResult{Note: note}
	}
	for index := range calls {
		if calls[index].Output == "" {
			continue
		}
		if toolResultID(calls[index]) != resultID && calls[index].ToolUseID != resultID {
			continue
		}
		if !outputContainsAllLines(calls[index].Output, lines) {
			return ProvenanceResult{Note: "unverified: the tied tool_result does not contain every evidence line"}
		}
		if line := firstEchoedEvidenceLine(lines, calls[:index+1]); line != "" {
			return ProvenanceResult{Note: fmt.Sprintf("unverified: evidence line %q also appeared in tool call input (echoed output is rejected)", line)}
		}
		return ProvenanceResult{Verified: true, ToolResultID: toolResultID(calls[index])}
	}
	return ProvenanceResult{Note: "unverified: the tied tool_result was not found in this task"}
}

func toolCallRecords(activities []db.Activity) []ToolCallRecord {
	records := []ToolCallRecord{}
	indexByCall := map[string]int{}
	for _, activity := range activities {
		key := activity.Worker + "\x00" + activity.ToolUseID
		switch activity.Kind {
		case "tool_use":
			record := ToolCallRecord{
				ToolUseID:     activity.ToolUseID,
				Tool:          activity.Tool,
				Input:         activity.Detail,
				UseActivityID: activity.ID,
			}
			if activity.ToolUseID != "" {
				if _, exists := indexByCall[key]; !exists {
					indexByCall[key] = len(records)
				}
			}
			records = append(records, record)
		case "tool_result":
			if index, paired := indexByCall[key]; paired {
				records[index].Output = activity.Detail
				records[index].IsError = activity.IsError
				records[index].ResultActivityID = activity.ID
				if records[index].Tool == "" {
					records[index].Tool = activity.Tool
				}
				delete(indexByCall, key)
				continue
			}
			records = append(records, ToolCallRecord{
				ToolUseID:        activity.ToolUseID,
				Tool:             activity.Tool,
				Output:           activity.Detail,
				IsError:          activity.IsError,
				ResultActivityID: activity.ID,
			})
		}
	}
	return records
}

func loadToolCallRecords(store *db.ExplorationStore) ([]ToolCallRecord, error) {
	if store == nil {
		return nil, fmt.Errorf("task context unavailable")
	}
	activities, err := store.ToolCallActivities()
	if err != nil {
		return nil, err
	}
	return toolCallRecords(activities), nil
}

func (t *ToolSet) toolCallRecordsForNode(node *db.Node) ([]ToolCallRecord, error) {
	if node != nil && node.Inherited && node.SourceTaskID > 0 && t.ts != nil {
		if sources, err := t.ts.DirectSourceStores(); err == nil {
			for _, source := range sources {
				if source.Task.TaskID == node.SourceTaskID {
					return loadToolCallRecords(source.Store)
				}
			}
		}
	}
	return loadToolCallRecords(t.ts)
}

func factVerification(store *db.ExplorationStore, source FactSource, evidence string) (toolResultID string, verified bool, note string) {
	if source != FactSourceToolOutput {
		return "", false, "unverified: source=" + string(source) + " is not verified against tool output"
	}
	calls, err := loadToolCallRecords(store)
	if err != nil {
		return "", false, "unverified: tool call history could not be read: " + err.Error()
	}
	result := VerifyEvidenceLines(evidence, calls)
	return result.ToolResultID, result.Verified, result.Note
}

func factOrigin(worker string) string {
	origin := strings.TrimSpace(worker)
	if origin == "" {
		return "worker"
	}
	return origin
}

func hintOrigin(worker string) string {
	origin := strings.TrimSpace(worker)
	if origin == "" {
		return "human"
	}
	return origin
}
