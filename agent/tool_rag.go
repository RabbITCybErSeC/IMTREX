package agent

import (
	"math"
	"os"
	"sort"
	"strings"
	"unicode"

	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
)

const (
	ToolRAGEnv       = "IMTREX_TOOL_RAG"
	ToolRAGThreshold = 25
	ToolRAGTopK      = 8
)

// toolRAGDocument is one bound tool projected into the lexical BM25 index.
type toolRAGDocument struct {
	termCounts map[string]int
	length     int
}

// toolRAGCandidate is one non-pinned tool ranked against the intent text.
type toolRAGCandidate struct {
	index int
	score float64
}

// toolRAGPinnedNames are core execution, shell, graph write-back and goal
// judgement tools that Tool RAG always retains regardless of lexical score.
var toolRAGPinnedNames = map[string]bool{
	"Bash":             true,
	"Read":             true,
	"Write":            true,
	"Edit":             true,
	"MultiEdit":        true,
	"LS":               true,
	"Glob":             true,
	"Grep":             true,
	"Sleep":            true,
	"sleep":            true,
	"WebFetch":         true,
	"WebSearch":        true,
	"web_search":       true,
	"TodoWrite":        true,
	"AskUserQuestion":  true,
	"TaskList":         true,
	"TaskOutput":       true,
	"TaskStop":         true,
	"Monitor":          true,
	"SearchExtraTools": true,
	"ExecuteExtraTool": true,
	"graph_overview":   true,
	"record_fact":      true,
	"report_finding":   true,
	"insert_assets":    true,
	"add_intent":       true,
	"prove_goal":       true,
}

// ToolRAGEnabled reports whether opt-in Tool RAG is explicitly turned on.
func ToolRAGEnabled() bool {
	return strings.TrimSpace(os.Getenv(ToolRAGEnv)) == "1"
}

// ApplyToolRAG is a read-only projection of the agent's bound tool list. When
// disabled, or when the catalog is at or below ToolRAGThreshold, it returns the
// input unchanged. When enabled for a larger catalog it keeps pinned core tools
// plus the top-K tools ranked by a pure Go BM25 token overlap against intent.
// It never adds, removes capabilities from, or mutates the underlying tools.
func ApplyToolRAG(intent string, tools []actool.CoreTool) []actool.CoreTool {
	if !ToolRAGEnabled() || len(tools) <= ToolRAGThreshold {
		return tools
	}
	scores := scoreToolDocuments(intent, tools)
	pinnedIndexes := make([]int, 0, 8)
	candidates := make([]toolRAGCandidate, 0, len(tools))
	for index, tool := range tools {
		if toolRAGPinnedNames[tool.Name()] {
			pinnedIndexes = append(pinnedIndexes, index)
			continue
		}
		candidates = append(candidates, toolRAGCandidate{index: index, score: scores[index]})
	}
	sort.SliceStable(candidates, func(left, right int) bool {
		if candidates[left].score != candidates[right].score {
			return candidates[left].score > candidates[right].score
		}
		return candidates[left].index < candidates[right].index
	})

	maxKeep := len(tools) - 1 // the projection is always a strict subset
	selected := make([]int, 0, ToolRAGTopK+len(pinnedIndexes))
	for _, index := range pinnedIndexes {
		if len(selected) >= maxKeep {
			break
		}
		selected = append(selected, index)
	}
	remainingSlots := maxKeep - len(selected)
	if remainingSlots > ToolRAGTopK {
		remainingSlots = ToolRAGTopK
	}
	if remainingSlots > len(candidates) {
		remainingSlots = len(candidates)
	}
	for index := 0; index < remainingSlots; index++ {
		selected = append(selected, candidates[index].index)
	}
	if len(selected) == 0 && len(tools) > 0 {
		selected = append(selected, 0)
	}

	selectedSet := make(map[int]bool, len(selected))
	for _, index := range selected {
		selectedSet[index] = true
	}
	out := make([]actool.CoreTool, 0, len(selected))
	for index, tool := range tools {
		if selectedSet[index] {
			out = append(out, tool)
		}
	}
	return out
}

// scoreToolDocuments computes BM25 scores over tool names and descriptions,
// using the tools in this projection as the corpus. Ties and zero-match tools
// keep deterministic input order.
func scoreToolDocuments(intent string, tools []actool.CoreTool) []float64 {
	documents := make([]toolRAGDocument, len(tools))
	documentFrequency := make(map[string]int)
	totalLength := 0
	for index, tool := range tools {
		tokens := tokenizeToolText(tool.Name() + " " + tool.Description())
		termCounts := make(map[string]int, len(tokens))
		for _, token := range tokens {
			termCounts[token]++
		}
		documents[index] = toolRAGDocument{
			termCounts: termCounts,
			length:     len(tokens),
		}
		totalLength += len(tokens)
		for token := range termCounts {
			documentFrequency[token]++
		}
	}
	scores := make([]float64, len(tools))
	queryTokens := tokenizeToolText(intent)
	if len(queryTokens) == 0 || len(tools) == 0 {
		return scores
	}
	averageLength := float64(totalLength) / float64(len(tools))
	if averageLength <= 0 {
		averageLength = 1
	}
	const (
		k1 = 1.2
		b  = 0.75
	)
	seenTerms := make(map[string]bool, len(queryTokens))
	for _, token := range queryTokens {
		if seenTerms[token] {
			continue
		}
		seenTerms[token] = true
		frequency := documentFrequency[token]
		if frequency == 0 {
			continue
		}
		idf := math.Log(1 + (float64(len(tools)-frequency)+0.5)/(float64(frequency)+0.5))
		for index := range documents {
			termFrequency := float64(documents[index].termCounts[token])
			if termFrequency == 0 {
				continue
			}
			normalization := 1 - b + b*(float64(documents[index].length)/averageLength)
			scores[index] += idf * (termFrequency * (k1 + 1)) / (termFrequency + k1*normalization)
		}
	}
	return scores
}

// tokenizeToolText lowercases and splits text on non-alphanumeric boundaries
// and camel-case transitions so names like record_fact and WebFetch match
// natural-language intent words.
func tokenizeToolText(text string) []string {
	runes := []rune(text)
	tokens := make([]string, 0, len(runes)/4+1)
	current := make([]rune, 0, 16)
	flush := func() {
		if len(current) == 0 {
			return
		}
		tokens = append(tokens, strings.ToLower(string(current)))
		current = current[:0]
	}
	for index, currentRune := range runes {
		if !unicode.IsLetter(currentRune) && !unicode.IsDigit(currentRune) {
			flush()
			continue
		}
		if len(current) > 0 && unicode.IsUpper(currentRune) {
			previous := runes[index-1]
			if unicode.IsLower(previous) || unicode.IsDigit(previous) {
				flush()
			}
		}
		current = append(current, currentRune)
	}
	flush()
	return tokens
}
