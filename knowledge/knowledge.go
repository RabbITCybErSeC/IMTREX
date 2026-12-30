package knowledge

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	defaultResultLimit = 5
	maxResultLimit     = 10
	maxSummaryRunes    = 400
)

type embeddedSource struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	UpstreamURL string  `json:"upstream_url"`
	License     string  `json:"license"`
	LicenseURL  string  `json:"license_url"`
	Retrieved   string  `json:"retrieved"`
	Entries     []Entry `json:"entries"`
}

//go:embed data/*.json
var embeddedData embed.FS

var (
	defaultIndexOnce sync.Once
	defaultIndex     *Index
)

func Load() (*Index, error) {
	paths, err := fs.Glob(embeddedData, "data/*.json")
	if err != nil {
		return nil, fmt.Errorf("list embedded knowledge files: %w", err)
	}
	sort.Strings(paths)
	index := &Index{byID: map[string]int{}}
	for _, path := range paths {
		raw, err := embeddedData.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read embedded knowledge file %s: %w", path, err)
		}
		var source embeddedSource
		if err := json.Unmarshal(raw, &source); err != nil {
			return nil, fmt.Errorf("decode embedded knowledge file %s: %w", path, err)
		}
		if source.ID == "" || source.Name == "" || source.UpstreamURL == "" || source.License == "" || source.Retrieved == "" {
			return nil, fmt.Errorf("embedded knowledge file %s is missing source metadata", path)
		}
		meta := SourceMeta{
			ID:          source.ID,
			Name:        source.Name,
			UpstreamURL: source.UpstreamURL,
			License:     source.License,
			LicenseURL:  source.LicenseURL,
			Retrieved:   source.Retrieved,
		}
		for _, entry := range source.Entries {
			if entry.ID == "" || entry.Title == "" || entry.Summary == "" || entry.URL == "" {
				return nil, fmt.Errorf("embedded knowledge file %s has an incomplete entry", path)
			}
			entry.Source = source.ID
			entry.Summary = capSummary(entry.Summary)
			normalizedID := strings.ToUpper(strings.TrimSpace(entry.ID))
			if _, exists := index.byID[normalizedID]; exists {
				return nil, fmt.Errorf("duplicate knowledge entry id %s", entry.ID)
			}
			index.byID[normalizedID] = len(index.entries)
			index.entries = append(index.entries, entry)
		}
		index.sources = append(index.sources, meta)
	}
	return index, nil
}

func Default() *Index {
	defaultIndexOnce.Do(func() {
		loaded, err := Load()
		if err != nil {
			defaultIndex = &Index{byID: map[string]int{}}
			return
		}
		defaultIndex = loaded
	})
	return defaultIndex
}

func Lookup(query string, sourceFilter string, limit int) QueryResult {
	return Default().Lookup(query, sourceFilter, limit)
}

func (index *Index) Lookup(query string, sourceFilter string, limit int) QueryResult {
	trimmedQuery := strings.TrimSpace(query)
	filteredSource := normalizeSource(sourceFilter)
	result := QueryResult{
		Query:   trimmedQuery,
		Source:  filteredSource,
		Match:   "none",
		Results: []Entry{},
	}
	if trimmedQuery == "" || (sourceFilter != "" && filteredSource == "") {
		return result
	}

	exactKey := strings.ToUpper(trimmedQuery)
	if entryPosition, exists := index.byID[exactKey]; exists {
		entry := index.entries[entryPosition]
		if filteredSource != "" && !matchesSource(entry.Source, filteredSource) {
			return result
		}
		result.Match = "exact_id"
		result.Results = []Entry{index.withCappedSummary(entry)}
		result.Count = 1
		result.Sources = index.sourcesFor(result.Results)
		return result
	}

	limit = normalizeLimit(limit)
	tokens := tokenize(trimmedQuery)
	if len(tokens) == 0 {
		return result
	}
	type scoredEntry struct {
		entry Entry
		score int
	}
	phrase := strings.Join(tokens, " ")
	var scored []scoredEntry
	for _, entry := range index.entries {
		if filteredSource != "" && !matchesSource(entry.Source, filteredSource) {
			continue
		}
		score := scoreEntry(entry, tokens, phrase)
		if score <= 0 {
			continue
		}
		scored = append(scored, scoredEntry{entry: entry, score: score})
	}
	sort.Slice(scored, func(first int, second int) bool {
		if scored[first].score != scored[second].score {
			return scored[first].score > scored[second].score
		}
		return scored[first].entry.ID < scored[second].entry.ID
	})
	if len(scored) > limit {
		scored = scored[:limit]
	}
	for _, item := range scored {
		result.Results = append(result.Results, index.withCappedSummary(item.entry))
	}
	if len(result.Results) > 0 {
		result.Match = "keyword"
		result.Count = len(result.Results)
		result.Sources = index.sourcesFor(result.Results)
	}
	return result
}

func (index *Index) withCappedSummary(entry Entry) Entry {
	entry.Summary = capSummary(entry.Summary)
	return entry
}

func (index *Index) sourcesFor(entries []Entry) []SourceMeta {
	usedSources := map[string]bool{}
	for _, entry := range entries {
		usedSources[entry.Source] = true
	}
	var sources []SourceMeta
	for _, source := range index.sources {
		if usedSources[source.ID] {
			sources = append(sources, source)
		}
	}
	return sources
}

func normalizeLimit(limit int) int {
	if limit <= 0 {
		return defaultResultLimit
	}
	if limit > maxResultLimit {
		return maxResultLimit
	}
	return limit
}

func normalizeSource(sourceFilter string) string {
	normalized := strings.Join(strings.Fields(strings.ToLower(sourceFilter)), " ")
	switch normalized {
	case "":
		return ""
	case "attack", "mitre", "mitre attack", "mitre-attack", "mitre_attack", "att&ck", "mitre att&ck":
		return "attack"
	case "wstg", "owasp", "owasp wstg", "owasp-wstg", "owasp_wstg", "wstg v4.2", "wstg-v4.2", "owasp wstg v4.2":
		return "wstg"
	case "cwe", "mitre cwe", "mitre-cwe", "mitre_cwe", "cwe top 25", "cwe-top-25":
		return "cwe"
	}
	return ""
}

func matchesSource(entrySource string, filteredSource string) bool {
	return filteredSource == "" || strings.EqualFold(entrySource, filteredSource)
}

func tokenize(text string) []string {
	var tokens []string
	seen := map[string]bool{}
	var current []rune
	flush := func() {
		if len(current) == 0 {
			return
		}
		token := strings.ToLower(string(current))
		current = current[:0]
		if seen[token] {
			return
		}
		seen[token] = true
		tokens = append(tokens, token)
	}
	for _, character := range text {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			current = append(current, character)
			continue
		}
		flush()
	}
	flush()
	return tokens
}

func scoreEntry(entry Entry, tokens []string, phrase string) int {
	title := strings.ToLower(entry.Title)
	summary := strings.ToLower(entry.Summary)
	identifier := strings.ToLower(entry.ID)
	keywords := strings.ToLower(strings.Join(entry.Keywords, " | "))
	score := 0
	if phrase != "" {
		if strings.Contains(title, phrase) {
			score += 12
		}
		if strings.Contains(keywords, phrase) {
			score += 10
		}
		if strings.Contains(summary, phrase) {
			score += 4
		}
	}
	matchedTokens := 0
	for _, token := range tokens {
		tokenMatched := false
		if strings.Contains(title, token) {
			score += 6
			tokenMatched = true
		}
		if strings.Contains(keywords, token) {
			score += 5
			tokenMatched = true
		}
		if strings.Contains(identifier, token) {
			score += 4
			tokenMatched = true
		}
		if strings.Contains(summary, token) {
			score += 2
			tokenMatched = true
		}
		if tokenMatched {
			matchedTokens++
		}
	}
	if matchedTokens == len(tokens) {
		score += 8
	}
	return score
}

func capSummary(summary string) string {
	if utf8.RuneCountInString(summary) <= maxSummaryRunes {
		return summary
	}
	runes := []rune(summary)
	if maxSummaryRunes <= 3 {
		return string(runes[:maxSummaryRunes])
	}
	return string(runes[:maxSummaryRunes-3]) + "..."
}
