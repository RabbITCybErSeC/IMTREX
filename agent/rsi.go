package agent

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

const (
	RSIEnv                       = "IMTREX_RSI"
	DefaultShadowLessonMaxRunes  = 2000
	shadowLessonCueRunes         = 500
	shadowLessonSummaryRunes     = 2000
	shadowLessonRecallFetchLimit = 100
	shadowLessonEnvelopeLabel    = "rsi-shadow-lessons"
)

// lessonMatch pairs a visible shadow lesson with its cue overlap score.
type lessonMatch struct {
	lesson db.Lesson
	score  int
}

// RSIEnabled reports whether opt-in Recursive Self-Improvement shadow memory is
// explicitly turned on.
func RSIEnabled() bool {
	return strings.TrimSpace(os.Getenv(RSIEnv)) == "1"
}

// ExtractShadowLesson stores a deterministic shadow lesson from one finding.
// Extraction is off unless IMTREX_RSI=1, skips already-retracted findings, and
// skips multi-company tasks. The stored lesson is always unpromoted/untrusted.
func ExtractShadowLesson(ctx context.Context, database *db.DB, taskID, findingID int64) (*db.Lesson, error) {
	if !RSIEnabled() || database == nil {
		return nil, nil
	}
	if findingID <= 0 {
		return nil, fmt.Errorf("finding id must be positive")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	finding, err := database.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	if finding == nil {
		return nil, nil
	}
	if taskID <= 0 && finding.TaskID != nil {
		taskID = *finding.TaskID
	}
	if taskID <= 0 {
		return nil, nil
	}
	if blockedLessonDisposition(finding.Status) || blockedLessonDisposition(finding.VerificationStatus) {
		return nil, nil
	}
	companyID, skip, err := lessonCompanyScope(ctx, database, taskID)
	if err != nil || skip {
		return nil, err
	}
	cue, summary := buildShadowLessonText(finding)
	if summary == "" {
		return nil, nil
	}
	return database.StoreShadowLesson(ctx, db.ShadowLessonInput{
		TaskID:    taskID,
		FindingID: finding.ID,
		CompanyID: companyID,
		Cue:       cue,
		Summary:   summary,
	})
}

// OnFindingDispositionChanged is the triage hook: when a finding flips to
// false_positive, duplicate or ignored, its lesson evidence is withdrawn at once.
func OnFindingDispositionChanged(ctx context.Context, database *db.DB, findingID int64, status string) (int64, error) {
	if database == nil || findingID <= 0 {
		return 0, nil
	}
	if !blockedLessonDisposition(status) {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	reason := "finding disposition changed to " + strings.TrimSpace(status)
	return database.WithdrawLessonEvidenceForFinding(ctx, findingID, reason)
}

// OnFindingRetestRefuted is the retest hook: a fixed or inconclusive retest
// verdict withdraws the lesson evidence derived from that finding.
func OnFindingRetestRefuted(ctx context.Context, database *db.DB, findingID int64, verdict string) (int64, error) {
	if database == nil || findingID <= 0 {
		return 0, nil
	}
	normalized := strings.ToLower(strings.TrimSpace(verdict))
	if normalized != "fixed" && normalized != "inconclusive" {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	reason := "finding retest verdict was " + normalized
	return database.WithdrawLessonEvidenceForFinding(ctx, findingID, reason)
}

// RenderShadowLessonBlock renders visible shadow lessons into a rune-capped
// untrusted-data envelope for explicit operator or shadow recall. It is never
// called from system prompt assembly, so lessons are never auto-injected.
func RenderShadowLessonBlock(ctx context.Context, database *db.DB, taskID int64, cue string, maxRunes int) (string, error) {
	if database == nil || taskID <= 0 {
		return "", nil
	}
	if maxRunes <= 0 {
		maxRunes = DefaultShadowLessonMaxRunes
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	lessons, err := database.ListShadowLessonsForTask(ctx, taskID, shadowLessonRecallFetchLimit)
	if err != nil {
		return "", err
	}
	if len(lessons) == 0 {
		return "", nil
	}
	if strings.TrimSpace(cue) != "" {
		cueTokens := make(map[string]bool)
		for _, token := range tokenizeToolText(cue) {
			cueTokens[token] = true
		}
		matches := make([]lessonMatch, 0, len(lessons))
		for _, lesson := range lessons {
			score := lessonCueOverlap(cueTokens, lesson)
			if score > 0 {
				matches = append(matches, lessonMatch{lesson: lesson, score: score})
			}
		}
		sort.SliceStable(matches, func(left, right int) bool {
			if matches[left].score != matches[right].score {
				return matches[left].score > matches[right].score
			}
			return matches[left].lesson.ID > matches[right].lesson.ID
		})
		lessons = make([]db.Lesson, len(matches))
		for index := range matches {
			lessons[index] = matches[index].lesson
		}
	}

	var builder strings.Builder
	remaining := maxRunes
	written := false
	for _, lesson := range lessons {
		if remaining <= 0 {
			break
		}
		summary := strings.Join(strings.Fields(lesson.Summary), " ")
		if summary == "" {
			continue
		}
		state := "unpromoted"
		if lesson.Promoted {
			state = "promoted"
		}
		line := fmt.Sprintf("- shadow lesson #%d (%s): %s", lesson.ID, state, summary)
		separatorRunes := 0
		if written {
			separatorRunes = 1
		}
		if separatorRunes >= remaining {
			break
		}
		line = truncateLessonRunes(line, remaining-separatorRunes)
		if line == "" {
			break
		}
		if written {
			builder.WriteString("\n")
		}
		builder.WriteString(line)
		remaining -= separatorRunes + utf8.RuneCountInString(line)
		written = true
	}
	if !written {
		return "", nil
	}
	return WrapUntrustedData(shadowLessonEnvelopeLabel, builder.String()), nil
}

func blockedLessonDisposition(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored:
		return true
	}
	return false
}

func lessonCompanyScope(ctx context.Context, database *db.DB, taskID int64) (int64, bool, error) {
	companyIDs, err := database.TaskCompanyIDs(taskID)
	if err != nil {
		return 0, false, err
	}
	if len(companyIDs) > 1 {
		return 0, true, nil
	}
	if len(companyIDs) == 1 {
		return companyIDs[0], false, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	return 0, false, nil
}

func buildShadowLessonText(finding *db.DBFinding) (string, string) {
	vulnClass := strings.TrimSpace(finding.VulnClass)
	name := strings.TrimSpace(finding.Name)
	subject := name
	if subject == "" {
		subject = vulnClass
	}
	if subject == "" {
		subject = "finding"
	}
	detail := strings.TrimSpace(finding.Summary)
	if detail == "" {
		detail = strings.TrimSpace(finding.Evidence)
	}
	cueParts := make([]string, 0, 3)
	for _, part := range []string{vulnClass, name, finding.Worker} {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			cueParts = append(cueParts, strings.ToLower(trimmed))
		}
	}
	cue := truncateLessonRunes(strings.Join(cueParts, " "), shadowLessonCueRunes)
	var summary strings.Builder
	summary.WriteString("Lesson from finding #")
	summary.WriteString(strconv.FormatInt(finding.ID, 10))
	if vulnClass != "" {
		summary.WriteString(" [")
		summary.WriteString(vulnClass)
		summary.WriteString("]")
	}
	summary.WriteString(": ")
	summary.WriteString(subject)
	if detail != "" {
		summary.WriteString(" - ")
		summary.WriteString(detail)
	}
	return cue, truncateLessonRunes(strings.TrimSpace(summary.String()), shadowLessonSummaryRunes)
}

func lessonCueOverlap(cueTokens map[string]bool, lesson db.Lesson) int {
	if len(cueTokens) == 0 {
		return 0
	}
	seen := make(map[string]bool)
	score := 0
	for _, token := range tokenizeToolText(lesson.Cue + " " + lesson.Summary) {
		if cueTokens[token] && !seen[token] {
			seen[token] = true
			score++
		}
	}
	return score
}

func truncateLessonRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}
