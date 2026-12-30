package intercept

import (
	"path"
	"strconv"
	"strings"
)

// This file implements a small, bounded shell-word decoder and command walker.
// It deliberately uses only the Go standard library: there is no external shell
// parser dependency, so the server cannot be made to execute or fully interpret
// a shell script while deciding whether a rule matches.
//
// The walker is intentionally conservative. Anything it cannot decode (a
// variable in the program position, a glob, a pipe feeding a shell, or nesting
// past the depth limit) is reported as PossibleMatch so a deny or ask rule can
// fail closed instead of silently passing the call.

const (
	maxArgvDepth     = 3
	maxArgvWalkSteps = 512
	maxAliasExpands  = 3
)

var shellPrograms = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true,
	"mksh": true, "rbash": true, "posh": true, "yash": true, "csh": true,
	"tcsh": true, "ksh": true, "fish": true,
}

var runnerPrograms = map[string]bool{
	"command": true, "builtin": true, "exec": true,
	"nohup": true, "nice": true, "timeout": true,
	"unshare": true, "setpriv": true, "nsenter": true,
	"systemd-run": true, "firejail": true, "pkexec": true,
}

type shellTokenKind int

const (
	tokenWord shellTokenKind = iota
	tokenOperator
	tokenRedirection
	tokenHereString
	tokenHereDocument
	tokenProcessSubstitution
)

type shellToken struct {
	kind      shellTokenKind
	text      string
	dynamic   bool
	glob      bool
	direction byte
	inner     string
}

// argvWalkResult is the result of walking one script fragment.
type argvWalkResult struct {
	commands  []ArgvCommand
	literal   string
	literalOK bool
	dynamic   bool
}

type argvWalker struct {
	aliases map[string]string
	steps   int
	outcome MatchOutcome
}

// ParseArgv decodes a shell command line and returns every simple command it
// can find, including commands unwrapped from shells, runners, eval, trap,
// aliases, xargs, pipes and process substitutions.
//
// The second return value is PossibleMatch when some part of the line could not
// be decoded deterministically; callers should fail closed for deny/ask rules.
func ParseArgv(command string) ([]ArgvCommand, MatchOutcome) {
	walker := &argvWalker{aliases: map[string]string{}}
	result := walker.walk(command, 0)
	return result.commands, walker.outcome
}

// DecodeCommand returns a readable decoded form of the simple commands in
// command, joined by "; ". It is used by text deny/ask rules so quoting and
// escape tricks do not hide a command from a regex or substring rule.
func DecodeCommand(command string) (string, MatchOutcome) {
	commands, outcome := ParseArgv(command)
	if len(commands) == 0 {
		return strings.TrimSpace(command), outcome
	}
	parts := make([]string, 0, len(commands))
	for _, c := range commands {
		parts = append(parts, strings.TrimSpace(c.Raw))
	}
	return strings.Join(parts, "; "), outcome
}

// MatchArgvPattern reports whether command contains a simple command whose argv
// starts with pattern. Short option clusters are treated as sets for deny/ask
// matching, so "rm -rf" matches "rm -r -f" and "rm -fr".
func MatchArgvPattern(pattern, command string) (MatchOutcome, ArgvCommand) {
	return matchArgvPattern(pattern, command, true)
}

// MatchArgvPatternStrict is the allow-rule variant: it requires the decoded
// command to start with exactly the pattern words. Allow rules must not become
// more permissive through option normalization.
func MatchArgvPatternStrict(pattern, command string) (MatchOutcome, ArgvCommand) {
	return matchArgvPattern(pattern, command, false)
}

func matchArgvPattern(pattern, command string, flexible bool) (MatchOutcome, ArgvCommand) {
	patternWords := parsePatternWords(pattern)
	if len(patternWords) == 0 {
		return NoMatch, ArgvCommand{}
	}
	commands, outcome := ParseArgv(command)
	for _, c := range commands {
		if argvPrefixMatch(patternWords, c, flexible) {
			return Match, c
		}
	}
	if outcome == PossibleMatch {
		return PossibleMatch, ArgvCommand{}
	}
	return NoMatch, ArgvCommand{}
}

func parsePatternWords(pattern string) []string {
	tokens := tokenizeShell(pattern)
	words := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if token.kind != tokenWord {
			return nil
		}
		words = append(words, token.text)
	}
	return words
}

func argvPrefixMatch(patternWords []string, command ArgvCommand, flexible bool) bool {
	if len(patternWords) == 0 {
		return false
	}
	if programBase(patternWords[0]) != command.Program {
		return false
	}
	patternArgs := patternWords[1:]
	if flexible {
		return flexibleArgvPrefix(patternWords[0], patternArgs, command.Args)
	}
	return exactArgvPrefix(patternArgs, command.Args)
}

func exactArgvPrefix(pattern, args []string) bool {
	if len(pattern) > len(args) {
		return false
	}
	for i := range pattern {
		if pattern[i] != args[i] {
			return false
		}
	}
	return true
}

func flexibleArgvPrefix(program string, pattern, args []string) bool {
	programName := programBase(program)
	patternIndex, argIndex := 0, 0
	for patternIndex < len(pattern) && argIndex < len(args) {
		if isShortOption(pattern[patternIndex]) && isShortOption(args[argIndex]) {
			patternFlags, nextPattern := collectShortOptions(programName, pattern, patternIndex)
			argFlags, nextArg := collectShortOptions(programName, args, argIndex)
			for flag := range patternFlags {
				if !argFlags[flag] {
					return false
				}
			}
			patternIndex, argIndex = nextPattern, nextArg
			continue
		}
		if pattern[patternIndex] != args[argIndex] {
			return false
		}
		patternIndex++
		argIndex++
	}
	return patternIndex == len(pattern)
}

func isShortOption(word string) bool {
	return len(word) > 1 && word[0] == '-' && word[1] != '-'
}

func collectShortOptions(program string, words []string, start int) (map[byte]bool, int) {
	flags := map[byte]bool{}
	index := start
	for index < len(words) && isShortOption(words[index]) {
		for i := 1; i < len(words[index]); i++ {
			flag := words[index][i]
			if program == "rm" && flag == 'R' {
				flag = 'r'
			}
			flags[flag] = true
		}
		index++
	}
	return flags, index
}

func programBase(word string) string {
	word = strings.TrimSpace(word)
	if word == "" {
		return ""
	}
	base := path.Base(word)
	return strings.TrimSuffix(base, ".exe")
}

func looksComputed(word string) bool {
	return strings.ContainsAny(word, "$`*?[]{}")
}

// --- tokenizer ---

func tokenizeShell(script string) []shellToken {
	tokens := make([]shellToken, 0, 16)
	for index := 0; index < len(script); {
		c := script[index]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			index++
		case c == '\n':
			tokens = append(tokens, shellToken{kind: tokenOperator, text: "\n"})
			index++
		case c == '#' && (index == 0 || isShellSpace(script[index-1])):
			index = skipToLineEnd(script, index)
		case c == '\\' && index+1 < len(script) && script[index+1] == '\n':
			index += 2
		case c == ';':
			if index+1 < len(script) && script[index+1] == ';' {
				tokens = append(tokens, shellToken{kind: tokenOperator, text: ";;"})
				index += 2
			} else {
				tokens = append(tokens, shellToken{kind: tokenOperator, text: ";"})
				index++
			}
		case c == '&':
			switch {
			case index+1 < len(script) && script[index+1] == '&':
				tokens = append(tokens, shellToken{kind: tokenOperator, text: "&&"})
				index += 2
			case index+1 < len(script) && script[index+1] == '>':
				tokens = append(tokens, shellToken{kind: tokenRedirection, text: "&>"})
				index += 2
			default:
				tokens = append(tokens, shellToken{kind: tokenOperator, text: "&"})
				index++
			}
		case c == '|':
			switch {
			case index+1 < len(script) && script[index+1] == '|':
				tokens = append(tokens, shellToken{kind: tokenOperator, text: "||"})
				index += 2
			case index+1 < len(script) && script[index+1] == '&':
				tokens = append(tokens, shellToken{kind: tokenOperator, text: "|&"})
				index += 2
			default:
				tokens = append(tokens, shellToken{kind: tokenOperator, text: "|"})
				index++
			}
		case c == '(' || c == ')':
			tokens = append(tokens, shellToken{kind: tokenOperator, text: string(c)})
			index++
		case c == '<' || c == '>':
			next, token := readRedirection(script, index)
			tokens = append(tokens, token)
			index = next
		case isASCIIDigit(c) && index+1 < len(script) && (script[index+1] == '<' || script[index+1] == '>'):
			next, token := readFileDescriptorRedirection(script, index)
			tokens = append(tokens, token)
			index = next
		default:
			word, next, dynamic, glob := readShellWord(script, index)
			if next == index {
				next++
			}
			tokens = append(tokens, shellToken{kind: tokenWord, text: word, dynamic: dynamic, glob: glob})
			index = next
		}
	}
	return tokens
}

func readFileDescriptorRedirection(script string, start int) (int, shellToken) {
	index := start
	for index < len(script) && isASCIIDigit(script[index]) {
		index++
	}
	next, token := readRedirection(script, index)
	token.text = script[start:index] + token.text
	return next, token
}

func readRedirection(script string, start int) (int, shellToken) {
	c := script[start]
	if c == '<' && start+2 < len(script) && script[start+1] == '<' && script[start+2] == '<' {
		index := start + 3
		for index < len(script) && (script[index] == ' ' || script[index] == '\t') {
			index++
		}
		word, next, dynamic, _ := readShellWord(script, index)
		return next, shellToken{kind: tokenHereString, text: word, dynamic: dynamic}
	}
	if c == '<' && start+1 < len(script) && script[start+1] == '<' {
		return readHereDocument(script, start)
	}
	if start+1 < len(script) && script[start+1] == '(' {
		inner, next := readBalancedParens(script, start+1)
		return next, shellToken{kind: tokenProcessSubstitution, direction: c, inner: inner}
	}
	if start+1 < len(script) {
		switch script[start+1] {
		case '>', '&':
			return start + 2, shellToken{kind: tokenRedirection, text: string(c) + string(script[start+1])}
		}
	}
	return start + 1, shellToken{kind: tokenRedirection, text: string(c)}
}

func readHereDocument(script string, start int) (int, shellToken) {
	index := start + 2
	if index < len(script) && script[index] == '-' {
		index++
	}
	for index < len(script) && (script[index] == ' ' || script[index] == '\t') {
		index++
	}
	delimiter, next, dynamic, _ := readShellWord(script, index)
	if next <= index {
		return start + 2, shellToken{kind: tokenHereDocument, dynamic: dynamic}
	}
	index = next
	if index < len(script) && script[index] == '\n' {
		index++
	}
	var body strings.Builder
	for index <= len(script) {
		lineStart := index
		for index < len(script) && script[index] != '\n' {
			index++
		}
		line := script[lineStart:index]
		if strings.TrimSpace(line) == delimiter {
			if index < len(script) {
				index++
			}
			return index, shellToken{kind: tokenHereDocument, text: body.String(), dynamic: dynamic}
		}
		body.WriteString(line)
		body.WriteByte('\n')
		if index >= len(script) {
			break
		}
		index++
	}
	return len(script), shellToken{kind: tokenHereDocument, text: body.String(), dynamic: dynamic}
}

func readBalancedParens(script string, start int) (string, int) {
	depth := 0
	index := start
	var body strings.Builder
	for index < len(script) {
		c := script[index]
		switch c {
		case '(':
			depth++
			if depth > 1 {
				body.WriteByte(c)
			}
			index++
		case ')':
			depth--
			if depth == 0 {
				return body.String(), index + 1
			}
			body.WriteByte(c)
			index++
		case '\'', '"':
			quote := c
			body.WriteByte(c)
			index++
			for index < len(script) {
				body.WriteByte(script[index])
				if script[index] == '\\' && quote == '"' && index+1 < len(script) {
					index++
					body.WriteByte(script[index])
				} else if script[index] == quote {
					index++
					break
				}
				index++
			}
		case '\\':
			body.WriteByte(c)
			index++
			if index < len(script) {
				body.WriteByte(script[index])
				index++
			}
		default:
			body.WriteByte(c)
			index++
		}
	}
	return body.String(), len(script)
}

func readShellWord(script string, start int) (value string, next int, dynamic, glob bool) {
	var builder strings.Builder
	index := start
	for index < len(script) {
		c := script[index]
		if isWordTerminator(c) {
			break
		}
		switch c {
		case '\\':
			if index+1 < len(script) {
				if script[index+1] == '\n' {
					index += 2
					continue
				}
				builder.WriteByte(script[index+1])
				index += 2
				continue
			}
			index++
		case '\'':
			index++
			for index < len(script) && script[index] != '\'' {
				builder.WriteByte(script[index])
				index++
			}
			if index < len(script) {
				index++
			}
		case '"':
			index++
			for index < len(script) && script[index] != '"' {
				if script[index] == '\\' && index+1 < len(script) {
					escaped := script[index+1]
					switch escaped {
					case '"', '\\', '$', '`':
						builder.WriteByte(escaped)
						index += 2
					case '\n':
						index += 2
					default:
						builder.WriteByte('\\')
						builder.WriteByte(escaped)
						index += 2
					}
					continue
				}
				if script[index] == '$' || script[index] == '`' {
					dynamic = true
				}
				builder.WriteByte(script[index])
				index++
			}
			if index < len(script) {
				index++
			}
		case '$':
			if index+1 < len(script) && script[index+1] == '\'' {
				index += 2
				for index < len(script) && script[index] != '\'' {
					if script[index] == '\\' && index+1 < len(script) {
						decoded, consumed := decodeANSIEscape(script[index+1:])
						builder.WriteString(decoded)
						index += 1 + consumed
						continue
					}
					builder.WriteByte(script[index])
					index++
				}
				if index < len(script) {
					index++
				}
				continue
			}
			if index+1 < len(script) && script[index+1] == '(' {
				inner, after := readBalancedParens(script, index+1)
				dynamic = true
				builder.WriteString("$(")
				builder.WriteString(inner)
				builder.WriteByte(')')
				index = after
				continue
			}
			dynamic = true
			builder.WriteByte('$')
			index++
		case '`':
			dynamic = true
			builder.WriteByte('`')
			index++
			for index < len(script) && script[index] != '`' {
				builder.WriteByte(script[index])
				index++
			}
			if index < len(script) {
				builder.WriteByte('`')
				index++
			}
		case '*', '?', '[', ']', '{', '}':
			glob = true
			builder.WriteByte(c)
			index++
		default:
			builder.WriteByte(c)
			index++
		}
	}
	return builder.String(), index, dynamic, glob
}

func decodeANSIEscape(text string) (string, int) {
	if text == "" {
		return "", 0
	}
	switch text[0] {
	case 'n':
		return "\n", 1
	case 't':
		return "\t", 1
	case 'r':
		return "\r", 1
	case 'a':
		return "\a", 1
	case 'b':
		return "\b", 1
	case 'e', 'E':
		return "\x1b", 1
	case 'f':
		return "\f", 1
	case 'v':
		return "\v", 1
	case '\\':
		return "\\", 1
	case '\'':
		return "'", 1
	case '"':
		return "\"", 1
	case '?':
		return "?", 1
	case 'x':
		digits, consumed := readHexDigits(text[1:], 2)
		if digits == "" {
			return "x", 1
		}
		value, err := strconv.ParseUint(digits, 16, 8)
		if err != nil {
			return "x", 1
		}
		return string(byte(value)), 1 + consumed
	case 'u':
		digits, consumed := readHexDigits(text[1:], 4)
		if digits == "" {
			return "u", 1
		}
		value, err := strconv.ParseUint(digits, 16, 32)
		if err != nil {
			return "u", 1
		}
		return string(rune(value)), 1 + consumed
	default:
		if text[0] >= '0' && text[0] <= '7' {
			digits, consumed := readOctalDigits(text, 3)
			value, err := strconv.ParseUint(digits, 8, 8)
			if err != nil {
				return string(text[0]), 1
			}
			return string(byte(value)), consumed
		}
		return string(text[0]), 1
	}
}

func readHexDigits(text string, limit int) (string, int) {
	end := 0
	for end < len(text) && end < limit && isHexDigit(text[end]) {
		end++
	}
	return text[:end], end
}

func readOctalDigits(text string, limit int) (string, int) {
	end := 0
	for end < len(text) && end < limit && text[end] >= '0' && text[end] <= '7' {
		end++
	}
	return text[:end], end
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }

func isShellSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func isWordTerminator(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', ';', '|', '&', '<', '>', '(', ')':
		return true
	}
	return false
}

func skipToLineEnd(script string, start int) int {
	index := start
	for index < len(script) && script[index] != '\n' {
		index++
	}
	return index
}

// --- walker ---

func (w *argvWalker) step() bool {
	w.steps++
	if w.steps > maxArgvWalkSteps {
		w.note(PossibleMatch)
		return false
	}
	return true
}

func (w *argvWalker) note(outcome MatchOutcome) {
	if outcome > w.outcome {
		w.outcome = outcome
	}
}

func (w *argvWalker) walk(script string, depth int) argvWalkResult {
	if depth > maxArgvDepth {
		w.note(PossibleMatch)
		return argvWalkResult{dynamic: true}
	}
	tokens := tokenizeShell(script)
	result := argvWalkResult{}
	var segment []shellToken
	stdinPayload := ""
	stdinDynamic := false

	flush := func(nextOperator string) {
		if len(segment) > 0 {
			segmentResult := w.runSegment(segment, stdinPayload, stdinDynamic, depth)
			result.commands = append(result.commands, segmentResult.commands...)
			if nextOperator == "|" || nextOperator == "|&" {
				if segmentResult.literalOK && !segmentResult.dynamic {
					stdinPayload = segmentResult.literal
					stdinDynamic = false
				} else {
					stdinPayload = ""
					stdinDynamic = true
				}
			} else {
				stdinPayload = ""
				stdinDynamic = false
			}
			result.literal = segmentResult.literal
			result.literalOK = segmentResult.literalOK
			result.dynamic = segmentResult.dynamic
		}
		segment = nil
	}

	for _, token := range tokens {
		if !w.step() {
			return result
		}
		if token.kind == tokenOperator {
			flush(token.text)
			continue
		}
		segment = append(segment, token)
	}
	flush("")
	return result
}

func (w *argvWalker) runSegment(tokens []shellToken, stdinPayload string, stdinDynamic bool, depth int) argvWalkResult {
	words := make([]string, 0, len(tokens))
	var herePayload string
	var hereDynamic bool
	var processSubstitutions []shellToken

	for index := 0; index < len(tokens); index++ {
		token := tokens[index]
		switch token.kind {
		case tokenWord:
			words = append(words, token.text)
		case tokenHereString, tokenHereDocument:
			herePayload = token.text
			hereDynamic = token.dynamic
		case tokenProcessSubstitution:
			processSubstitutions = append(processSubstitutions, token)
		case tokenRedirection:
			if index+1 < len(tokens) {
				index++
			}
		}
	}

	payload := stdinPayload
	payloadDynamic := stdinDynamic
	if herePayload != "" {
		payload = herePayload
		payloadDynamic = hereDynamic
	}
	for _, substitution := range processSubstitutions {
		inner := w.walk(substitution.inner, depth+1)
		if inner.literalOK && !inner.dynamic {
			payload = inner.literal
			payloadDynamic = false
		} else {
			payloadDynamic = true
		}
	}

	result := w.runWords(words, payload, payloadDynamic, depth)
	return result
}

func (w *argvWalker) runWords(words []string, stdinPayload string, stdinDynamic bool, depth int) argvWalkResult {
	words = stripAssignments(words)
	if len(words) == 0 {
		return argvWalkResult{}
	}
	words = w.expandAlias(words)
	if len(words) == 0 {
		return argvWalkResult{}
	}

	program := words[0]
	base := programBase(program)
	args := words[1:]
	if looksComputed(program) {
		w.note(PossibleMatch)
	}
	command := ArgvCommand{
		Program: base,
		Args:    append([]string(nil), args...),
		Raw:     strings.Join(words, " "),
		Dynamic: looksComputed(program),
	}
	result := argvWalkResult{commands: []ArgvCommand{command}}

	if shellPrograms[base] {
		innerCommands, outcome := w.walkShell(base, args, stdinPayload, stdinDynamic, depth)
		result.commands = append(result.commands, innerCommands...)
		w.note(outcome)
		return result
	}
	switch base {
	case "eval":
		script := strings.Join(args, " ")
		if anyComputed(args) {
			w.note(PossibleMatch)
		}
		inner := w.walk(script, depth+1)
		result.commands = append(result.commands, inner.commands...)
	case "env":
		inner := w.runWords(stripEnvOptions(args), stdinPayload, stdinDynamic, depth)
		result.commands = append(result.commands, inner.commands...)
	case "trap":
		if len(args) > 0 {
			inner := w.walk(args[0], depth+1)
			result.commands = append(result.commands, inner.commands...)
		}
	case "alias":
		w.rememberAliases(args)
	case "su", "runuser":
		if script, ok := commandFlagValue(args); ok {
			inner := w.walk(script, depth+1)
			result.commands = append(result.commands, inner.commands...)
		} else if rest := skipLeadingNonOption(args); len(rest) > 0 {
			inner := w.runWords(rest, stdinPayload, stdinDynamic, depth)
			result.commands = append(result.commands, inner.commands...)
		}
	case "script":
		if script, ok := commandFlagValue(args); ok {
			inner := w.walk(script, depth+1)
			result.commands = append(result.commands, inner.commands...)
		}
	case "xargs":
		commandWords, dynamic := xargsCommand(args)
		if dynamic {
			w.note(PossibleMatch)
		}
		if len(commandWords) > 0 {
			inner := w.runWords(commandWords, "", false, depth)
			result.commands = append(result.commands, inner.commands...)
		}
	case "find":
		for _, execWords := range findExecCommands(args) {
			inner := w.runWords(execWords, "", false, depth)
			result.commands = append(result.commands, inner.commands...)
		}
	case "timeout":
		inner := w.runWords(skipTimeoutPrefix(args), stdinPayload, stdinDynamic, depth)
		result.commands = append(result.commands, inner.commands...)
	case "nice":
		inner := w.runWords(skipNicePrefix(args), stdinPayload, stdinDynamic, depth)
		result.commands = append(result.commands, inner.commands...)
	default:
		if runnerPrograms[base] {
			inner := w.runWords(skipRunnerPrefix(base, args), stdinPayload, stdinDynamic, depth)
			result.commands = append(result.commands, inner.commands...)
		}
	}

	if literal, ok, dynamic := literalOutput(base, args, stdinPayload, stdinDynamic); ok {
		result.literal = literal
		result.literalOK = true
		result.dynamic = dynamic
	}
	return result
}

func (w *argvWalker) walkShell(program string, args []string, stdinPayload string, stdinDynamic bool, depth int) ([]ArgvCommand, MatchOutcome) {
	unknownOption := hasUnknownShellOption(args)
	if unknownOption {
		w.note(PossibleMatch)
	}
	if script, ok := commandFlagValue(args); ok {
		if looksComputed(script) {
			inner := w.walk(script, depth+1)
			return inner.commands, PossibleMatch
		}
		inner := w.walk(script, depth+1)
		if inner.dynamic || unknownOption {
			return inner.commands, PossibleMatch
		}
		return inner.commands, NoMatch
	}
	if stdinDynamic || unknownOption {
		return nil, PossibleMatch
	}
	if stdinPayload != "" {
		inner := w.walk(stdinPayload, depth+1)
		if inner.dynamic {
			return inner.commands, PossibleMatch
		}
		return inner.commands, NoMatch
	}
	return nil, NoMatch
}

func hasUnknownShellOption(args []string) bool {
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			return false
		}
		if strings.HasPrefix(arg, "--") {
			name, _, _ := strings.Cut(arg, "=")
			switch name {
			case "--login", "--noprofile", "--norc", "--posix", "--restricted",
				"--verbose", "--debugger", "--dump-strings", "--dump-po-strings",
				"--help", "--version", "--noediting", "--protected":
			case "--rcfile", "--init-file":
				if !strings.Contains(arg, "=") && index+1 < len(args) {
					index++
				}
			default:
				return true
			}
			continue
		}
		if len(arg) > 1 && (arg[0] == '-' || arg[0] == '+') {
			flags := arg[1:]
			for _, flag := range flags {
				if strings.ContainsRune("cilsaeuxvnmrDhbkptBCEFPTH", flag) {
					continue
				}
				return true
			}
			if strings.ContainsAny(flags, "oO") && index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
				index++
			}
			continue
		}
		if arg == "-" {
			continue
		}
		// A non-option word in the argument list is the script file (or the
		// command name after -c), not a shell option.
		return false
	}
	return false
}

func (w *argvWalker) expandAlias(words []string) []string {
	for expansion := 0; expansion < maxAliasExpands; expansion++ {
		value, ok := w.aliases[words[0]]
		if !ok {
			return words
		}
		aliasWords := splitSimpleWords(value)
		if len(aliasWords) == 0 {
			return words
		}
		words = append(aliasWords, words[1:]...)
	}
	w.note(PossibleMatch)
	return words
}

func (w *argvWalker) rememberAliases(args []string) {
	for _, arg := range args {
		name, value, ok := strings.Cut(arg, "=")
		if !ok || name == "" {
			continue
		}
		w.aliases[name] = value
	}
}

func splitSimpleWords(text string) []string {
	tokens := tokenizeShell(text)
	words := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if token.kind == tokenWord {
			words = append(words, token.text)
		}
	}
	return words
}

func stripAssignments(words []string) []string {
	for len(words) > 0 {
		name, _, ok := strings.Cut(words[0], "=")
		if !ok || name == "" || strings.ContainsAny(name, "/.$`") {
			break
		}
		words = words[1:]
	}
	return words
}

func anyComputed(words []string) bool {
	for _, word := range words {
		if looksComputed(word) {
			return true
		}
	}
	return false
}

func commandFlagValue(args []string) (string, bool) {
	for index, arg := range args {
		if arg == "--" {
			return "", false
		}
		if len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.ContainsRune(arg[1:], 'c') {
			if index+1 < len(args) {
				return args[index+1], true
			}
			return "", false
		}
	}
	return "", false
}

func stripEnvOptions(args []string) []string {
	index := 0
	for index < len(args) {
		arg := args[index]
		if arg == "--" {
			index++
			break
		}
		if strings.HasPrefix(arg, "-") {
			if envOptionTakesValue(arg) && index+1 < len(args) {
				index += 2
			} else {
				index++
			}
			continue
		}
		if strings.Contains(arg, "=") {
			index++
			continue
		}
		break
	}
	return args[index:]
}

func envOptionTakesValue(arg string) bool {
	switch arg {
	case "-u", "--unset", "-C", "--chdir", "-S", "--split-string":
		return true
	}
	return false
}

func skipLeadingNonOption(args []string) []string {
	for index, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			return args[index+1:]
		}
	}
	return nil
}

func skipTimeoutPrefix(args []string) []string {
	index := 0
	for index < len(args) {
		arg := args[index]
		if arg == "--" {
			index++
			break
		}
		if strings.HasPrefix(arg, "-") {
			if timeoutOptionTakesValue(arg) && index+1 < len(args) {
				index += 2
			} else {
				index++
			}
			continue
		}
		break
	}
	if index < len(args) {
		index++
	}
	return args[index:]
}

func timeoutOptionTakesValue(arg string) bool {
	switch arg {
	case "-s", "--signal", "-k", "--kill-after":
		return true
	}
	return false
}

func skipNicePrefix(args []string) []string {
	index := 0
	for index < len(args) {
		arg := args[index]
		if arg == "--" {
			index++
			break
		}
		if strings.HasPrefix(arg, "-") {
			if arg == "-n" || arg == "--adjustment" {
				index += 2
				continue
			}
			index++
			continue
		}
		break
	}
	return args[index:]
}

func skipRunnerPrefix(program string, args []string) []string {
	index := 0
	for index < len(args) {
		arg := args[index]
		if arg == "--" {
			index++
			break
		}
		if strings.HasPrefix(arg, "-") {
			if runnerOptionTakesValue(program, arg) && index+1 < len(args) {
				index += 2
			} else {
				index++
			}
			continue
		}
		break
	}
	return args[index:]
}

func runnerOptionTakesValue(program, arg string) bool {
	switch program {
	case "unshare":
		return arg == "-s" || arg == "--setgroups" || arg == "-G" || arg == "--groups" || arg == "-w" || arg == "--wd" || arg == "--map-user" || arg == "--map-group"
	case "setpriv":
		return arg == "--reuid" || arg == "--regid" || arg == "--groups" || arg == "--inh-caps" || arg == "--ambient-caps" || arg == "--bounding-set"
	case "nsenter":
		return arg == "-t" || arg == "--target" || arg == "-S" || arg == "--setuid" || arg == "-G" || arg == "--setgid"
	case "systemd-run":
		return arg == "-p" || arg == "--property" || arg == "-E" || arg == "--setenv" || arg == "-u" || arg == "--unit" || arg == "--description"
	}
	return false
}

func xargsCommand(args []string) ([]string, bool) {
	index := 0
	dynamic := false
	for index < len(args) {
		arg := args[index]
		if arg == "--" {
			index++
			break
		}
		if !strings.HasPrefix(arg, "-") {
			break
		}
		if xargsOptionTakesValue(arg) && index+1 < len(args) {
			if arg == "-I" || arg == "--replace" {
				dynamic = true
			}
			index += 2
			continue
		}
		index++
	}
	commandWords := args[index:]
	if len(commandWords) == 0 {
		return nil, dynamic
	}
	if dynamic || anyComputed(commandWords) {
		dynamic = true
	}
	return commandWords, dynamic
}

func xargsOptionTakesValue(arg string) bool {
	switch arg {
	case "-I", "--replace", "-n", "--max-args", "-P", "--max-procs",
		"-L", "--max-lines", "-s", "--max-chars", "-E", "--eof",
		"-d", "--delimiter", "-a", "--arg-file":
		return true
	}
	return false
}

func findExecCommands(args []string) [][]string {
	var commands [][]string
	for index := 0; index < len(args); index++ {
		if args[index] != "-exec" && args[index] != "-execdir" {
			continue
		}
		var command []string
		for index++; index < len(args); index++ {
			if args[index] == ";" || args[index] == "+" {
				break
			}
			command = append(command, args[index])
		}
		if len(command) > 0 {
			commands = append(commands, command)
		}
	}
	return commands
}

func literalOutput(program string, args []string, stdinPayload string, stdinDynamic bool) (string, bool, bool) {
	switch program {
	case "echo":
		words := args
		if len(words) > 0 && strings.HasPrefix(words[0], "-") {
			words = words[1:]
		}
		return strings.Join(words, " "), true, anyComputed(words)
	case "printf":
		return strings.Join(args, " "), true, anyComputed(args)
	case "cat":
		if stdinPayload != "" {
			return stdinPayload, true, stdinDynamic
		}
	}
	return "", false, false
}
