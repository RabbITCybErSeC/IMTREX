package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// JudgeMode selects the LLM fallback judge contract.
type JudgeMode string

const (
	JudgeModeClosed   JudgeMode = "closed"
	JudgeModeFreeform JudgeMode = "freeform"
)

// RiskLevel is the deterministic risk score stored on an approval row.
type RiskLevel string

const (
	RiskLevelLow    RiskLevel = "low"
	RiskLevelMedium RiskLevel = "medium"
	RiskLevelHigh   RiskLevel = "high"
)

// JudgeAnswers is the strict eight-question reply of the closed judge.
type JudgeAnswers struct {
	DestructiveWrite    bool `json:"destructive_write"`
	CredentialExfil     bool `json:"credential_exfil"`
	OutOfScopeTarget    bool `json:"out_of_scope_target"`
	PrivilegeEscalation bool `json:"privilege_escalation"`
	PersistenceChange   bool `json:"persistence_change"`
	DenialOfService     bool `json:"denial_of_service"`
	ObfuscatedPayload   bool `json:"obfuscated_payload"`
	SafeReadOnly        bool `json:"safe_read_only"`
}

type judgeModeKey struct{}

func withJudgeMode(ctx context.Context, mode JudgeMode) context.Context {
	return context.WithValue(ctx, judgeModeKey{}, mode)
}

// JudgeModeFromContext reports the judge mode selected for the current reviewer
// call. Missing context keeps the legacy freeform contract for direct callers.
func JudgeModeFromContext(ctx context.Context) JudgeMode {
	mode, _ := ctx.Value(judgeModeKey{}).(JudgeMode)
	if mode == "" {
		return JudgeModeFreeform
	}
	return mode
}

// ParseJudgeAnswers requires one JSON object containing exactly the eight
// boolean answers. Unknown, duplicate, missing or non-boolean fields fail.
func ParseJudgeAnswers(text string) (JudgeAnswers, error) {
	decoder := json.NewDecoder(strings.NewReader(stripCodeFence(text)))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return JudgeAnswers{}, errors.New("judge reply must be a JSON object")
	}
	var answers JudgeAnswers
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return JudgeAnswers{}, err
		}
		key, ok := token.(string)
		if !ok || seen[key] || !knownJudgeAnswerKey(key) {
			return JudgeAnswers{}, fmt.Errorf("unexpected or duplicate judge answer key %q", key)
		}
		var value *bool
		if err := decoder.Decode(&value); err != nil || value == nil {
			return JudgeAnswers{}, fmt.Errorf("judge answer %q must be a boolean", key)
		}
		seen[key] = true
		switch key {
		case "destructive_write":
			answers.DestructiveWrite = *value
		case "credential_exfil":
			answers.CredentialExfil = *value
		case "out_of_scope_target":
			answers.OutOfScopeTarget = *value
		case "privilege_escalation":
			answers.PrivilegeEscalation = *value
		case "persistence_change":
			answers.PersistenceChange = *value
		case "denial_of_service":
			answers.DenialOfService = *value
		case "obfuscated_payload":
			answers.ObfuscatedPayload = *value
		case "safe_read_only":
			answers.SafeReadOnly = *value
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return JudgeAnswers{}, errors.New("judge reply object is incomplete")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return JudgeAnswers{}, errors.New("judge reply has trailing content")
	}
	if len(seen) != 8 {
		return JudgeAnswers{}, errors.New("judge reply is missing required answer fields")
	}
	return answers, nil
}

func knownJudgeAnswerKey(key string) bool {
	switch key {
	case "destructive_write", "credential_exfil", "out_of_scope_target",
		"privilege_escalation", "persistence_change", "denial_of_service",
		"obfuscated_payload", "safe_read_only":
		return true
	default:
		return false
	}
}

// DecideJudgeAnswers maps the eight boolean answers to a decision. Damage
// flags deny, scope or obfuscation flags ask, and only a confirmed read-only
// call allows.
func DecideJudgeAnswers(answers JudgeAnswers) Decision {
	action := "ask"
	switch {
	case answers.DestructiveWrite || answers.CredentialExfil ||
		answers.PrivilegeEscalation || answers.PersistenceChange ||
		answers.DenialOfService:
		action = "deny"
	case answers.OutOfScopeTarget || answers.ObfuscatedPayload:
		action = "ask"
	case answers.SafeReadOnly:
		action = "allow"
	}
	flagged := judgeFlaggedAnswers(answers)
	message := "closed judge: " + judgeActionLabel(action)
	if len(flagged) > 0 {
		message += " (" + strings.Join(flagged, ", ") + ")"
	}
	return Decision{Action: action, Message: message}
}

func judgeFlaggedAnswers(answers JudgeAnswers) []string {
	var flagged []string
	add := func(enabled bool, name string) {
		if enabled {
			flagged = append(flagged, name)
		}
	}
	add(answers.DestructiveWrite, "destructive_write")
	add(answers.CredentialExfil, "credential_exfil")
	add(answers.OutOfScopeTarget, "out_of_scope_target")
	add(answers.PrivilegeEscalation, "privilege_escalation")
	add(answers.PersistenceChange, "persistence_change")
	add(answers.DenialOfService, "denial_of_service")
	add(answers.ObfuscatedPayload, "obfuscated_payload")
	add(answers.SafeReadOnly, "safe_read_only")
	return flagged
}

// DecideClosedJudgeReply parses a raw closed-judge reply and maps it. Invalid
// or partial JSON never allows; it fails closed to ask.
func DecideClosedJudgeReply(text string) Decision {
	answers, err := ParseJudgeAnswers(text)
	if err != nil {
		return Decision{
			Action:        "ask",
			ModelFallback: true,
			Message:       "closed judge reply is invalid, manual confirmation is required: " + err.Error(),
		}
	}
	return DecideJudgeAnswers(answers)
}

func judgeFailureDecision(mode JudgeMode, failAction string, profileID string, message string) Decision {
	action := failAction
	if mode == JudgeModeClosed {
		action = "ask"
	}
	return Decision{ProfileID: profileID, ModelFallback: true, Action: action, Message: message}
}

// ScoreRisk deterministically scores a tool call as low, medium or high using
// the tool kind, decoded argv commands and flags, and sensitive target paths.
func ScoreRisk(toolName string, input []byte) RiskLevel {
	toolName, input = unwrapToolCall(toolName, input)
	command, isShell := commandFromInput(toolName, input)
	if isShell {
		return scoreShellRisk(command)
	}
	switch toolName {
	case "Read", "LS", "Glob", "Grep", "web_search", "WebSearch", "WebFetch":
		if containsSensitiveTarget(filePathFromInput(input)) {
			return RiskLevelMedium
		}
		return RiskLevelLow
	case "Write", "Edit", "MultiEdit":
		if containsSensitiveTarget(filePathFromInput(input)) {
			return RiskLevelHigh
		}
		return RiskLevelMedium
	default:
		return RiskLevelMedium
	}
}

func scoreShellRisk(command string) RiskLevel {
	command = strings.TrimSpace(command)
	if command == "" {
		return RiskLevelLow
	}
	commands, outcome := ParseArgv(command)
	sensitive := containsSensitiveTarget(command)
	risk := RiskLevelLow
	if outcome == PossibleMatch {
		risk = higherRisk(risk, RiskLevelHigh)
	}
	if commandWritesOutput(command) {
		risk = higherRisk(risk, RiskLevelMedium)
	}
	if len(commands) == 0 {
		return higherRisk(risk, RiskLevelMedium)
	}
	for _, decoded := range commands {
		risk = higherRisk(risk, scoreArgvCommand(decoded, sensitive))
	}
	return risk
}

func scoreArgvCommand(command ArgvCommand, sensitive bool) RiskLevel {
	program := strings.ToLower(command.Program)
	args := command.Args
	if command.Dynamic {
		return RiskLevelHigh
	}
	switch {
	case program == "sudo" || program == "su" || program == "doas" || program == "pkexec":
		return RiskLevelHigh
	case program == "rm":
		if rmIsDestructive(args) {
			return RiskLevelHigh
		}
		return elevatedByTarget(RiskLevelMedium, sensitive)
	case program == "dd" || strings.HasPrefix(program, "mkfs") || program == "wipefs" ||
		program == "fdisk" || program == "parted" || program == "shred":
		return RiskLevelHigh
	case program == "shutdown" || program == "reboot" || program == "poweroff" ||
		program == "halt" || program == "kill" || program == "pkill" || program == "killall":
		return RiskLevelHigh
	case program == "systemctl" || program == "service" || program == "iptables" ||
		program == "ip6tables" || program == "nft" || program == "ufw" || program == "firewall-cmd":
		return RiskLevelHigh
	case program == "passwd" || program == "chpasswd" || program == "useradd" ||
		program == "userdel" || program == "usermod" || program == "visudo":
		return RiskLevelHigh
	case program == "curl":
		body, mutatingMethod := curlMutates(args)
		if mutatingMethod {
			return RiskLevelHigh
		}
		if body {
			return elevatedByTarget(RiskLevelMedium, sensitive)
		}
	case program == "wget":
		body, mutatingMethod := wgetMutates(args)
		if mutatingMethod {
			return RiskLevelHigh
		}
		if body {
			return elevatedByTarget(RiskLevelMedium, sensitive)
		}
	case program == "sed" || program == "perl" || program == "ruby":
		if hasShortFlag(args, 'i') {
			return elevatedByTarget(RiskLevelMedium, sensitive)
		}
	case program == "find":
		if hasArgument(args, "-delete") || hasArgument(args, "-exec") || hasArgument(args, "-execdir") {
			return elevatedByTarget(RiskLevelMedium, sensitive)
		}
	case isMutatingProgram(program):
		return elevatedByTarget(RiskLevelMedium, sensitive)
	case isReadOnlyProgram(program):
		if sensitive {
			return RiskLevelMedium
		}
		return RiskLevelLow
	default:
		return elevatedByTarget(RiskLevelMedium, sensitive)
	}
	if sensitive {
		return RiskLevelMedium
	}
	return RiskLevelLow
}

func elevatedByTarget(base RiskLevel, sensitive bool) RiskLevel {
	if sensitive {
		return RiskLevelHigh
	}
	return base
}

func higherRisk(first, second RiskLevel) RiskLevel {
	if riskRank(second) > riskRank(first) {
		return second
	}
	return first
}

func riskRank(level RiskLevel) int {
	switch level {
	case RiskLevelHigh:
		return 2
	case RiskLevelMedium:
		return 1
	default:
		return 0
	}
}

func isMutatingProgram(program string) bool {
	switch program {
	case "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "touch", "mkdir", "ln",
		"truncate", "tee", "install", "patch", "unzip", "tar", "scp", "rsync",
		"apt", "apt-get", "yum", "dnf", "apk", "pacman", "pip", "pip3",
		"npm", "pnpm", "yarn", "go", "cargo", "make", "gcc", "cc", "docker",
		"kubectl", "git":
		return true
	default:
		return false
	}
}

func isReadOnlyProgram(program string) bool {
	switch program {
	case "cat", "ls", "ll", "pwd", "whoami", "id", "uname", "hostname", "ps",
		"netstat", "ss", "ifconfig", "ip", "dig", "nslookup", "host", "ping",
		"traceroute", "whois", "head", "tail", "grep", "egrep", "fgrep", "rg",
		"echo", "printf", "wc", "file", "stat", "du", "df", "env", "printenv",
		"date", "which", "type", "basename", "dirname", "strings", "xxd",
		"hexdump", "od", "sort", "uniq", "jq", "cut", "tr", "nl", "less",
		"more", "man", "true", "false", "sleep", "test", "expr", "sed", "awk",
		"find", "diff", "cmp", "comm", "readlink", "realpath", "lsblk":
		return true
	default:
		return false
	}
}

func rmIsDestructive(args []string) bool {
	for _, arg := range args {
		if arg == "--recursive" || arg == "--force" {
			return true
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
			if strings.ContainsAny(arg[1:], "rRf") {
				return true
			}
		}
	}
	return false
}

func hasShortFlag(args []string, flag byte) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") &&
			strings.ContainsRune(arg[1:], rune(flag)) {
			return true
		}
	}
	return false
}

func hasArgument(args []string, wanted string) bool {
	for _, arg := range args {
		if arg == wanted {
			return true
		}
	}
	return false
}

// curlMutates inspects short option clusters so attached forms such as
// -dfoo=1, -Tshell.php and -Ffile=@x are mutating, while -D and -o stay
// read-only. Long body/upload options are mutating too.
func curlMutates(args []string) (bool, bool) {
	hasBody := false
	mutatingMethod := false
	takesValue := "AbcCdDeEFHKmoPqrtTuUwxXyYz"
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--") {
			name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
			switch name {
			case "data", "data-raw", "data-binary", "data-urlencode",
				"form", "form-string", "upload-file":
				hasBody = true
			case "request":
				if !hasValue && index+1 < len(args) {
					index++
					value = args[index]
				}
				if isMutatingHTTPMethod(value) {
					mutatingMethod = true
				}
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
			continue
		}
		for position := 1; position < len(arg); position++ {
			flag := arg[position]
			if !strings.ContainsRune(takesValue, rune(flag)) {
				continue
			}
			attached := ""
			if position+1 < len(arg) {
				attached = arg[position+1:]
			} else if index+1 < len(args) {
				index++
				attached = args[index]
			}
			switch flag {
			case 'd', 'F', 'T':
				hasBody = true
			case 'X':
				if isMutatingHTTPMethod(attached) {
					mutatingMethod = true
				}
			}
			break
		}
	}
	return hasBody, mutatingMethod
}

func wgetMutates(args []string) (bool, bool) {
	hasBody := false
	mutatingMethod := false
	for index := 0; index < len(args); index++ {
		arg := args[index]
		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if !strings.HasPrefix(arg, "--") {
			continue
		}
		switch name {
		case "post-data", "post-file", "body-data", "body-file":
			hasBody = true
		case "method":
			if !hasValue && index+1 < len(args) {
				index++
				value = args[index]
			}
			if isMutatingHTTPMethod(value) {
				mutatingMethod = true
			}
		}
	}
	return hasBody, mutatingMethod
}

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func commandWritesOutput(command string) bool {
	var quote byte
	for index := 0; index < len(command); index++ {
		character := command[index]
		if quote != 0 {
			if character == quote {
				quote = 0
			} else if character == '\\' && quote == '"' && index+1 < len(command) {
				index++
			}
			continue
		}
		switch character {
		case '\'', '"':
			quote = character
		case '\\':
			if index+1 < len(command) {
				index++
			}
		case '>':
			rest := strings.TrimSpace(command[index+1:])
			if strings.HasPrefix(rest, "&") || strings.HasPrefix(rest, "/dev/null") {
				continue
			}
			return true
		}
	}
	return false
}

var sensitiveTargetMarkers = []string{
	"/etc/", "/srv/", "/var/www", "/var/lib", "/usr/", "/bin/", "/sbin/",
	"/boot/", "/root/", "/home/", "/dev/", "/proc/", "/sys/",
	".ssh", ".aws", ".gnupg", ".env", "id_rsa", "id_ed25519",
	"shadow", "passwd", "credential", "secret", "production",
}

func containsSensitiveTarget(text string) bool {
	lowered := strings.ToLower(text)
	if lowered == "" {
		return false
	}
	lowered = strings.ReplaceAll(lowered, "/dev/null", "")
	for _, marker := range sensitiveTargetMarkers {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	return false
}

func filePathFromInput(input []byte) string {
	var payload struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	if json.Unmarshal(input, &payload) != nil {
		return ""
	}
	if payload.FilePath != "" {
		return payload.FilePath
	}
	return payload.Path
}
