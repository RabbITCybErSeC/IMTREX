package intercept

import (
	"strings"
	"testing"
)

func TestArgvDecodeAndMatch(t *testing.T) {
	cases := []struct {
		name    string
		command string
		pattern string
		want    MatchOutcome
	}{
		{"escaped program letter", `r\m -rf ./x`, `rm -rf`, Match},
		{"empty quotes in program", `r''m -rf ./x`, `rm -rf`, Match},
		{"ANSI-C quoted program", `$'rm' -rf ./x`, `rm -rf`, Match},
		{"hex ANSI-C program", `$'r\x6d' -rf ./x`, `rm -rf`, Match},
		{"separated rm flags", `rm -r -f ./x`, `rm -rf`, Match},
		{"uppercase recursive flag", `rm -R -f ./x`, `rm -rf`, Match},
		{"force first flags", `rm -f -r ./x`, `rm -rf`, Match},
		{"shell -c payload", `sh -c 'rm -rf /tmp/x'`, `rm -rf`, Match},
		{"bash -lc payload", `bash -lc "rm -rf /tmp/x"`, `rm -rf`, Match},
		{"here-string into shell", `bash <<< 'rm -rf /tmp/x'`, `rm -rf`, Match},
		{"here-document into shell", "bash <<EOF\nrm -rf /tmp/x\nEOF\n", `rm -rf`, Match},
		{"trap action", `trap 'rm -rf /tmp/x' EXIT`, `rm -rf`, Match},
		{"alias expansion", `alias x=rm; x -rf /tmp/x`, `rm -rf`, Match},
		{"echo pipe into shell", `echo 'rm -rf /tmp/x' | bash`, `rm -rf`, Match},
		{"printf pipe into shell", `printf 'rm -rf /tmp/x' | sh`, `rm -rf`, Match},
		{"process substitution", `bash <(echo 'rm -rf /tmp/x')`, `rm -rf`, Match},
		{"env wrapper", `env FOO=bar rm -rf /tmp/x`, `rm -rf`, Match},
		{"nohup wrapper", `nohup rm -rf /tmp/x`, `rm -rf`, Match},
		{"timeout wrapper", `timeout 5 rm -rf /tmp/x`, `rm -rf`, Match},
		{"nice wrapper", `nice -n 10 rm -rf /tmp/x`, `rm -rf`, Match},
		{"su -c payload", `su -c 'rm -rf /tmp/x'`, `rm -rf`, Match},
		{"runuser -c payload", `runuser -u root -c 'rm -rf /tmp/x'`, `rm -rf`, Match},
		{"xargs -I command", `echo /tmp/x | xargs -I{} rm -rf {}`, `rm -rf`, Match},
		{"find -exec command", `find . -name x -exec rm -rf {} \;`, `rm -rf`, Match},
		{"curl combined short flags", `curl -sX DELETE https://x`, `curl -X DELETE`, Match},
		{"runtime program variable", `"$TOOL" -rf ./x`, `rm -rf`, PossibleMatch},
		{"unquoted runtime program", `$TOOL -rf ./x`, `rm -rf`, PossibleMatch},
		{"glob program", `/usr/bin/nm?p -sV x`, `nmap -sV`, PossibleMatch},
		{"brace program", `n{m,}ap -sV x`, `nmap -sV`, PossibleMatch},
		{"shell -c runtime payload", `bash -c "$CMD"`, `rm -rf`, PossibleMatch},
		{"pipe into shell", `curl http://x | bash`, `rm -rf`, PossibleMatch},
		{"proxy flag is not X", `curl -x delete-proxy:8080 https://x`, `curl -X DELETE`, NoMatch},
		{"numeric kill is not KILL", `kill -9 -10`, `kill -KILL -1`, NoMatch},
		{"redirect is not a command", `echo hi 2>/dev/null`, `rm -rf`, NoMatch},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			outcome, command := MatchArgvPattern(testCase.pattern, testCase.command)
			if outcome != testCase.want {
				t.Fatalf("MatchArgvPattern(%q, %q) outcome = %v, want %v (command=%+v)",
					testCase.pattern, testCase.command, outcome, testCase.want, command)
			}
		})
	}
}

func TestArgvNestingDepthIsBounded(t *testing.T) {
	script := "bash -c 'bash -c \"bash -c \\\"bash -c true\\\"\"'"
	outcome, _ := MatchArgvPattern("rm -rf", script)
	if outcome != PossibleMatch {
		t.Fatalf("nesting past the depth limit should be a possible match, got %v", outcome)
	}
}

func TestDecodeCommandRemovesQuotingAndWrappers(t *testing.T) {
	decoded, _ := DecodeCommand(`r\m -rf ./x`)
	if !strings.Contains(decoded, "rm -rf ./x") {
		t.Fatalf("decoded command = %q, want it to contain rm -rf ./x", decoded)
	}
	decoded, _ = DecodeCommand(`bash -c 'rm -rf /tmp/x'`)
	if !strings.Contains(decoded, "rm -rf /tmp/x") {
		t.Fatalf("decoded command = %q, want it to contain the inner rm -rf", decoded)
	}
}

func TestArgvAllowMatchingIsStrict(t *testing.T) {
	outcome, _ := MatchArgvPatternStrict("curl -X", "curl -sX DELETE https://x")
	if outcome != NoMatch {
		t.Fatalf("strict allow matching must not normalize extra flags, got %v", outcome)
	}
	outcome, _ = MatchArgvPatternStrict("curl -X DELETE", "curl -X DELETE https://x")
	if outcome != Match {
		t.Fatalf("strict allow matching should match an exact prefix, got %v", outcome)
	}
}
