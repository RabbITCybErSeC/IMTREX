package intercept

// MatchOutcome classifies how an interception rule matched a shell command.
//
// A plain Match means the decoded command definitely matched the rule. A
// PossibleMatch means the command could not be decoded completely (a runtime
// variable, a glob in the program word, a shell consuming a pipe, or a nesting
// limit), so the rule cannot be ruled out. Deny and ask rules treat a possible
// match as an approval request rather than letting the call through.
type MatchOutcome int

const (
	NoMatch MatchOutcome = iota
	Match
	PossibleMatch
)

// ArgvCommand is one decoded simple command found while walking a shell
// command line. Program is the base name (path removed), Args are the decoded
// words after the program, and Raw is the reconstructed command text.
type ArgvCommand struct {
	Program string
	Args    []string
	Raw     string
	Dynamic bool
}

// RuleDecision is the result of evaluating one argv rule against one command.
// It carries the rule identity and the effective decision so callers can build
// an approval request without re-reading the rule.
type RuleDecision struct {
	RuleID         string
	RuleName       string
	Action         string
	Outcome        MatchOutcome
	Message        string
	TimeoutEnabled bool
	TimeoutSeconds int
	TimeoutAction  string
}
