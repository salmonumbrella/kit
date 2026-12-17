// Package agentsessiontest supplies synthetic session identities and harness
// environments for testing tools that consume agentsession references.
package agentsessiontest

import (
	"strings"

	"go.kenn.io/kit/agentsession"
)

// Native session IDs used in both fixture tables.
const (
	ClaudeID = "aabbccdd-1111-4222-8333-444455556666"
	CodexID  = "019ABCde-1234-7567-89ab-0123456789ab"
	PiID     = "pi_42.1"
	OmpID    = "Omp-42"
)

// Ref describes a Parse input and its expected result.
type Ref struct {
	Text      string
	Want      agentsession.SessionRef
	WantError bool
}

// Refs returns valid and malformed references, including unresolved raw IDs.
func Refs() []Ref {
	return []Ref{
		{Text: "claude:" + ClaudeID, Want: agentsession.SessionRef{Agent: "claude", ID: ClaudeID}},
		{Text: "codex:" + CodexID, Want: agentsession.SessionRef{Agent: "codex", ID: strings.ToLower(CodexID)}},
		{Text: "pi:" + PiID, Want: agentsession.SessionRef{Agent: "pi", ID: PiID}},
		{Text: "omp:" + OmpID, Want: agentsession.SessionRef{Agent: "omp", ID: OmpID}},
		{Text: ClaudeID, Want: agentsession.SessionRef{ID: ClaudeID}},
		{Text: "dev~" + ClaudeID, Want: agentsession.SessionRef{Host: "dev", ID: ClaudeID}},
		{Text: "dev~codex:" + CodexID, Want: agentsession.SessionRef{Host: "dev", Agent: "codex", ID: strings.ToLower(CodexID)}},
		{Text: "codebuff:proj:sess", Want: agentsession.SessionRef{Agent: "codebuff", ID: "proj:sess"}},
		{Text: "dev~kimi:workdir:agent:sess", Want: agentsession.SessionRef{Host: "dev", Agent: "kimi", ID: "workdir:agent:sess"}},
		{Text: "codex:abc", WantError: true},
		{Text: "dev~pi:one~two", WantError: true},
		{Text: "dev~other~pi:id", WantError: true},
		{Text: "", WantError: true},
		{Text: "~id", WantError: true},
		{Text: ":id", WantError: true},
		{Text: "pi:", WantError: true},
		{Text: "Claude:id", WantError: true},
		{Text: "a_b:id", WantError: true},
		{Text: "-a:id", WantError: true},
		{Text: "pi:/path", WantError: true},
		{Text: "pi:id\n", WantError: true},
		{Text: "codex:urn:uuid:" + CodexID, WantError: true},
		{Text: "codex:" + strings.ReplaceAll(CodexID, "-", ""), WantError: true},
		{Text: "codex:" + strings.Replace(CodexID, "-", "x", 1), WantError: true},
	}
}

// Environment describes a default Detector input and its expected result.
// Conflict names disagreeing variables. Invalid names a malformed value's variable.
type Environment struct {
	Name     string
	Env      map[string]string
	Want     agentsession.SessionRef
	Conflict []string
	Invalid  string
}

// Environments returns fresh synthetic harness environments.
func Environments() []Environment {
	codex := agentsession.SessionRef{Agent: "codex", ID: strings.ToLower(CodexID)}
	pi := agentsession.SessionRef{Agent: "pi", ID: PiID}
	return []Environment{
		{
			Name:     "different Codex thread and root",
			Env:      map[string]string{"CODEX_THREAD_ID": CodexID, "CODEX_SESSION_ID": ClaudeID},
			Conflict: []string{"CODEX_THREAD_ID", "CODEX_SESSION_ID"},
		},
		{Name: "empty", Env: map[string]string{"PI_SESSION_ID": "", "OMPCODE": "1"}},
		{Name: "Claude Code", Env: map[string]string{"CLAUDE_CODE_SESSION_ID": ClaudeID}, Want: agentsession.SessionRef{Agent: "claude", ID: ClaudeID}},
		{Name: "same ID for different agents", Env: map[string]string{"CLAUDE_CODE_SESSION_ID": ClaudeID, "PI_SESSION_ID": ClaudeID}, Conflict: []string{"CLAUDE_CODE_SESSION_ID", "PI_SESSION_ID"}},
		{Name: "Codex thread", Env: map[string]string{"CODEX_THREAD_ID": CodexID}, Want: codex},
		{Name: "Codex root", Env: map[string]string{"CODEX_SESSION_ID": CodexID}, Want: codex},
		{Name: "equal Codex IDs", Env: map[string]string{"CODEX_THREAD_ID": CodexID, "CODEX_SESSION_ID": strings.ToLower(CodexID)}, Want: codex},
		{Name: "Pi", Env: map[string]string{"PI_SESSION_ID": PiID}, Want: pi},
		{Name: "marker off", Env: map[string]string{"PI_SESSION_ID": PiID, "OMPCODE": "0"}, Want: pi},
		{Name: "omp", Env: map[string]string{"PI_SESSION_ID": OmpID, "OMPCODE": "1"}, Want: agentsession.SessionRef{Agent: "omp", ID: OmpID}},
		{Name: "invalid root", Env: map[string]string{"CODEX_THREAD_ID": CodexID, "CODEX_SESSION_ID": "abc"}, Invalid: "CODEX_SESSION_ID"},
	}
}
