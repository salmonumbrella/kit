package agentsession

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// SessionRef identifies a session on an optional host. An empty Agent means
// the ID is raw and still needs resolution.
type SessionRef struct {
	Host  string
	Agent string
	ID    string
}

var (
	agentPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	tokenPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	idPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

func validateAgent(agent string) error {
	if !agentPattern.MatchString(agent) {
		return fmt.Errorf("invalid session agent %q", agent)
	}
	return nil
}

// Validate checks the host, agent and native ID. Agent names are 1–32
// lowercase ASCII letters, digits or hyphens and start with a letter or digit.
// Hosts and raw IDs are 1–128 ASCII letters, digits, dots, underscores or
// hyphens and start with a letter or digit. Other agent-qualified IDs have the
// same limit and may also contain colons. Claude and Codex require hyphenated
// UUIDs. Validate does not change the reference.
func (r SessionRef) Validate() error {
	if r.Host != "" && !tokenPattern.MatchString(r.Host) {
		return errors.New("invalid session host")
	}
	if r.Agent != "" {
		if err := validateAgent(r.Agent); err != nil {
			return err
		}
	}
	switch r.Agent {
	case "":
		if !tokenPattern.MatchString(r.ID) {
			return errors.New("invalid raw session ID")
		}
	case "claude", "codex":
		if len(r.ID) != 36 || uuid.Validate(r.ID) != nil {
			return fmt.Errorf("%s session ID must be a UUID", r.Agent)
		}
	default:
		if !idPattern.MatchString(r.ID) {
			return fmt.Errorf("invalid %s session ID", r.Agent)
		}
	}
	return nil
}

// String formats a valid reference as [host~][agent:]id. References returned
// by Parse, Detect and Canonicalize normalize Claude and Codex UUIDs to
// lowercase; raw IDs and other agents' IDs retain their case. A manually
// constructed reference must be normalized before calling String if it needs
// to round-trip through Parse unchanged.
func (r SessionRef) String() string {
	text := r.ID
	if r.Agent != "" {
		text = r.Agent + ":" + text
	}
	if r.Host != "" {
		text = r.Host + "~" + text
	}
	return text
}

// normalize validates a reference before normalizing UUID case.
func (r SessionRef) normalize() (SessionRef, error) {
	if err := r.Validate(); err != nil {
		return SessionRef{}, err
	}
	if r.Agent == "claude" || r.Agent == "codex" {
		r.ID = strings.ToLower(r.ID)
	}
	return r, nil
}

// Parse splits a reference at the host separator and the first colon.
// Everything after that colon belongs to the native ID.
func Parse(text string) (SessionRef, error) {
	var r SessionRef
	if host, rest, ok := strings.Cut(text, "~"); ok {
		if host == "" {
			return SessionRef{}, errors.New("empty session host")
		}
		r.Host, text = host, rest
	}
	if agent, rest, ok := strings.Cut(text, ":"); ok {
		if agent == "" {
			return SessionRef{}, errors.New("empty session agent")
		}
		r.Agent, text = agent, rest
	}
	r.ID = text
	return r.normalize()
}

// ErrRawID means that a raw ID cannot be canonicalized without an agent.
var ErrRawID = errors.New("raw session ID requires an agent")

// ConflictError reports conflicting session sources or a prefix that disagrees
// with the agent supplied to Canonicalize.
type ConflictError struct {
	// Variables names the disagreeing environment variables, if any.
	Variables     []string
	prefix, agent string
}

func (e *ConflictError) Error() string {
	if len(e.Variables) > 0 {
		return "conflicting session variables: " + strings.Join(e.Variables, ", ")
	}
	return fmt.Sprintf("session prefix %q conflicts with agent %q", e.prefix, e.agent)
}

// Canonicalize returns an agent-qualified reference. A supplied agent must
// match any existing prefix. Without either it returns ErrRawID.
func Canonicalize(text, agent string) (SessionRef, error) {
	r, err := Parse(text)
	if err != nil {
		return SessionRef{}, err
	}
	if r.Agent != "" {
		if agent == "" || agent == r.Agent {
			return r, nil
		}
		if err := validateAgent(agent); err != nil {
			return SessionRef{}, err
		}
		return SessionRef{}, &ConflictError{prefix: r.Agent, agent: agent}
	}
	if agent == "" {
		return SessionRef{}, ErrRawID
	}
	r.Agent = agent
	return r.normalize()
}
