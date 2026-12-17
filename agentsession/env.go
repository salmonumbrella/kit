package agentsession

import "fmt"

// Source names an environment variable holding a native session ID for Agent.
// If Marker is set to "1", MarkerAgent replaces Agent.
type Source struct {
	Agent       string
	Variable    string
	Marker      string
	MarkerAgent string
}

// DefaultSources returns a fresh list of standard harness variables.
func DefaultSources() []Source {
	return []Source{
		{Agent: "claude", Variable: "CLAUDE_CODE_SESSION_ID"},
		{Agent: "codex", Variable: "CODEX_THREAD_ID"},
		{Agent: "codex", Variable: "CODEX_SESSION_ID"},
		{Agent: "pi", Variable: "PI_SESSION_ID", Marker: "OMPCODE", MarkerAgent: "omp"},
	}
}

// Detector reads exactly the configured Sources. Nil selects DefaultSources.
// To extend the defaults, use append(DefaultSources(), extra...).
type Detector struct {
	Sources []Source
}

// Detect reads nonempty session IDs with getenv (typically os.Getenv).
// It returns the zero reference and nil if none are set, or a ConflictError
// if two sources name different sessions, including a distinct thread and root.
func (d Detector) Detect(getenv func(string) string) (SessionRef, error) {
	sources := d.Sources
	if sources == nil {
		sources = DefaultSources()
	}
	var found SessionRef
	var variable string
	for _, source := range sources {
		id := getenv(source.Variable)
		if id == "" {
			continue
		}
		agent := source.Agent
		if source.Marker != "" && getenv(source.Marker) == "1" {
			agent = source.MarkerAgent
		}
		if agent == "" {
			return SessionRef{}, fmt.Errorf("%s: missing session agent", source.Variable)
		}
		ref := SessionRef{Agent: agent, ID: id}
		if err := ref.Validate(); err != nil {
			return SessionRef{}, fmt.Errorf("%s: %w", source.Variable, err)
		}
		if found.ID == "" {
			found, variable = ref, source.Variable
		} else if ref != found {
			return SessionRef{}, &ConflictError{Variables: []string{variable, source.Variable}}
		}
	}
	return found, nil
}
