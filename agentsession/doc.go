// Package agentsession represents agent session identities. Parse preserves
// host qualifiers and leaves raw IDs unresolved.
//
// Detector uses DefaultSources for Claude Code, Codex and Pi (including omp's
// marker). It reports malformed values and conflicting sources; callers can
// choose or extend Sources to suit their environment. Use Parse for a
// reference and Canonicalize with a known agent to qualify a raw ID. Callers
// resolve ambiguous IDs against their own stores; no agent is inferred from an
// ID's shape. A native ID containing a colon must be prefixed with its agent
// before parsing.
package agentsession
