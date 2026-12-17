// Package agentsession represents agent session identities. Parse preserves
// host qualifiers and leaves raw IDs unresolved. Claude and Codex IDs must be
// hyphenated UUIDs; Parse, Detect and Canonicalize normalize them to lowercase.
// Other IDs retain their case. Hosts and raw IDs are at most 128 characters,
// agent names at most 32, and agent-qualified IDs at most 128. Validate
// describes the permitted characters and UUID rule.
//
// Detector uses DefaultSources for Claude Code, Codex and Pi (including omp's
// marker). It reports malformed values and conflicting sources; callers can
// choose or extend Sources to suit their environment. A zero result means no
// source was set. Use Parse for a reference and Canonicalize with a known agent
// to qualify a raw ID. Callers resolve ambiguous IDs against their own stores;
// no agent is inferred from an ID's shape. A native ID containing a colon must
// be prefixed with its agent before parsing.
package agentsession
