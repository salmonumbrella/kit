// Package agentsession represents agent session identities. Parse preserves
// host qualifiers and leaves raw IDs unresolved. Canonicalize requires an
// explicit agent for a raw ID, even if the ID looks like a UUID.
//
// Callers resolve ambiguous IDs against their own stores. A native ID that
// contains a colon must be prefixed with its agent before parsing.
package agentsession
