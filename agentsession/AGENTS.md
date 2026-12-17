# Agent session identity

- Never infer an agent from an ID's shape. Callers resolve raw IDs against
  their stores and supply an agent to canonicalize them.
- Reserve `~` for the host qualifier. Keep the ID after the first `:` opaque,
  including any further colons. Callers prefix native IDs containing `:`
  with the agent before parsing.
- Report conflicting sources even when one variable names a thread and the
  other its root. Callers own source selection, override variables and
  product-specific agent name mappings.
