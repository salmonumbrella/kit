# blobxfer instructions

Keep the transfer core independent of transports, authorization, session
schemas and custody policy. The application supplies the store and commit.

- Dedicate each private spool directory to one store. IDs are unique across
  namespaces and never reused. Keep committed data outside the spool.
- The caller must ensure the spool's ancestors are durable; OpenSpool syncs
  the spool's entry in its immediate parent.
- Hold the store's per-ID exclusion across the offset check, tail truncation,
  write and file sync. Persist the offset only after the bytes and first
  directory entry are synced. On Windows, `atomicfile.SyncDir` is a no-op
  and durability relies on file sync.
- A full generation is immutable. Hash the complete file before each commit,
  rewind the same handle and pass only a reader. Empty objects need no file.
  A missing file is valid only at offset zero.
- Run commit outside the store lock. It may repeat after a crash. Check the
  generation again before resetting or completing a session.
- Reset advances the generation and zeroes the offset together. Remove the
  old generation only after reset, completion or expiry persists. Windows
  may keep an open file in place until a later sweep.
- Sweep only canonical generation files. Use global `Peek` regardless of the
  caller's namespace. Never mutate rows or infer expiry from the clock in
  Sweep. A scoped lookup can hide another namespace's live session.
