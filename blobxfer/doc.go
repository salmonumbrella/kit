// Package blobxfer resumes transfers through a private local spool and
// verifies the complete object before handing its bytes to the application.
// The application supplies a durable Store, scopes access, enforces quotas
// and owns the protocol, final storage and publication transaction.
//
// Start binds a session to a length and SHA-256. Its transitions are
//
//	Open -> Open       Append advances the durable offset
//	Open -> Open       failed verification advances the generation and resets the offset
//	Open -> Complete   verification and the application's commit both succeed
//	Open -> Expired    Abort or access at or after the deadline
//
// Append accepts 1 through MaxChunk bytes at the exact next offset, up to
// the declared length. Gaps, identical retries, conflicting retries and
// appends after completion return an OffsetError with the current offset.
// No bytes are compared or written on an offset conflict. After cancellation
// or an ambiguous store error, use Status to resume. The next append truncates
// any tail beyond the persisted offset.
//
// Call Finalize separately at full length, including for an empty object.
// A VerifyError reports a durable reset. A callback error leaves the full
// upload available for retry. Finalize can repeat the callback concurrently
// or after a crash between custody and completion, so the callback must be
// idempotent. A completed session returns immediately on retry.
//
// Cancellation stops work at context checks, including reads during hashing
// and commit. Abort expires the session and allows a fresh Start. Neither
// cancellation nor expiry can undo a commit already in progress. If expiry
// wins that race, the application must check its own custody record.
// ErrExpired matches ErrNotFound.
//
// Give each store a dedicated spool directory, separate from committed data.
// Expiry is lazy. Applications should reap abandoned rows, for example by
// calling Abort on expired sessions.
// Sweep reclaims leftover files using global store visibility and leaves open
// sessions alone, even past their deadline. Its removal count does not signal
// that a scan has reached the end of the directory.
package blobxfer
