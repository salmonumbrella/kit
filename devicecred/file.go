package devicecred

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go.kenn.io/kit/atomicfile"
	"go.kenn.io/kit/safefileio"
)

// Reservation holds an exclusively created private file. Defer Abort after
// reserving it. Do not copy a reservation or use it concurrently.
type Reservation struct {
	path    string
	file    *os.File
	release func()
}

// ReserveFile claims path before requesting a credential. The parent must
// already exist and meet secretref's trust policy. Keep the directory and
// its ancestors protected from modification throughout the reservation. A crash
// can leave an empty reservation; after confirming it is stale, remove it
// before retrying.
func ReserveFile(path string) (*Reservation, error) {
	if path == "" || strings.TrimSpace(path) != path {
		return nil, ErrInvalid
	}
	if runtime.GOOS != "windows" && !filepath.IsAbs(path) {
		// Preserve .. after links for the trusted path walk.
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		path = cwd + string(os.PathSeparator) + path
	}
	resolved, release, err := safefileio.ResolveSecretPath(path)
	if err != nil {
		return nil, err
	}
	file, err := safefileio.CreatePrivateFile(resolved)
	if err != nil {
		release()
		return nil, err
	}
	r := &Reservation{path: resolved, file: file, release: release}
	if err := atomicfile.SyncDir(filepath.Dir(resolved)); err != nil {
		return nil, errors.Join(err, r.Abort())
	}
	return r, nil
}

// Path returns the resolved path to use with secretref.Ref{File: path}.
func (r *Reservation) Path() string { return r.path }

// Commit writes one newline-terminated secret, syncs it and closes the file.
// On failure it discards the reservation.
func (r *Reservation) Commit(secret string) error {
	if r.file == nil {
		return os.ErrClosed
	}
	// Match secretref's write rules so Resolve returns exactly what we wrote.
	if len(secret) >= 64<<10 || strings.TrimSpace(secret) == "" || strings.ContainsRune(secret, 0) ||
		strings.HasSuffix(secret, "\r") || strings.HasSuffix(secret, "\n") {
		return errors.Join(ErrInvalid, r.Abort())
	}
	// Enrollment may have taken place while the reservation was open.
	// Don't send the secret to a moved or newly accessible file.
	if err := r.checkEntry(); err != nil {
		return errors.Join(err, r.Abort())
	}
	if err := safefileio.ValidatePrivateCurrentUserFile(r.file); err != nil {
		return errors.Join(err, r.Abort())
	}
	if _, err := r.file.WriteString(secret + "\n"); err != nil {
		return errors.Join(err, r.Abort())
	}
	if err := r.file.Sync(); err != nil {
		return errors.Join(err, r.Abort())
	}
	return r.finish(true)
}

// Abort closes and removes an unused reservation. It is safe after Commit.
func (r *Reservation) Abort() error {
	if r.file == nil {
		return nil
	}
	return r.finish(false)
}

func (r *Reservation) checkEntry() error {
	created, err := r.file.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(r.path)
	if err != nil {
		return err
	}
	if !os.SameFile(created, current) {
		return errors.New("devicecred: reserved file was replaced")
	}
	return nil
}

func (r *Reservation) finish(commit bool) error {
	defer r.release()
	entryErr := r.checkEntry()
	closeErr := r.file.Close()
	r.file = nil
	if entryErr != nil {
		return errors.Join(entryErr, closeErr)
	}
	if !commit || closeErr != nil {
		return errors.Join(closeErr, os.Remove(r.path))
	}
	return nil
}
