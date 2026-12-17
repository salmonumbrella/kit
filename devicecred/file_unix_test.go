//go:build unix

package devicecred_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/devicecred"
)

func TestReserveFileRejectsLink(t *testing.T) {
	path := credentialPath(t)
	target := path + ".target"
	require.NoError(t, os.Symlink(target, path))
	_, err := devicecred.ReserveFile(path)
	require.ErrorIs(t, err, os.ErrExist)
	assert.NoFileExists(t, target)
}

func TestReservationPreservesReplacement(t *testing.T) {
	for _, commit := range []bool{false, true} {
		path := credentialPath(t)
		r := reserve(t, path)
		original := path + ".original"
		require.NoError(t, os.Link(path, original))
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.WriteFile(path, []byte("replacement"), 0o600))
		if commit {
			require.Error(t, r.Commit("fixture"))
		} else {
			require.Error(t, r.Abort())
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "replacement", string(data))
		data, err = os.ReadFile(original)
		require.NoError(t, err)
		assert.Empty(t, data)
	}
}

func TestReservationRejectsPermissionChange(t *testing.T) {
	path := credentialPath(t)
	r := reserve(t, path)
	require.NoError(t, os.Chmod(path, 0o644))
	require.Error(t, r.Commit("fixture"))
	assert.NoFileExists(t, path)
}
