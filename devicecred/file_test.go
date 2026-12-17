package devicecred_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/devicecred"
	"go.kenn.io/kit/safefileio"
	"go.kenn.io/kit/secretref"
)

func credentialPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	return filepath.Join(dir, "credential")
}

func reserve(t *testing.T, path string) *devicecred.Reservation {
	t.Helper()
	r, err := devicecred.ReserveFile(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Abort()) })
	return r
}

func TestReserveFileRoundTrip(t *testing.T) {
	for _, value := range []string{"fixture", "  inner\tspace\nkept ", strings.Repeat("x", (64<<10)-1)} {
		path := credentialPath(t)
		r := reserve(t, path)
		_, err := devicecred.ReserveFile(path)
		require.ErrorIs(t, err, os.ErrExist)
		require.NoError(t, r.Commit(value))
		require.ErrorIs(t, r.Commit("substitute"), os.ErrClosed)
		require.NoError(t, r.Abort())

		file, err := os.Open(path)
		require.NoError(t, err)
		privateErr := safefileio.ValidatePrivateCurrentUserFile(file)
		require.NoError(t, file.Close())
		require.NoError(t, privateErr)
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, value+"\n", string(raw))
		got, err := (secretref.Ref{File: r.Path()}).Resolve()
		require.NoError(t, err)
		assert.Equal(t, value, got.Value)
	}
}

func TestReservationAbort(t *testing.T) {
	path := credentialPath(t)
	r := reserve(t, path)
	require.NoError(t, r.Abort())
	assert.NoFileExists(t, path)
	require.NoError(t, os.WriteFile(path, []byte("existing"), 0o600))
	require.NoError(t, r.Abort())
	_, err := devicecred.ReserveFile(path)
	require.ErrorIs(t, err, os.ErrExist)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "existing", string(data))
}

func TestReservationInvalidSecret(t *testing.T) {
	for _, value := range []string{"", " \t", "fixture\x00", "fixture\r", "fixture\n", strings.Repeat("x", 64<<10)} {
		path := credentialPath(t)
		r := reserve(t, path)
		err := r.Commit(value)
		require.ErrorIs(t, err, devicecred.ErrInvalid)
		assert.NotContains(t, err.Error(), "fixture")
		assert.NoFileExists(t, path)
	}
}
