package devicecred_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/devicecred"
)

func mint(t *testing.T, s *devicecred.Service) devicecred.Minted {
	t.Helper()
	m, err := s.Mint("group", "station", []string{"read", "write"}, time.Time{})
	require.NoError(t, err)
	return m
}

func TestNewPrefixes(t *testing.T) {
	_, store := setup(t)
	for _, prefix := range []string{"\x00", "\r", "\n", "\x01", "a b", "é", "\x7f", "\xff"} {
		for _, opts := range []devicecred.Options{{CredentialPrefix: prefix}, {TokenPrefix: prefix}} {
			_, err := devicecred.New(store, opts)
			require.ErrorIs(t, err, devicecred.ErrInvalid, "prefix %q", prefix)
		}
	}
	for _, prefix := range []string{"", "!~", "dev_"} {
		_, err := devicecred.New(store, devicecred.Options{CredentialPrefix: prefix, TokenPrefix: prefix})
		require.NoError(t, err, "prefix %q", prefix)
	}
}

func TestMintAndVerify(t *testing.T) {
	s, store := setup(t)
	scopes := []string{"write", "read", "write"}
	m, err := s.Mint("group", "admin", scopes, store.now.Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, []string{"write", "read", "write"}, scopes)
	scopes[0] = "admin"
	r := m.Record()
	assert.Len(t, r.ID, 22)
	assert.Len(t, m.Secret.Value, len("dev_")+43)
	assert.True(t, strings.HasPrefix(m.Secret.Value, "dev_"))
	assert.NotContains(t, fmt.Sprintf("%+v", m), m.Secret.Value)
	assert.Equal(t, sha256.Sum256([]byte(m.Secret.Value)), r.Digest)
	assert.Equal(t, store.now, r.CreatedAt)
	assert.Empty(t, store.records)

	r.Scopes[0] = "admin"
	require.NoError(t, s.Create(t.Context(), m))
	assert.Equal(t, m.Record(), store.records[r.ID])
	want := devicecred.Grant{ID: r.ID, Subject: "group", Scopes: []string{"read", "write"}}
	for _, id := range []string{r.ID, ""} {
		got, err := s.Verify(t.Context(), id, m.Secret.Value)
		require.NoError(t, err)
		require.Equal(t, want, got)
		got.Scopes[0] = "admin"
	}
	m.Secret.Value = "dev_substitute"
	require.ErrorIs(t, s.Create(t.Context(), m), devicecred.ErrInvalid)
	_, err = s.Rotate(t.Context(), r.ID, m)
	require.ErrorIs(t, err, devicecred.ErrInvalid)
}

func TestMintInvalid(t *testing.T) {
	s, store := setup(t)
	for _, name := range []string{"", " padded", "a\nb", "\xff", strings.Repeat("x", 257)} {
		_, err := s.Mint("group", name, []string{"read"}, time.Time{})
		require.ErrorIs(t, err, devicecred.ErrInvalid)
	}
	for _, scopes := range [][]string{nil, {""}, {"read", " read"}} {
		_, err := s.Mint("group", "station", scopes, time.Time{})
		require.ErrorIs(t, err, devicecred.ErrInvalid)
	}
	_, err := s.Mint("", "station", []string{"read"}, time.Time{})
	require.ErrorIs(t, err, devicecred.ErrInvalid)
	_, err = s.Mint("group", "station", []string{"read"}, store.now)
	require.ErrorIs(t, err, devicecred.ErrInvalid)
}

func TestVerifyExistingDigests(t *testing.T) {
	for _, tc := range []struct{ prefix, secret, digest string }{
		{"", "opaque-fixture-01", "d449d9d800380d3291991e019d608d88fb34bc717cda57fd5a0511e09ce28a2e"},
		{"dev_", "dev_fixture-02", "8c13cc6c74b04b69b5fe857a7b8823e1ea69031696abc386f7c8e600765c3528"},
	} {
		_, store := setup(t)
		s, err := devicecred.New(store, devicecred.Options{CredentialPrefix: tc.prefix})
		require.NoError(t, err)
		b, err := hex.DecodeString(tc.digest)
		require.NoError(t, err)
		r := devicecred.Record{ID: "station", Subject: "group", Digest: [sha256.Size]byte(b), Scopes: []string{"read"}}
		require.NoError(t, store.Create(t.Context(), r))
		got, err := s.Verify(t.Context(), "", tc.secret)
		require.NoError(t, err)
		assert.Equal(t, r.ID, got.ID)
		_, err = s.Verify(t.Context(), "other", tc.secret)
		require.ErrorIs(t, err, devicecred.ErrUnauthorized)
	}
}

func TestVerifyUnauthorized(t *testing.T) {
	s, store := setup(t)
	m := mint(t, s)
	require.NoError(t, s.Create(t.Context(), m))
	r := m.Record()
	for _, secret := range []string{"", "dev_", "other_fixture", "dev_" + strings.Repeat("x", 509)} {
		// Even a matching stored digest cannot bypass the input constraints.
		digest := sha256.Sum256([]byte(secret))
		r.Digest = digest
		store.records[r.ID] = r
		store.byDigest[digest] = r.ID
		_, err := s.Verify(t.Context(), r.ID, secret)
		require.ErrorIs(t, err, devicecred.ErrUnauthorized)
	}
	for _, secret := range []string{"dev_unknown", m.Secret.Value} {
		// The original digest index now points at a row with a different digest.
		got, err := s.Verify(t.Context(), r.ID, secret)
		require.ErrorIs(t, err, devicecred.ErrUnauthorized)
		assert.Zero(t, got)
	}
	r = m.Record()
	r.ExpiresAt = store.now
	store.records[r.ID] = r
	_, err := s.Verify(t.Context(), r.ID, m.Secret.Value)
	require.ErrorIs(t, err, devicecred.ErrUnauthorized)
}

// writeCountingStore detects calls even when an underlying store rejects them.
type writeCountingStore struct {
	devicecred.Store
	creates int
	rotates int
}

func (s *writeCountingStore) Create(ctx context.Context, r devicecred.Record) error {
	s.creates++
	return s.Store.Create(ctx, r)
}

func (s *writeCountingStore) Rotate(ctx context.Context, replaces string, r devicecred.Record) (devicecred.Record, error) {
	s.rotates++
	return s.Store.Rotate(ctx, replaces, r)
}

func TestCreateExpiredMinted(t *testing.T) {
	_, store := setup(t)
	counting := &writeCountingStore{Store: store}
	s, err := devicecred.New(counting, devicecred.Options{
		CredentialPrefix: "dev_", Now: func() time.Time { return store.now },
	})
	require.NoError(t, err)
	m, err := s.Mint("group", "station", []string{"read"}, store.now.Add(time.Second))
	require.NoError(t, err)
	store.now = m.Record().ExpiresAt
	require.ErrorIs(t, s.Create(t.Context(), m), devicecred.ErrInvalid)
	assert.Zero(t, counting.creates)
	assert.Empty(t, store.records)
}

func TestRotateExpiredMinted(t *testing.T) {
	_, store := setup(t)
	counting := &writeCountingStore{Store: store}
	s, err := devicecred.New(counting, devicecred.Options{
		CredentialPrefix: "dev_", Now: func() time.Time { return store.now },
	})
	require.NoError(t, err)
	first := mint(t, s)
	require.NoError(t, s.Create(t.Context(), first))
	replacement, err := s.Mint("group", "station", []string{"read"}, store.now.Add(time.Second))
	require.NoError(t, err)
	store.now = replacement.Record().ExpiresAt.Add(time.Second)
	got, err := s.Rotate(t.Context(), first.Record().ID, replacement)
	require.ErrorIs(t, err, devicecred.ErrInvalid)
	assert.Zero(t, got)
	assert.Zero(t, counting.rotates)
	assert.Len(t, store.records, 1)
	assert.Equal(t, first.Record(), store.records[first.Record().ID])
	_, err = s.Verify(t.Context(), first.Record().ID, first.Secret.Value)
	require.NoError(t, err)
}

func TestRotateRetry(t *testing.T) {
	s, _ := setup(t)
	ctx := t.Context()
	first, sibling := mint(t, s), mint(t, s)
	require.NoError(t, s.Create(ctx, first))
	require.NoError(t, s.Create(ctx, sibling))
	second := mint(t, s)
	oldID := first.Record().ID
	next, err := s.Rotate(ctx, oldID, second)
	require.NoError(t, err)
	retry, err := s.Rotate(ctx, oldID, second)
	require.NoError(t, err)
	assert.Equal(t, next, retry)
	_, err = s.Verify(ctx, "", first.Secret.Value)
	require.ErrorIs(t, err, devicecred.ErrUnauthorized)
	_, err = s.Verify(ctx, "", second.Secret.Value)
	require.NoError(t, err)

	third := mint(t, s)
	_, err = s.Rotate(ctx, next.ID, third)
	require.NoError(t, err)
	_, err = s.Rotate(ctx, oldID, second)
	require.ErrorIs(t, err, devicecred.ErrConflict)
	_, err = s.Verify(ctx, "", second.Secret.Value)
	require.ErrorIs(t, err, devicecred.ErrUnauthorized)
	for _, active := range []devicecred.Minted{third, sibling} {
		_, err = s.Verify(ctx, active.Record().ID, active.Secret.Value)
		require.NoError(t, err)
	}
}

func TestExchange(t *testing.T) {
	s, store := setup(t)
	m, err := s.Mint("group", "station", []string{"read", "write"}, store.now.Add(time.Minute))
	require.NoError(t, err)
	require.NoError(t, s.Create(t.Context(), m))
	for _, tc := range []struct {
		id     string
		scopes []string
		ttl    time.Duration
		want   error
	}{
		{"", nil, time.Minute, devicecred.ErrInvalid},
		{"", []string{"read"}, 0, devicecred.ErrInvalid},
		{"", []string{"read"}, time.Hour + 1, devicecred.ErrInvalid},
		{"", []string{"read", "admin"}, time.Minute, devicecred.ErrUnauthorized},
		{"wrong", []string{"read"}, time.Minute, devicecred.ErrUnauthorized},
	} {
		_, err = s.Exchange(t.Context(), tc.id, m.Secret.Value, tc.scopes, tc.ttl)
		require.ErrorIs(t, err, tc.want)
	}
	assert.Empty(t, store.tokens)
	token, err := s.Exchange(t.Context(), "", m.Secret.Value, []string{"read", "read"}, time.Hour)
	require.NoError(t, err)
	assert.Equal(t, m.Record().ExpiresAt, token.ExpiresAt)
	assert.True(t, strings.HasPrefix(token.Secret.Value, "tok_"))
	digest := sha256.Sum256([]byte(token.Secret.Value))
	assert.Equal(t, devicecred.TokenRecord{
		Digest: digest, CredentialID: m.Record().ID, Scopes: []string{"read"},
		IssuedAt: store.now, ExpiresAt: token.ExpiresAt,
	}, store.tokens[digest])
	grant, err := s.VerifyToken(t.Context(), token.Secret.Value, "read")
	require.NoError(t, err)
	assert.Equal(t, devicecred.Grant{ID: m.Record().ID, Subject: "group", Scopes: []string{"read"}}, grant)
	for _, required := range []string{"write", ""} {
		_, err = s.VerifyToken(t.Context(), token.Secret.Value, required)
		require.ErrorIs(t, err, devicecred.ErrUnauthorized)
	}
}

func TestVerifyTokenLifecycle(t *testing.T) {
	for _, change := range []string{"revoked", "rotated", "expired", "missing", "different ID", "narrowed", "token expired", "wrong digest"} {
		t.Run(change, func(t *testing.T) {
			s, store := setup(t)
			ctx := t.Context()
			m := mint(t, s)
			require.NoError(t, s.Create(ctx, m))
			r := m.Record()
			token, err := s.Exchange(ctx, r.ID, m.Secret.Value, []string{"read"}, time.Minute)
			require.NoError(t, err)
			require.Equal(t, store.now.Add(time.Minute), token.ExpiresAt)
			_, err = s.VerifyToken(ctx, token.Secret.Value, "read")
			require.NoError(t, err)

			switch change {
			case "revoked":
				changed, err := s.Revoke(ctx, r.ID)
				require.NoError(t, err)
				assert.True(t, changed)
				changed, err = s.Revoke(ctx, r.ID)
				require.NoError(t, err)
				assert.False(t, changed)
			case "rotated":
				_, err = s.Rotate(ctx, r.ID, mint(t, s))
				require.NoError(t, err)
			case "expired":
				r.ExpiresAt = store.now
				store.records[r.ID] = r
			case "missing":
				delete(store.records, r.ID)
			case "different ID":
				r.ID = "different"
				store.records[m.Record().ID] = r
			case "narrowed":
				r.Scopes = []string{"write"}
				store.records[r.ID] = r
			case "token expired":
				store.now = token.ExpiresAt
			case "wrong digest":
				digest := sha256.Sum256([]byte(token.Secret.Value))
				row := store.tokens[digest]
				row.Digest = [sha256.Size]byte{}
				store.tokens[digest] = row
			}
			got, err := s.VerifyToken(ctx, token.Secret.Value, "read")
			require.ErrorIs(t, err, devicecred.ErrUnauthorized)
			assert.Zero(t, got)
		})
	}
}

// lookupErrorStore injects failures at each independent lookup boundary.
type lookupErrorStore struct {
	devicecred.Store
	digestErr error
	tokenErr  error
	parentErr error
}

func (s lookupErrorStore) LookupDigest(ctx context.Context, digest [sha256.Size]byte) (devicecred.Record, error) {
	if s.digestErr != nil {
		return devicecred.Record{}, s.digestErr
	}
	return s.Store.LookupDigest(ctx, digest)
}

func (s lookupErrorStore) LookupToken(ctx context.Context, digest [sha256.Size]byte) (devicecred.TokenRecord, error) {
	if s.tokenErr != nil {
		return devicecred.TokenRecord{}, s.tokenErr
	}
	return s.Store.LookupToken(ctx, digest)
}

func (s lookupErrorStore) Lookup(ctx context.Context, id string) (devicecred.Record, error) {
	if s.parentErr != nil {
		return devicecred.Record{}, s.parentErr
	}
	return s.Store.Lookup(ctx, id)
}

func TestLookupErrors(t *testing.T) {
	original, store := setup(t)
	m := mint(t, original)
	require.NoError(t, original.Create(t.Context(), m))
	token, err := original.Exchange(t.Context(), "", m.Secret.Value, []string{"read"}, time.Minute)
	require.NoError(t, err)
	sentinel := errors.New("store unavailable")
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"store failure", sentinel, sentinel},
		{"wrapped not found", fmt.Errorf("missing: %w", devicecred.ErrNotFound), devicecred.ErrUnauthorized},
	} {
		for _, path := range []string{"verify", "exchange", "token", "parent"} {
			t.Run(tc.name+"/"+path, func(t *testing.T) {
				failing := lookupErrorStore{Store: store}
				switch path {
				case "verify", "exchange":
					failing.digestErr = tc.err
				case "token":
					failing.tokenErr = tc.err
				case "parent":
					failing.parentErr = tc.err
				}
				s, err := devicecred.New(failing, devicecred.Options{
					CredentialPrefix: "dev_", TokenPrefix: "tok_", MaxTokenTTL: time.Hour,
					Now: func() time.Time { return store.now },
				})
				require.NoError(t, err)
				switch path {
				case "verify":
					_, err = s.Verify(t.Context(), "", m.Secret.Value)
				case "exchange":
					_, err = s.Exchange(t.Context(), "", m.Secret.Value, []string{"read"}, time.Minute)
				default:
					_, err = s.VerifyToken(t.Context(), token.Secret.Value, "read")
				}
				require.ErrorIs(t, err, tc.want)
				if tc.want == sentinel {
					assert.NotErrorIs(t, err, devicecred.ErrUnauthorized)
				}
			})
		}
	}
}
