package agentsession_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/agentsession"
	"go.kenn.io/kit/agentsession/agentsessiontest"
)

func TestParse(t *testing.T) {
	t.Parallel()
	for _, tt := range agentsessiontest.Refs() {
		t.Run(tt.Text, func(t *testing.T) {
			t.Parallel()
			got, err := agentsession.Parse(tt.Text)
			if tt.WantError {
				require.Error(t, err)
				assert.Zero(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.Want, got)
			assert.Equal(t, tt.Want.String(), got.String())
		})
	}
}

func TestParseRejectsMalformedReferences(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"", "~id", ":id", "dev~", "dev~:id", "pi:", "dev~other~pi:id",
		"pi:id~other", "Claude:id", "a_b:id", "-a:id", "pi:/path", "pi:id\n",
		"claude:abc", "codex:urn:uuid:" + agentsessiontest.CodexID,
		"codex:" + strings.ReplaceAll(agentsessiontest.CodexID, "-", ""),
		"codex:" + strings.Replace(agentsessiontest.CodexID, "-", "x", 1),
	} {
		_, err := agentsession.Parse(text)
		require.Error(t, err, "Parse(%q)", text)
	}
}

func TestSessionRefValidate(t *testing.T) {
	t.Parallel()
	host := strings.Repeat("H", 128)
	agent := strings.Repeat("a", 32)
	id := strings.Repeat("x", 128)
	ref := agentsession.SessionRef{Host: host, Agent: agent, ID: id}
	require.NoError(t, ref.Validate())
	got, err := agentsession.Parse(ref.String())
	require.NoError(t, err)
	assert.Equal(t, ref, got)

	for _, invalid := range []agentsession.SessionRef{
		{ID: "proj:sess"},
		{Host: "a~b", ID: "id"},
		{Host: "a:b", ID: "id"},
		{Host: host + "a", ID: "id"},
		{Agent: agent + "a", ID: "id"},
		{Agent: agent, ID: id + "a"},
		{ID: id + "a"},
	} {
		require.Error(t, invalid.Validate(), "Validate(%+v)", invalid)
	}
}

func TestCanonicalize(t *testing.T) {
	t.Parallel()
	const id = agentsessiontest.ClaudeID
	for _, tt := range []struct {
		text, agent, want string
	}{
		{id, "claude", "claude:" + id},
		{strings.ToUpper(id), "claude", "claude:" + id},
		{"codex:" + strings.ToUpper(id), "codex", "codex:" + id},
		{"PiID", "pi", "pi:PiID"},
		{"dev~" + id, "codex", "dev~codex:" + id},
		{"dev~pi:p1", "pi", "dev~pi:p1"},
		{"codebuff:proj:sess", "", "codebuff:proj:sess"},
	} {
		got, err := agentsession.Canonicalize(tt.text, tt.agent)
		require.NoError(t, err)
		assert.Equal(t, tt.want, got.String())
	}
}

func TestCanonicalizeRejectsUnresolvedOrInvalidReferences(t *testing.T) {
	t.Parallel()
	for _, text := range []string{agentsessiontest.ClaudeID, "dev~" + agentsessiontest.ClaudeID} {
		got, err := agentsession.Canonicalize(text, "")
		require.ErrorIs(t, err, agentsession.ErrRawID)
		assert.Zero(t, got)
	}

	got, err := agentsession.Canonicalize("dev~pi:p1", "codex")
	var conflict *agentsession.ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.Zero(t, got)

	for _, tt := range []struct{ text, agent string }{
		{"abc", "codex"}, {"abc", "Bad"}, {"pi:p1", "Bad"}, {"codex:abc", ""},
	} {
		got, err := agentsession.Canonicalize(tt.text, tt.agent)
		require.Error(t, err)
		assert.NotErrorAs(t, err, &conflict)
		assert.Zero(t, got)
	}
}
