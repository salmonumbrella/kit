package agentsession_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/agentsession"
	"go.kenn.io/kit/agentsession/agentsessiontest"
)

func TestDetect(t *testing.T) {
	t.Parallel()
	for _, tt := range agentsessiontest.Environments() {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()
			got, err := (agentsession.Detector{}).Detect(func(key string) string { return tt.Env[key] })
			switch {
			case len(tt.Conflict) > 0:
				var conflict *agentsession.ConflictError
				require.ErrorAs(t, err, &conflict)
				assert.ElementsMatch(t, tt.Conflict, conflict.Variables)
				for _, name := range tt.Conflict {
					assert.ErrorContains(t, err, name)
				}
			case tt.Invalid != "":
				require.ErrorContains(t, err, tt.Invalid)
			default:
				require.NoError(t, err)
			}
			assert.Equal(t, tt.Want, got)
		})
	}
}

func TestDetectorReplacesDefaults(t *testing.T) {
	t.Parallel()
	env := map[string]string{"CODEX_THREAD_ID": agentsessiontest.CodexID, "CODEX_SESSION_ID": "ignored", "EXTRA_ID": "project:session"}
	getenv := func(key string) string { return env[key] }
	d := agentsession.Detector{Sources: []agentsession.Source{}}
	got, err := d.Detect(getenv)
	require.NoError(t, err)
	assert.Zero(t, got)

	d.Sources = []agentsession.Source{{Agent: "codex", Variable: "CODEX_THREAD_ID"}}
	got, err = d.Detect(getenv)
	require.NoError(t, err)
	assert.Equal(t, agentsession.SessionRef{Agent: "codex", ID: strings.ToLower(agentsessiontest.CodexID)}, got)

	d.Sources = []agentsession.Source{{Agent: "my-agent", Variable: "EXTRA_ID"}}
	got, err = d.Detect(getenv)
	require.NoError(t, err)
	assert.Equal(t, agentsession.SessionRef{Agent: "my-agent", ID: "project:session"}, got)
}

func TestDetectorRejectsInvalidSource(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name       string
		source     agentsession.Source
		wantError  string
		wantCalled bool
	}{
		{"missing agent", agentsession.Source{Variable: "EXTRA_ID"}, "EXTRA_ID", true},
		{"missing variable", agentsession.Source{Agent: "codex"}, "codex", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			called := false
			d := agentsession.Detector{Sources: []agentsession.Source{tt.source}}
			got, err := d.Detect(func(string) string { called = true; return "p1" })
			require.ErrorContains(t, err, tt.wantError)
			assert.Equal(t, tt.wantCalled, called)
			assert.Zero(t, got)
		})
	}
}

func TestDefaultSourcesReturnsCopy(t *testing.T) {
	t.Parallel()
	sources := agentsession.DefaultSources()
	require.NotEmpty(t, sources)
	sources[0].Variable = "CHANGED"
	assert.NotEqual(t, sources, agentsession.DefaultSources())
}
