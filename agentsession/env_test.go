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
	env := map[string]string{"CODEX_THREAD_ID": agentsessiontest.CodexID, "CODEX_SESSION_ID": "ignored"}
	getenv := func(key string) string { return env[key] }
	d := agentsession.Detector{Sources: []agentsession.Source{}}
	got, err := d.Detect(getenv)
	require.NoError(t, err)
	assert.Zero(t, got)

	d.Sources = []agentsession.Source{{Agent: "codex", Variable: "CODEX_THREAD_ID"}}
	got, err = d.Detect(getenv)
	require.NoError(t, err)
	assert.Equal(t, agentsession.SessionRef{Agent: "codex", ID: strings.ToLower(agentsessiontest.CodexID)}, got)
}

func TestDetectorExtendsDefaults(t *testing.T) {
	t.Parallel()
	extra := agentsession.Source{Agent: "my-agent", Variable: "EXTRA_ID"}
	d := agentsession.Detector{Sources: append(agentsession.DefaultSources(), extra)}
	env := map[string]string{"EXTRA_ID": "project:session"}
	getenv := func(key string) string { return env[key] }
	got, err := d.Detect(getenv)
	require.NoError(t, err)
	assert.Equal(t, agentsession.SessionRef{Agent: "my-agent", ID: "project:session"}, got)

	// Even identical native IDs disagree when the agents differ.
	env["PI_SESSION_ID"] = env["EXTRA_ID"]
	got, err = d.Detect(getenv)
	var conflict *agentsession.ConflictError
	require.ErrorAs(t, err, &conflict)
	assert.ElementsMatch(t, []string{"PI_SESSION_ID", "EXTRA_ID"}, conflict.Variables)
	assert.Zero(t, got)
}

func TestDetectorRejectsMissingAgent(t *testing.T) {
	t.Parallel()
	d := agentsession.Detector{Sources: []agentsession.Source{{Variable: "EXTRA_ID"}}}
	env := map[string]string{"EXTRA_ID": "p1"}
	got, err := d.Detect(func(key string) string { return env[key] })
	require.ErrorContains(t, err, "EXTRA_ID")
	assert.Zero(t, got)
}

func TestDefaultSourcesReturnsCopy(t *testing.T) {
	t.Parallel()
	sources := agentsession.DefaultSources()
	require.NotEmpty(t, sources)
	sources[0].Variable = "CHANGED"
	assert.NotEqual(t, sources, agentsession.DefaultSources())
}

func TestDetectorRejectsMissingVariable(t *testing.T) {
	t.Parallel()
	d := agentsession.Detector{Sources: []agentsession.Source{{Agent: "codex"}}}
	called := false
	got, err := d.Detect(func(string) string { called = true; return "" })
	require.ErrorContains(t, err, "codex")
	assert.False(t, called)
	assert.Zero(t, got)
}
