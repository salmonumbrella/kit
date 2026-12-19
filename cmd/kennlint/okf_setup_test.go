package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runWiring(t *testing.T, code int, dir string, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	args = append(append([]string{"okf"}, args...), dir)
	require.Equal(t, code, runCLI(args, &out, &stderr), "%s\n%s", out.String(), stderr.String())
	return out.String()
}

func TestOKFSetup(t *testing.T) {
	for _, kind := range []string{"non-Go", "Go", "custom"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, data string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
			}
			const custom = "[[repos]]\nrepo = 'local'\n[[repos.hooks]]\nid = 'other'\nentry = 'other'\nlanguage = 'system'\n"
			if kind == "Go" {
				write("go.mod", "module example.com/project\n")
			}
			if kind == "custom" {
				write("AGENTS.md", "Existing prose")
				write("Makefile", "custom:\n\techo hello\n")
				write("prek.toml", custom)
			}
			patch := runWiring(t, 0, dir, "setup")
			assert.Contains(t, patch, "+++ b/prek.toml")
			assert.Contains(t, patch, pinnedChecker)
			assert.NoDirExists(t, filepath.Join(dir, ".github"))
			runWiring(t, 0, dir, "setup", "-apply")
			if kind == "custom" {
				for name, prefix := range map[string]string{"AGENTS.md": "Existing prose", "Makefile": "custom:\n\techo hello\n", "prek.toml": custom} {
					data, err := os.ReadFile(filepath.Join(dir, name))
					require.NoError(t, err)
					assert.True(t, strings.HasPrefix(string(data), prefix))
				}
			}
			assert.Empty(t, runWiring(t, 0, dir, "setup"))
			assert.Empty(t, runWiring(t, 0, dir, "setup", "-apply"))
			runWiring(t, 0, dir, "audit")
			write("guide.md", "---\ntype: Guide\ntitle: Example\ndescription: A guide.\ngenerated: { by: human:tester, at: \"2026-01-01T00:00:00Z\" }\n---\n# Example\n")
			workflow := filepath.Join(dir, ".github/workflows/okf.yml")
			require.NoError(t, os.Remove(workflow))
			var checks []wiringCheck
			require.NoError(t, json.Unmarshal([]byte(runWiring(t, 1, dir, "audit", "-json")), &checks))
			require.Len(t, checks, 7)
			for _, check := range checks {
				assert.Equal(t, !strings.HasPrefix(check.Name, "pr-") && check.Name != "docs-only" && check.Name != "full-history", check.OK, check.Name)
			}
			assert.NoFileExists(t, workflow)
		})
	}
}

func TestOKFWorkflow(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     prWiring
	}{
		{"on: pull_request", "on:\n  pull_request:\n    paths: ['**/*.go']", prWiring{true, false, true, true}},
		{"fetch-depth: 0", "fetch-depth: 1", prWiring{true, true, false, true}},
		{"pull_request.base.sha", "pull_request.head.sha", prWiring{true, true, true, false}},
		{"on: pull_request", "on: push", prWiring{}},
		{"- env:", "- if: false\n        env:", prWiring{true, false, true, true}},
	} {
		got, err := auditWorkflows(map[string]string{".github/workflows/test.yml": strings.ReplaceAll(prCheck, tc.from, tc.to)})
		require.NoError(t, err)
		assert.Equal(t, tc.want, got, tc.from)
	}
	shared, _, _ := strings.Cut(prCheck, "- env:")
	got, err := auditWorkflows(map[string]string{".github/workflows/check.yml": shared + "- uses: kenn-io/actions/frontmatter@v1\n        with:\n          base: ${{ github.event.pull_request.base.sha }}\n"})
	require.NoError(t, err)
	assert.True(t, got.complete())
}

func TestOKFCustomHook(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".pre-commit-config.yaml")
	require.NoError(t, os.WriteFile(file, []byte("repos: []\n"), 0o600))
	runWiring(t, 1, dir, "setup", "-apply")
	assert.NoFileExists(t, filepath.Join(dir, "prek.toml"))
	require.NoError(t, os.WriteFile(file, []byte("repos:\n  - repo: local\n    hooks:\n      - entry: kennlint frontmatter --\n        types: [markdown]\n"), 0o600))
	runWiring(t, 0, dir, "audit")
}

func TestOKFKit(t *testing.T) {
	runWiring(t, 0, "../..", "audit")
}
