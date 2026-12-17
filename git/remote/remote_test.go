package gitremote

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClonePathRejectsTraversalAndSeparators(t *testing.T) {
	tests := []Identity{
		{Host: "", Owner: "acme", Name: "widget"},
		{Host: "github.com", Owner: "", Name: "widget"},
		{Host: "github.com", Owner: "acme/../evil", Name: "widget"},
		{Host: "github.com", Owner: "/acme", Name: "widget"},
		{Host: "github.com", Owner: `acme\evil`, Name: "widget"},
		{Host: "github.com", Owner: "acme", Name: "nested/widget"},
	}
	for _, id := range tests {
		if _, err := ClonePath(t.TempDir(), id); err == nil {
			require.FailNow(t, fmt.Sprintf("ClonePath(%+v) succeeded, want error", id))
		}
	}
}

func TestClonePathPartitionsByHost(t *testing.T) {
	base := t.TempDir()
	path, err := ClonePath(base, Identity{Host: "github.com", Owner: "acme", Name: "widget"})
	if err != nil {
		require.FailNow(t, err.Error())
	}
	want := filepath.Join(base, "github.com", "acme", "widget.git")
	if path != want {
		require.FailNow(t, fmt.Sprintf("path = %q, want %q", path, want))
	}
}

func TestValidateRemoteIdentity(t *testing.T) {
	require := require.New(t)
	id := Identity{Host: "github.com", Owner: "acme", Name: "widget"}
	if err := ValidateRemoteIdentity(id, "git@github.com:acme/widget.git"); err != nil {
		require.FailNow(err.Error())
	}
	if err := ValidateRemoteIdentity(id, "https://evil.example.com/acme/widget.git"); err == nil {
		require.FailNow("expected host mismatch")
	}
	if err := ValidateRemoteIdentity(id, "https://github.com/other/widget.git"); err == nil {
		require.FailNow("expected repo mismatch")
	}
	if err := ValidateRemoteIdentity(id, "/tmp/widget.git"); err != nil {
		require.FailNow(fmt.Sprintf("local paths should be accepted: %v", err))
	}
}

func TestCloneURLIdentityNormalizesHostAndPreservesRepoCase(t *testing.T) {
	assert := assert.New(t)
	assert.Equal("example.com/Acme/Widget",
		CloneURLIdentity("https://EXAMPLE.com:443/Acme/Widget.git"),
	)
	assert.Equal("2001:db8::1/Acme/Widget",
		CloneURLIdentity("https://[2001:db8::1]:443/Acme/Widget.git"),
	)
	assert.NotEqual(CloneURLIdentity("ssh://example.com/Acme/Widget.git"),
		CloneURLIdentity("ssh://example.com:443/Acme/Widget.git"),
	)
	assert.Equal("/tmp/Widget.git", CloneURLIdentity(" /tmp/Widget.git "))
}

func TestValidateRemoteHostRejectsAmbiguousAuthorities(t *testing.T) {
	id := Identity{Host: "github.com", Owner: "acme", Name: "widget"}
	invalid := []string{
		"ssh://a%40other.example%2F@github.com/acme/widget.git",
		"ssh://github.com#@other.example/acme/widget.git",
		"ssh://github.com?@other.example/acme/widget.git",
		"ssh://-oProxyCommand=id@github.com/acme/widget.git",
		"ssh://-github.com/acme/widget.git",
		"-oProxyCommand=id:acme/widget.git",
		"https://github.com/acme/widget.git#frag",
	}
	for _, raw := range invalid {
		t.Run(raw, func(t *testing.T) {
			require.Error(t, ValidateRemoteHost(id.Host, raw))
			require.Error(t, ValidateRemoteIdentity(id, raw))
		})
	}

	valid := []string{
		"https://github.com/acme/widget.git",
		"ssh://git@github.com/acme/widget.git",
		"git@github.com:acme/widget.git",
		"/tmp/widget.git",
	}
	for _, raw := range valid {
		t.Run("valid/"+raw, func(t *testing.T) {
			require.NoError(t, ValidateRemoteHost(id.Host, raw))
			require.NoError(t, ValidateRemoteIdentity(id, raw))
		})
	}
	require.NoError(t, ValidateRemoteHost("github.com:22", "ssh://git@github.com:22/acme/widget.git"))
}

func TestRepositoryKey(t *testing.T) {
	for _, tt := range []struct {
		remote string
		want   string
	}{
		{"https://user:secret@EXAMPLE.com:443/Acme/Widget.git", "example.com/Acme/Widget"},
		{"ssh://alice@Example.com:22/Acme/Widget", "example.com/Acme/Widget"},
		{"git@EXAMPLE.com:Acme/Widget.git", "example.com/Acme/Widget"},
		{"git@forge:Acme/Tools/Widget", "forge/Acme/Tools/Widget"},
		{"ssh://forge/Acme/Tools/Widget.git", "forge/Acme/Tools/Widget"},
		{"https://forge:8443/Acme/Tools/Widget.git", "forge:8443/Acme/Tools/Widget"},
		{"ssh://git@forge:443/acme/widget.git", "forge:443/acme/widget"},
		{"https://user%40host@forge/a/b", "forge/a/b"},
		{"https://forge/a/b.GIT", "forge/a/b.GIT"},
		{"https://forge/a/b.git.git", "forge/a/b.git"},
	} {
		key, ok := RepositoryKey(tt.remote)
		assert.True(t, ok, tt.remote)
		assert.Equal(t, tt.want, key, tt.remote)
	}
}

func TestRepositoryKeyEquivalentRemotes(t *testing.T) {
	for _, remote := range []string{
		"ssh://git@EXAMPLE.com:22/Acme/Widget.git",
		"git@EXAMPLE.com:Acme/Widget",
		"https://me%40corp.com:tok%2Fabc@EXAMPLE.com:443/Acme/Widget.git",
	} {
		key, ok := RepositoryKey(remote)
		assert.True(t, ok, remote)
		assert.Equal(t, "example.com/Acme/Widget", key, remote)
	}
}

func TestRepositoryKeyRejectsUnclearRemotes(t *testing.T) {
	for _, remote := range []string{
		"", " ", "/tmp/a/b.git", "../a/b", "~/a/b", "group/repo", "//forge/a/b",
		`C:\src\a\b`, "C:/src/a/b", `\\server\a\b`, "file:///tmp/a/b",
		"http://forge/a/b", "git://forge/a/b", "git+ssh://forge/a/b", "ext::forge/a/b",
		"forge:a/b", "alice@forge:a/b", "git@forge:/a/b", "git@forge:~/a/b",
		"git@forge:~alice/a/b", "ssh://forge/~alice/a/b", "ssh:forge/a/b",
		"git@:a/b", "git@-forge:a/b", "git@a@forge:a/b", "git@forge:22:a/b",
		"https:///a/b", "https://:443/a/b", "https://-forge/a/b", "https://a..b/c/d",
		"https://@forge/a/b", "ssh://-user@forge/a/b", "https://user@one@two/a/b",
		"https://user name@forge/a/b", "https://for ge/a/b", "https://forge :443/a/b",
		"https://bad%2Fhost/a/b", "https://%41orge/a/b", "https://for%25ge/a/b", "git@%41orge:a/b", "ssh://[bad/a/b", "ssh://[forge]/a/b",
		"ssh://[2001:db8::1]/a/b", "git@[2001:db8::1]:a/b",
		"ssh://forge:22:33/a/b", "https://forge:/a/b", "https://forge:bad/a/b",
		"ssh://forge:0/a/b", "https://forge:65536/a/b", "https://forge/a/b?token=secret",
		"ssh://forge/a/b#", "https://forge/a/%zz", "https://forge/a%2Fb/c", "https://forge/a/%41",
		"https://forge/a/%C3%A9", "git@forge:a/é", "https://forge/a/b\u0301",
		"https://forge/a/b.GIT ", "https://forge./a/b", "https://git_srv/a/b",
		"https://forge/a/%2e%2e/b", "https://forge/a/b\n", "git@forge:a/b c",
		"git@forge:repo.git", "ssh://forge/a/.git", "https://forge/a/..git",
		"ssh://forge//a/b", "git@forge:a//b", "git@forge:a/./b", "https://forge/a/../b",
		`git@forge:a/b\c`, "ssh://forge/a/b/",
	} {
		key, ok := RepositoryKey(remote)
		assert.False(t, ok, remote)
		assert.Empty(t, key, remote)
	}
}
