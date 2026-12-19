package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"go.kenn.io/kit/atomicfile"
)

const (
	pinnedChecker = "go run go.kenn.io/kit/cmd/kennlint@v0.71.0 frontmatter"
	agentNote     = "## Markdown metadata\n\nFollow the [Kenn docs profile](https://github.com/kenn-io/kit/blob/main/docs/adopting-docs.md).\nRun `make lint-frontmatter` after staging new docs and before opening a PR.\n"
	lintTarget    = ".PHONY: lint-frontmatter\nlint-frontmatter:\n\t" + pinnedChecker + "\n"
	prekHook      = `[[repos]]
repo = "local"

[[repos.hooks]]
id = "kennlint-frontmatter"
name = "Check Markdown metadata"
language = "system"
entry = "` + pinnedChecker + ` --"
files = '(?i)\.md$'
stages = ["pre-commit"]
`
)

const prCheck = `name: Markdown metadata
on: pull_request
permissions:
  contents: read
jobs:
  frontmatter:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-go@v7.1.0
        with:
          go-version: '1.27.5'
          cache: false
      - env:
          FRONTMATTER_BASE: ${{ github.event.pull_request.base.sha }}
        run: |
          git rev-parse --verify "$FRONTMATTER_BASE^{commit}"
          paths=$(mktemp)
          trap 'rm -f "$paths"' EXIT
          git diff --name-only -z --diff-filter=ACMRT "$FRONTMATTER_BASE" HEAD -- ':(icase)*.md' > "$paths"
          xargs -0 -r ` + pinnedChecker + ` -changed "$FRONTMATTER_BASE" -- < "$paths"
`

type wiringCheck struct {
	Name string `json:"check"`
	OK   bool   `json:"ok"`
}

type addition struct{ file, content string }

func runOKF(args []string, out, stderr io.Writer) int {
	const usage = "usage: kennlint okf {setup [-apply]|audit [-json]} [dir]"
	if len(args) == 0 || (args[0] != "setup" && args[0] != "audit") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	var apply, machine bool
	if args[0] == "setup" {
		flags.BoolVar(&apply, "apply", false, "write the previewed additions")
	} else {
		flags.BoolVar(&machine, "json", false, "print all checks as JSON")
	}
	if flags.Parse(args[1:]) != nil || flags.NArg() > 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	dir := flags.Arg(0)
	if dir == "" {
		dir = "."
	}
	code, err := inspectOKF(dir, args[0] == "audit", apply, machine, out, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "kennlint okf: %v\n", err)
		return 2
	}
	return code
}

func inspectOKF(dir string, audit, apply, machine bool, out, stderr io.Writer) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 2, err
	}
	defer root.Close()
	files := map[string]string{}
	names := []string{"package.json", "AGENTS.md", "Makefile", "prek.toml", ".pre-commit-config.yaml", ".pre-commit-config.yml", ".githooks/pre-commit", ".husky/pre-commit", "GNUmakefile"}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return 2, err
	}
	for _, entry := range entries {
		if entry.Name() == "makefile" {
			names = append(names, "makefile")
		}
	}
	for _, name := range []string{".github", ".github/workflows"} {
		info, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 2, err
		}
		if !info.IsDir() {
			return 2, fmt.Errorf("review non-directory %s", name)
		}
	}
	workflows, err := fs.Glob(root.FS(), ".github/workflows/*.y*ml")
	if err != nil {
		return 2, err
	}
	for _, name := range append(names, workflows...) {
		info, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 2, err
		}
		if !info.Mode().IsRegular() {
			return 2, fmt.Errorf("review non-regular file %s", name)
		}
		data, err := root.ReadFile(name)
		if err != nil {
			return 2, err
		}
		files[name] = string(data)
	}
	for _, source := range files {
		for _, script := range scriptRef.FindAllString(source, -1) {
			if _, ok := files[script]; ok {
				continue
			}
			data, err := root.ReadFile(script)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return 2, err
			}
			files[script] = string(data)
		}
	}
	checks, changes, review, err := planOKF(files)
	if err != nil {
		return 2, err
	}
	if audit {
		code := 0
		for _, check := range checks {
			if !check.OK {
				code = 1
			}
			if !machine {
				fmt.Fprintf(out, "%s: %t\n", check.Name, check.OK)
			}
		}
		if machine {
			err = json.NewEncoder(out).Encode(checks)
		}
		return code, err
	}
	for _, change := range changes {
		old, exists := files[change.file]
		next := change.content
		if old != "" {
			next = old + "\n\n" + next
			if strings.HasSuffix(old, "\n") {
				next = old + "\n" + change.content
			}
		}
		if !apply {
			previewAddition(out, change.file, old, next, exists)
			continue
		}
		if err := root.MkdirAll(path.Dir(change.file), 0o755); err != nil {
			return 2, err
		}
		dest := dir + "/" + change.file
		if exists {
			err = atomicfile.WriteFile(dest, []byte(next), atomicfile.WithPreserveMode())
		} else {
			err = atomicfile.WriteNew(dest, []byte(next), atomicfile.WithCreatePerm(0o644))
		}
		if err != nil {
			return 2, err
		}
		fmt.Fprintln(out, change.file)
	}
	for _, msg := range review {
		fmt.Fprintln(stderr, "review:", msg)
	}
	if len(review) > 0 {
		return 1, nil
	}
	return 0, nil
}

// Include the last line as context so the patch applies even to prose lacking a final newline.
func previewAddition(out io.Writer, name, old, next string, exists bool) {
	from := "a/" + name
	if !exists {
		from = "/dev/null"
	}
	fmt.Fprintf(out, "--- %s\n+++ b/%s\n", from, name)
	lines := strings.SplitAfter(old, "\n")
	count := len(lines)
	if lines[count-1] == "" {
		count--
	}
	prefix := ""
	if count > 0 {
		prefix = strings.Join(lines[:count-1], "")
	}
	tail := strings.TrimPrefix(next, prefix)
	fmt.Fprintf(out, "@@ -%d,%d +%d,%d @@\n", count, min(count, 1), max(count, 1), strings.Count(tail, "\n"))
	if count > 0 {
		last := lines[count-1]
		if strings.HasSuffix(last, "\n") {
			fmt.Fprint(out, " ", last)
			tail = strings.TrimPrefix(tail, last)
		} else {
			fmt.Fprintln(out, "-"+last+"\n\\ No newline at end of file")
		}
	}
	for line := range strings.Lines(tail) {
		fmt.Fprint(out, "+", line)
	}
}
