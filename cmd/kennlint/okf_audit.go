package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

var (
	positionalBase     = regexp.MustCompile(`\$\{1(?::?[-?][^}]*)?\}\^\{commit\}`)
	frontmatterCommand = regexp.MustCompile(`(?m)^\s*@?(?:if ! )?(?:xargs -0 (?:-r )?)?(?:GOTOOLCHAIN=go[0-9.]+ )?(?:go run (?:\./cmd/|go\.kenn\.io/kit/cmd/))?kennlint(?:@[^\s]+)?\s+(?:\\\s+)?frontmatter(?:\s|$)`)
	scriptRef          = regexp.MustCompile(`(?:docs/scripts|scripts|tools)/[a-zA-Z0-9_-]*(?:frontmatter|check-docs)[a-zA-Z0-9_-]*\.sh`)
	makeTarget         = regexp.MustCompile("(?m)^((?:lint-frontmatter(?:-changed)?|docs-frontmatter|check-frontmatter|frontmatter))[ \t]*:.*\n(?:\t.*(?:\n|$))+")
	makeInvocation     = regexp.MustCompile(`^(?:\./scripts/run-hook-go.sh )?make ([a-z-]+)(?:\s|$)`)
)

// Resolve only known Make recipes and direct script references. An inventory
// must never execute a repository's hooks, build commands or workflows.
func resolveCheck(files map[string]string, run string) string {
	if run == "bun run check:docs" {
		var pkg struct{ Scripts map[string]string }
		if json.Unmarshal([]byte(files["package.json"]), &pkg) == nil {
			run = pkg.Scripts["check:docs"]
		}
	}
	if m := makeInvocation.FindStringSubmatch(run); m != nil {
		for _, target := range makeTarget.FindAllStringSubmatch(files["Makefile"], -1) {
			if target[1] == m[1] {
				run = target[0]
				break
			}
		}
	}
	if script := scriptRef.FindString(run); script != "" && (strings.HasPrefix(run, "bash ") || strings.HasPrefix(run, "./scripts/") || strings.HasPrefix(run, script) || strings.Contains(run, "\tbash ") || strings.Contains(run, "\t@bash ")) {
		run += "\n" + files[script]
	}
	return run
}

func planOKF(files map[string]string) ([]wiringCheck, []addition, []string, error) {
	var changes []addition
	var review []string
	agents := files["AGENTS.md"]
	makefile := files["Makefile"]
	_, gnu := files["GNUmakefile"]
	_, lower := files["makefile"]
	command := "make lint-frontmatter"
	local := false
	for _, target := range []string{"make lint-frontmatter", "make docs-frontmatter", "make check-frontmatter", "make frontmatter", "bun run check:docs"} {
		if !gnu && !lower && frontmatterCommand.MatchString(resolveCheck(files, target)) {
			command = target
			local = true
			break
		}
	}
	if !local || !strings.Contains(agents, command) {
		for _, script := range scriptRef.FindAllString(agents, -1) {
			if frontmatterCommand.MatchString(files[script]) {
				command = script
				local = true
				break
			}
		}
	}
	ambiguous := gnu || lower || !local && strings.Contains(makefile, "frontmatter:")
	hook, conflict, err := hasStagedHook(files, local)
	if err != nil {
		return nil, nil, nil, err
	}
	if hook && strings.Contains(agents, "prek run docs-frontmatter") && strings.Contains(files["prek.toml"], "docs-frontmatter") && !local && !ambiguous {
		command = "prek run docs-frontmatter"
		local = true
	}
	instructions := strings.Contains(agents, "adopting-docs.md") && (strings.Contains(agents, command) || frontmatterCommand.MatchString(agents))
	if !instructions && !ambiguous {
		changes = append(changes, addition{"AGENTS.md", strings.ReplaceAll(agentNote, "make lint-frontmatter", command)})
	}
	if ambiguous {
		review = append(review, "check the existing Make target before adding lint-frontmatter")
	} else if !local {
		changes = append(changes, addition{"Makefile", lintTarget})
	}
	if !hook {
		if conflict || strings.Contains(agents, "pre-commit hook") {
			review = append(review, "integrate frontmatter with the existing pre-commit hook")
		} else {
			changes = append(changes, addition{"prek.toml", prekHook})
		}
	}
	ci, err := auditWorkflows(files)
	if err != nil {
		return nil, nil, nil, err
	}
	const workflow = ".github/workflows/okf.yml"
	if !ci.complete() {
		if _, exists := files[workflow]; exists || ci.checker {
			review = append(review, "check the existing workflow trigger, checkout and PR base")
		} else {
			changes = append(changes, addition{workflow, prCheck})
		}
	}
	return []wiringCheck{{"agent-instructions", instructions}, {"local-lint", local}, {"staged-markdown", hook}, {"pr-check", ci.checker}, {"docs-only", ci.docs}, {"full-history", ci.history}, {"pr-base", ci.base}}, changes, review, nil
}

type hookConfig struct {
	Repos []struct {
		Hooks []struct {
			ID, Entry, Files string
			Stages, Types    []string
		}
	}
}

func hasStagedHook(files map[string]string, local bool) (bool, bool, error) {
	conflict := false
	for _, name := range []string{"prek.toml", ".pre-commit-config.yaml", ".pre-commit-config.yml", ".githooks/pre-commit", ".husky/pre-commit"} {
		data, ok := files[name]
		if !ok {
			continue
		}
		var cfg hookConfig
		var err error
		switch name {
		case "prek.toml":
			_, err = toml.Decode(data, &cfg)
		case ".pre-commit-config.yaml", ".pre-commit-config.yml":
			err = yaml.Unmarshal([]byte(data), &cfg)
			conflict = true
		default:
			conflict = true
			if strings.Contains(data, "--cached") && (frontmatterCommand.MatchString(data) || local && strings.Contains(data, "make lint-frontmatter")) {
				return true, false, nil
			}
			continue
		}
		if err != nil {
			return false, true, fmt.Errorf("%s: %w", name, err)
		}
		for _, repo := range cfg.Repos {
			for _, hook := range repo.Hooks {
				if strings.Contains(hook.ID, "frontmatter") {
					conflict = true
				}
				if len(hook.Stages) > 0 && !slices.Contains(hook.Stages, "pre-commit") {
					continue
				}
				if hook.Files != "" {
					match, err := regexp.MatchString(hook.Files, "docs/guide.md")
					if err != nil || !match {
						continue
					}
				}
				if len(hook.Types) > 0 && !slices.Contains(hook.Types, "markdown") && !slices.Contains(hook.Types, "file") {
					continue
				}
				if frontmatterCommand.MatchString(resolveCheck(files, hook.Entry)) {
					return true, false, nil
				}
			}
		}
	}
	return false, conflict, nil
}

type okfWorkflow struct {
	On   any `yaml:"on"`
	Env  map[string]string
	Jobs map[string]struct {
		Uses, If string
		Env      map[string]string
		Steps    []struct {
			Uses, Run, If string
			With, Env     map[string]string
			Continue      string `yaml:"continue-on-error"`
		}
	}
}

func prTrigger(on any) (pr, docs bool) {
	switch trigger := on.(type) {
	case string:
		return trigger == "pull_request", trigger == "pull_request"
	case []any:
		for _, event := range trigger {
			if event == "pull_request" {
				return true, true
			}
		}
	case map[string]any:
		filters, ok := trigger["pull_request"]
		if !ok {
			return false, false
		}
		settings, _ := filters.(map[string]any)
		if branches, ok := settings["branches"].([]any); ok && slices.Contains(branches, any("main")) {
			delete(settings, "branches")
		}
		if paths, ok := settings["paths"].([]any); ok && len(settings) == 1 {
			covers := false
			for _, pattern := range paths {
				if pattern == "**/*.md" || pattern == "**" {
					covers = true
				}
				if glob, ok := pattern.(string); ok && strings.HasPrefix(glob, "!") {
					return true, false
				}
			}
			return true, covers
		}
		return true, len(settings) == 0
	}
	return false, false
}

type prWiring struct{ checker, docs, history, base bool }

func (p prWiring) complete() bool { return p.checker && p.docs && p.history && p.base }

func allowsDocs(condition string) bool {
	return condition == "github.event_name != 'workflow_dispatch'" || condition == "" || condition == "github.event_name == 'pull_request'"
}

func auditWorkflows(files map[string]string) (prWiring, error) {
	workflows := map[string]okfWorkflow{}
	for name, data := range files {
		if !strings.HasPrefix(name, ".github/workflows/") {
			continue
		}
		var w okfWorkflow
		if err := yaml.Unmarshal([]byte(data), &w); err != nil {
			return prWiring{}, fmt.Errorf("%s: %w", name, err)
		}
		workflows[name] = w
	}
	// Keep the properties of one reachable job together. Never combine a
	// deep checkout from one job with a checker in a different job.
	var best prWiring
	seen := map[string]bool{}
	var visit func(string, bool)
	visit = func(name string, docs bool) {
		if prior, ok := seen[name]; ok && (prior || !docs) {
			return
		}
		seen[name] = docs
		w := workflows[name]
		for _, key := range slices.Sorted(maps.Keys(w.Jobs)) {
			job := w.Jobs[key]
			reachable := docs && allowsDocs(job.If)
			if strings.HasPrefix(job.Uses, "./.github/workflows/") {
				called := strings.TrimPrefix(job.Uses, "./")
				events, _ := workflows[called].On.(map[string]any)
				if _, ok := events["workflow_call"]; ok || workflows[called].On == "workflow_call" {
					visit(called, reachable)
				}
			}
			history := false
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/checkout@") {
					history = step.With["fetch-depth"] == "0" && allowsDocs(step.If)
					continue
				}
				run := resolveCheck(files, strings.TrimSpace(step.Run))
				shared := strings.HasPrefix(step.Uses, "kenn-io/actions/frontmatter@")
				if !shared && !frontmatterCommand.MatchString(run) {
					continue
				}
				const sha = "${{ github.event.pull_request.base.sha }}"
				base := usesBase(run, w.Env, job.Env, step.Env)
				if shared {
					base = step.With["base"] == sha
				}
				candidate := prWiring{true, reachable && allowsDocs(step.If) && step.Continue == "", history, base}
				if candidate.complete() || !best.checker || candidate.docs && !best.docs {
					best = candidate
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(workflows)) {
		w := workflows[name]
		if pr, docs := prTrigger(w.On); pr {
			visit(name, docs)
		}
	}
	return best, nil
}

// Match direct arguments, Kit's Make variable and the common pattern of
// resolving the supplied base to a commit before invoking the checker.
func usesBase(run string, envs ...map[string]string) bool {
	const sha = "${{ github.event.pull_request.base.sha }}"
	const merge = "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}"
	clean := strings.NewReplacer("\"", "", "$$", "$", "\\\n", " ").Replace(run)
	if strings.Contains(clean, "-changed "+sha) {
		return true
	}
	vars := map[string]string{}
	for _, env := range envs {
		maps.Copy(vars, env)
	}
	for k, v := range vars {
		if v != sha && v != merge && v != "${{ github.event.pull_request.base.sha || github.event.before }}" {
			continue
		}
		for _, ref := range []string{"$" + k, "$(" + k + ")", "${" + k + "}", "${" + k + "-HEAD}"} {
			if strings.Contains(clean, "-changed "+ref+" ") || strings.HasSuffix(clean, "-changed "+ref) {
				return true
			}
			passed := strings.Contains(clean, ".sh "+ref+"\n")
			direct := strings.Contains(clean, ref+"^{commit}") || passed && positionalBase.MatchString(clean)
			if strings.Contains(clean, "-changed $base") && (strings.Contains(clean, "base=$(git rev-parse") && direct || passed && strings.Contains(clean, "base=${1?")) {
				return true
			}
		}
	}
	return false
}
