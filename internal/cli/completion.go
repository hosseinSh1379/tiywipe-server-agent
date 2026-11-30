package cli

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/safefs"
)

func tryLock(path string) (func(), error) {
	l, err := safefs.TryLock(path)
	if err != nil {
		return nil, err
	}
	return l.Release, nil
}

// helpOrder is the order commands are listed in help.
var helpOrder = []string{"status", "health", "scan", "cleanup", "history", "disk analyze", "logs analyze", "services",
	"updates check", "config show", "config validate", "api fingerprint", "clients list", "clients add", "clients remove", "agent status", "agent run",
	"agent install", "agent uninstall", "completion", "version", "help"}

func init() {
	sort.SliceStable(commands, func(i, j int) bool { return orderOf(commands[i].name) < orderOf(commands[j].name) })
}

func orderOf(name string) int {
	for i, n := range helpOrder {
		if n == name {
			return i
		}
	}
	return len(helpOrder)
}

func topLevel() (top []string, sub map[string][]string) {
	sub = map[string][]string{}
	seen := map[string]bool{}
	for _, n := range helpOrder {
		first, second, ok := strings.Cut(n, " ")
		if !seen[first] {
			seen[first] = true
			top = append(top, first)
		}
		if ok {
			sub[first] = append(sub[first], second)
		}
	}
	return top, sub
}

func completion(shell string) (string, error) {
	top, sub := topLevel()
	switch shell {
	case "bash":
		var cases strings.Builder
		for k, v := range sub {
			fmt.Fprintf(&cases, "    %s) COMPREPLY=($(compgen -W \"%s\" -- \"$cur\")); return;;\n", k, strings.Join(v, " "))
		}
		return `# bash completion for tidywipe
_tidywipe() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W "` + strings.Join(top, " ") + `" -- "$cur")); return
  fi
  if [ "$COMP_CWORD" -eq 2 ]; then
    case "${COMP_WORDS[1]}" in
` + cases.String() + `      cleanup) COMPREPLY=($(compgen -W "--dry-run --safe --interactive --category --yes --json" -- "$cur")); return;;
    esac
  fi
  COMPREPLY=($(compgen -W "--json --config --timeout --help" -- "$cur"))
}
complete -F _tidywipe tidywipe
`, nil
	case "zsh":
		var lines strings.Builder
		for k, v := range sub {
			fmt.Fprintf(&lines, "    %s) compadd %s;;\n", k, strings.Join(v, " "))
		}
		return `#compdef tidywipe
_tidywipe() {
  if (( CURRENT == 2 )); then
    compadd ` + strings.Join(top, " ") + `
  elif (( CURRENT == 3 )); then
    case $words[2] in
` + lines.String() + `    cleanup) compadd -- --dry-run --safe --interactive --category --yes --json;;
    esac
  else
    compadd -- --json --config --timeout --help
  fi
}
compdef _tidywipe tidywipe
`, nil
	case "fish":
		var b strings.Builder
		b.WriteString("# fish completion for tidywipe\ncomplete -c tidywipe -f\n")
		fmt.Fprintf(&b, "complete -c tidywipe -n '__fish_use_subcommand' -a '%s'\n", strings.Join(top, " "))
		for k, v := range sub {
			fmt.Fprintf(&b, "complete -c tidywipe -n '__fish_seen_subcommand_from %s' -a '%s'\n", k, strings.Join(v, " "))
		}
		b.WriteString("complete -c tidywipe -n '__fish_seen_subcommand_from cleanup' -a '--dry-run --safe --interactive --yes'\n")
		b.WriteString("complete -c tidywipe -l json -d 'JSON output'\ncomplete -c tidywipe -l config -r -d 'configuration file'\n")
		return b.String(), nil
	}
	return "", fmt.Errorf("unsupported shell %q (bash, zsh, fish)", shell)
}
