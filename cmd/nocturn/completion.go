package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// completionWords lists what can follow each command. Keep it in step with
// the flags and subcommands the commands define; a test checks that every
// name here is a real command.
var completionWords = map[string][]string{
	"status":      {"--json"},
	"doctor":      {"--json", "--no-logs"},
	"config":      {"path", "show", "init", "check"},
	"audit":       {"verify"},
	"completion":  {"bash", "zsh", "fish"},
	"version":     {"--long"},
	"agent":       {"run", "status", "unit"},
	"trends":      {"--hours", "--json", "--db"},
	"incidents":   {"--days", "--json", "--db"},
	"investigate": {"--json", "--demo"},
	"chat":        {"--demo"},
}

func completionCommand(args []string, out io.Writer) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(out, usageCompletion)
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("completion needs one shell name: bash, zsh or fish (see: nocturn help completion)")
	}
	script, err := completionScript(args[0])
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, script)
	return err
}

func completionScript(shell string) (string, error) {
	cmds := commandList()
	switch shell {
	case "bash":
		return bashCompletion(cmds), nil
	case "zsh":
		return zshCompletion(cmds), nil
	case "fish":
		return fishCompletion(cmds), nil
	}
	return "", fmt.Errorf("unknown shell %q: choose bash, zsh or fish (see: nocturn help completion)", shell)
}

func commandNames(cmds []command) []string {
	names := make([]string, len(cmds))
	for i, c := range cmds {
		names[i] = c.name
	}
	return names
}

func completionWordsFor(name string, all []string) []string {
	if name == "help" {
		return slices.Clone(all) // help completes command names
	}
	return append(slices.Clone(completionWords[name]), "--help")
}

// ---- bash --------------------------------------------------------------------

const bashTemplate = `# bash completion for nocturn. Load it with: source <(nocturn completion bash)
_nocturn() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local cmd="" i
    for ((i = 1; i < COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            --config) ((i++)) ;;
            -*) ;;
            *) cmd="${COMP_WORDS[i]}"; break ;;
        esac
    done

    local words
    if [[ -z "$cmd" ]]; then
        words="@COMMANDS@ --config --help --version"
    else
        case "$cmd" in
@CASES@            *) words="" ;;
        esac
    fi
    COMPREPLY=($(compgen -W "$words" -- "$cur"))
}
complete -o default -F _nocturn nocturn
`

func bashCompletion(cmds []command) string {
	names := commandNames(cmds)
	var cases strings.Builder
	for _, c := range cmds {
		fmt.Fprintf(&cases, "            %s) words=%q ;;\n", c.name, strings.Join(completionWordsFor(c.name, names), " "))
	}
	return strings.NewReplacer("@COMMANDS@", strings.Join(names, " "), "@CASES@", cases.String()).Replace(bashTemplate)
}

// ---- zsh ---------------------------------------------------------------------

const zshTemplate = `#compdef nocturn
# zsh completion for nocturn. Save it as _nocturn in a directory on your $fpath.
# It completes the command name and what follows it; options placed before the
# command name (such as --config) are not completed.
_nocturn() {
    local -a commands
    commands=(
@DESCRIBE@    )

    if (( CURRENT == 2 )); then
        _describe -t commands 'nocturn command' commands
        return
    fi

    case "${words[2]}" in
@CASES@        *) ;;
    esac
}

_nocturn "$@"
`

var zshEscaper = strings.NewReplacer(":", `\:`, "'", `'\''`)

func zshCompletion(cmds []command) string {
	names := commandNames(cmds)
	var describe, cases strings.Builder
	for _, c := range cmds {
		fmt.Fprintf(&describe, "        '%s:%s'\n", c.name, zshEscaper.Replace(c.summary))
		fmt.Fprintf(&cases, "        %s) compadd -- %s ;;\n", c.name, strings.Join(completionWordsFor(c.name, names), " "))
	}
	return strings.NewReplacer("@DESCRIBE@", describe.String(), "@CASES@", cases.String()).Replace(zshTemplate)
}

// ---- fish --------------------------------------------------------------------

var fishEscaper = strings.NewReplacer(`\`, `\\`, "'", `\'`)

func fishCompletion(cmds []command) string {
	names := commandNames(cmds)
	var b strings.Builder
	b.WriteString("# fish completion for nocturn. Save it as ~/.config/fish/completions/nocturn.fish\n")
	b.WriteString("complete -c nocturn -f\n")
	b.WriteString("complete -c nocturn -l config -r -F -d 'use this settings file'\n")
	b.WriteString("complete -c nocturn -s h -l help -d 'show help'\n")
	b.WriteString("complete -c nocturn -s v -l version -d 'show the version'\n")
	for _, c := range cmds {
		fmt.Fprintf(&b, "complete -c nocturn -n '__fish_use_subcommand' -a '%s' -d '%s'\n", c.name, fishEscaper.Replace(c.summary))
	}
	for _, c := range cmds {
		for _, w := range completionWordsFor(c.name, names) {
			if flag, ok := strings.CutPrefix(w, "--"); ok {
				fmt.Fprintf(&b, "complete -c nocturn -n '__fish_seen_subcommand_from %s' -l %s\n", c.name, flag)
			} else {
				fmt.Fprintf(&b, "complete -c nocturn -n '__fish_seen_subcommand_from %s' -a '%s'\n", c.name, w)
			}
		}
	}
	return b.String()
}
