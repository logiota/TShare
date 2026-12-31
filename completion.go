//go:build unix

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// Tab completion: `tshare completion zsh|bash|fish` prints a few lines for the
// shell, and those ask this binary what fits (`tshare __complete <words…>`).
// So what Tab offers is never a second list to keep: the commands are the
// registered ones, the options the real flags, and after rm, set, extend and
// info it is the shares that are running now, by id and by name.

func init() {
	register(cmdCompletion, "completion")
	register(cmdComplete, "__complete")
}

// completeFiles, as the first line of an answer, asks the shell to offer file
// names as well.
const completeFiles = ":files"

// shareCommands take a share as their first argument.
var shareCommands = map[string]bool{"rm": true, "stop": true, "revoke": true, "set": true, "extend": true, "-x": true, "info": true}

// subcommands of the commands that have a few fixed ones.
var subcommands = map[string][]string{
	"completion": {"zsh", "bash", "fish"},
	"template":   {"save", "ls", "rm"},
	"agent":      {"install", "uninstall", "status"},
	"service":    {"install", "uninstall", "status"},
	"room":       {"install", "status"},
	"kuma":       {"install", "status"},
	"syncthing":  {"join"},
	"peer":       {"add", "join", "copy", "skip", "apps", "resume", "remove"},
	"computers":  {"add"},
	"ios":        {"add", "record", "renew", "remove", "bridge", "phone"},
}

// completions is what fits where the cursor is: words are the arguments typed
// so far, the last of them the one being typed (empty when it is a new one).
func completions(words []string) []string {
	if len(words) == 0 {
		words = []string{""}
	}
	cur, first := words[len(words)-1], words[0]
	var out []string
	add := func(cands ...string) {
		for _, c := range cands {
			if strings.HasPrefix(c, cur) {
				out = append(out, c)
			}
		}
	}
	flags := func() {
		for _, name := range flagNames() {
			add(dashes(name))
		}
	}
	switch {
	case len(words) == 1 && strings.HasPrefix(cur, "-"):
		flags()
	case len(words) == 1: // a command, or something to share
		out = append(out, completeFiles)
		for _, name := range commandNames() {
			if name == canonical[name] { // one name per command: ls, not also list
				add(name)
			}
		}
	case shareCommands[first]:
		if strings.HasPrefix(cur, "-") {
			switch first {
			case "set":
				add("-p", "--password", "--no-password", "-e", "--expires", "-x", "--extend", "-n", "--max")
			case "rm", "stop", "revoke":
				add("--all")
			}
			break
		}
		recs := liveShares()
		if first == "rm" || first == "stop" || first == "revoke" {
			recs = loadStates() // a dead share can be cleared away too
		}
		given := map[string]bool{}
		for _, w := range words[1 : len(words)-1] {
			for _, r := range matchShares(recs, w) {
				given[r.ID] = true
			}
		}
		titles := map[string]int{}
		for _, r := range recs {
			titles[strings.ToLower(r.Title)]++
		}
		for _, r := range recs {
			if given[r.ID] {
				continue
			}
			// its name where that says which share it is, and always its id
			if r.Title != "" && titles[strings.ToLower(r.Title)] == 1 && strings.HasPrefix(strings.ToLower(r.Title), strings.ToLower(cur)) {
				out = append(out, r.Title)
			}
			add(r.ID)
		}
	case first == "help":
		for _, t := range helpTopics {
			add(t.name)
		}
		add("all", "topics")
	case first == "unban":
		for _, b := range loadBans() {
			add(rangeText(b.Range))
		}
		add("--all")
	case first == "peer" && len(words) == 3 && (words[1] == "copy" || words[1] == "skip"):
		for _, r := range liveShares() {
			add(r.ID)
		}
	case first == "peer" && len(words) == 3 && words[1] == "apps":
		add("on", "off")
	case subcommands[first] != nil && len(words) == 2:
		add(subcommands[first]...)
		if first == "syncthing" {
			out = append([]string{completeFiles}, out...)
		}
	case strings.HasPrefix(cur, "-"):
		flags()
	default:
		out = append(out, completeFiles)
	}
	return out
}

func cmdComplete(args []string) {
	bash := len(args) > 0 && args[0] == "--bash"
	if bash {
		args = args[1:]
	}
	for _, c := range completions(args) {
		if bash && c != completeFiles { // bash inserts a word as it is: a space in a name needs its backslash
			c = bashQuote(c)
		}
		fmt.Println(c)
	}
}

func bashQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(" \t\\'\"`$&|;<>()*?[]{}!#~", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func cmdCompletion(args []string) {
	shells := make([]string, 0, len(completionScripts))
	for name := range completionScripts {
		shells = append(shells, name)
	}
	sort.Strings(shells)
	if len(args) != 1 || completionScripts[args[0]] == "" {
		fmt.Fprintf(os.Stderr, `usage: tshare completion %s

Tab then completes commands, options, and — after rm, set, extend and info —
the shares that are running, by id or by name. To turn it on, add to your
shell's start-up file:

  zsh    source <(tshare completion zsh)        in ~/.zshrc, after compinit
  bash   source <(tshare completion bash)       in ~/.bashrc
  fish   tshare completion fish | source        in ~/.config/fish/config.fish
`, strings.Join(shells, "|"))
		os.Exit(2)
	}
	fmt.Print(completionScripts[args[0]])
}

var completionScripts = map[string]string{
	"zsh": `#compdef tshare
# tshare completion for zsh: source <(tshare completion zsh), after compinit
_tshare() {
  local -a out
  out=("${(@f)$(tshare __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
  if [[ "${out[1]}" == ":files" ]]; then
    out=("${(@)out[2,-1]}")
    _files
  fi
  out=(${out:#})
  (( ${#out} )) && compadd -- "${out[@]}"
  return 0
}
if [[ "${funcstack[1]}" == "_tshare" ]]; then
  _tshare "$@"
else
  compdef _tshare tshare
fi
`,
	// Old bash (3.2, as macOS ships) joins "${words[@]:1}" into one word while
	// IFS has no space in it, so nothing here changes IFS around an expansion.
	"bash": `# tshare completion for bash: source <(tshare completion bash)
_tshare() {
  local cur="${COMP_WORDS[COMP_CWORD]}" line
  local -a words out
  words=("${COMP_WORDS[@]:1:COMP_CWORD}")
  COMPREPLY=()
  while IFS= read -r line; do
    out+=("$line")
  done < <(tshare __complete --bash "${words[@]}" 2>/dev/null)
  if [[ "${out[0]}" == ":files" ]]; then
    out=("${out[@]:1}")
    while IFS= read -r line; do
      COMPREPLY+=("$line")
    done < <(compgen -f -- "$cur")
    compopt -o filenames 2>/dev/null
  fi
  COMPREPLY+=(${out[@]+"${out[@]}"})
}
complete -F _tshare tshare
`,
	"fish": `# tshare completion for fish: tshare completion fish | source
function __tshare_complete
    set -l words (commandline -opc)
    set -l cur (commandline -ct)
    set -l out (tshare __complete $words[2..-1] "$cur" 2>/dev/null)
    if test (count $out) -gt 0; and test "$out[1]" = ":files"
        set -e out[1]
        __fish_complete_path "$cur"
    end
    test (count $out) -gt 0; and printf '%s\n' $out
end
complete -c tshare -f -a '(__tshare_complete)'
`,
}
