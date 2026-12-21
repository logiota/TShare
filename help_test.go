//go:build unix

package main

import (
	"os"
	"strings"
	"testing"
)

// `tshare` alone and `tshare help` fit on a screen: that is the point of them.
func TestShortHelpFitsAScreen(t *testing.T) {
	text := helpShort + topicList(false)
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > 20 {
		t.Errorf("the short help is %d lines; it was written to stay under 20", len(lines))
	}
	for _, l := range lines {
		if n := len([]rune(l)); n > 80 {
			t.Errorf("%d columns: %q", n, l)
		}
	}
	for _, t2 := range helpTopics {
		if !strings.Contains(text, " "+t2.name) {
			t.Errorf("the short help doesn't name the topic %q", t2.name)
		}
	}
}

// Every section of the help is reached by one topic, and every topic has its
// section: a heading added to usageText needs a word to ask for it by.
func TestEveryHelpSectionHasATopic(t *testing.T) {
	secs := helpSections()
	if len(secs) < 10 {
		t.Fatalf("usageText should cut into its sections, got %d", len(secs))
	}
	total := 0
	for _, s := range secs {
		total += strings.Count(s.body, "\n") + 1
		n := 0
		for _, tp := range helpTopics {
			if got, ok := tp.section(); ok && got.heading == s.heading {
				n++
			}
		}
		if n != 1 {
			t.Errorf("section %q is reached by %d topics, want 1", s.heading, n)
		}
	}
	if all := strings.Count(usageText, "\n"); total < all-len(secs)-4 {
		t.Errorf("the sections hold %d of the help's %d lines: some of it is in none", total, all)
	}
	seen := map[string]string{}
	for _, tp := range helpTopics {
		if _, ok := tp.section(); !ok {
			t.Errorf("topic %q: no section of the help starts with %q", tp.name, tp.heading)
		}
		if tp.about == "" {
			t.Errorf("topic %q says nothing about itself", tp.name)
		}
		for _, w := range append([]string{tp.name}, tp.also...) {
			if other := seen[w]; other != "" {
				t.Errorf("%q asks for both %s and %s", w, other, tp.name)
			}
			seen[w] = tp.name
			if got, ok := topicFor(w); !ok || got.name != tp.name {
				t.Errorf("topicFor(%q) = %q, want %q", w, got.name, tp.name)
			}
		}
		if tp.name != "examples" && len(tp.examples) == 0 {
			t.Errorf("topic %q has no example", tp.name)
		}
	}
	if got, ok := topicFor("prot"); !ok || got.name != "protect" {
		t.Errorf("the start of one topic's name is that topic, got %q", got.name)
	}
	if got, ok := topicFor("tr"); ok { // trust or transforms: neither, and too short anyway
		t.Errorf(`"tr" is the start of two topics, got %q`, got.name)
	}
}

// An example in the help is a command that parses: its options exist and take
// what they are given.
func TestHelpExamplesAreRealCommands(t *testing.T) {
	for _, tp := range helpTopics {
		for _, ex := range tp.examples {
			cmd, what, ok := strings.Cut(ex, "   ")
			if !ok || strings.TrimSpace(what) == "" {
				t.Errorf("%s: %q should be a command, three spaces, and what it does", tp.name, ex)
				continue
			}
			var args []string
			for _, part := range strings.Split(cmd, "|") { // the tshare in a pipeline
				if f := strings.Fields(part); len(f) > 0 && f[0] == "tshare" {
					args = f[1:]
				}
			}
			if args == nil {
				t.Errorf("%s: %q doesn't run tshare", tp.name, cmd)
				continue
			}
			if fixArgs != nil { // as main does: -d alone is -d with its usual time
				args = fixArgs(args)
			}
			if len(args) > 0 && commands[args[0]] != nil {
				if args[0] == "run" { // its own options, then the command to run
					flags, _ := splitRunArgs(args[1:])
					args = flags
				} else {
					continue
				}
			}
			if err := parseArgs(args, defaultConfig()); err != nil {
				t.Errorf("%s: %q doesn't parse: %v", tp.name, cmd, err)
			}
		}
	}
}

// `tshare help <word>` is every row that mentions the word, whole, under the
// heading it is found under.
func TestHelpSearchFindsWholeRows(t *testing.T) {
	got := helpSearch("zip")
	if !strings.Contains(got, "FOLDER ENGINE\n") || !strings.Contains(got, "  -z, --zip ") {
		t.Errorf("help zip should show -z under its heading:\n%s", got)
	}
	site := helpSearch("clean urls") // found in a row's second line: the row is shown from its first
	if !strings.Contains(site, "--site, --web") || !strings.Contains(site, "run (no sandbox)") {
		t.Errorf("a row is shown whole, whichever line the word is in:\n%s", site)
	}
	if strings.Contains(site, "--kuma") {
		t.Errorf("and only that row:\n%s", site)
	}
	if got := helpSearch("qqqqqq"); got != "" {
		t.Errorf("a word that is nowhere finds nothing, got %q", got)
	}
	if n := strings.Count(helpSearch("password"), "\n"); n < 5 || n > 120 {
		t.Errorf("help password: %d lines", n)
	}
}

// A mistyped option or command is answered with the one that was meant — in a
// line, not above the whole help.
func TestTyposAreAnswered(t *testing.T) {
	for got, want := range map[string]string{
		"expirse": "expires", "pasword": "password", "onec": "once", "tailnte": "tailnet",
		"zzzzqq": "", "xq": "",
	} {
		if near := nearest(got, flagNames()); near != want {
			t.Errorf("nearest option to %q = %q, want %q", got, near, want)
		}
	}
	for _, name := range flagNames() {
		if strings.HasPrefix(name, "__") {
			t.Errorf("an internal option is offered: %s", name)
		}
	}
	err := parseArgs([]string{"--expirse", "2d", "a.txt"}, defaultConfig())
	if err == nil {
		t.Fatal("an unknown option must be an error")
	}
	if msg := flagError(err).Error(); !strings.Contains(msg, "no option --expirse") || !strings.Contains(msg, "did you mean --expires?") {
		t.Errorf("unknown option: %q", msg)
	}
	if msg := flagError(parseArgs([]string{"a.txt", "--expires"}, defaultConfig())).Error(); !strings.Contains(msg, "--expires needs a value") {
		t.Errorf("an option without its value: %q", msg)
	}
	if strings.Count(flagError(err).Error(), "\n") != 0 {
		t.Error("the answer is one line")
	}

	missing := func(p string) string {
		_, err := os.Stat("/nonexistent-tshare-test/" + p)
		return notThere(p, err).Error()
	}
	for typed, want := range map[string]string{"lst": "tshare ls?", "stpo": "tshare stop?", "docter": "tshare doctor?", "ext": "tshare extend?"} {
		if msg := missing(typed); !strings.Contains(msg, "did you mean: "+want) {
			t.Errorf("%q: %q, want it to offer %s", typed, msg, want)
		}
	}
	for _, typed := range []string{"report.pdf", "notes/ls", "zzzzqq"} { // a file's name is a file's name
		if msg := missing(typed); strings.Contains(msg, "did you mean") || !strings.Contains(msg, "no file or folder called") {
			t.Errorf("%q: %q", typed, msg)
		}
	}
}

func TestEditDistance(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"", "", 0}, {"ls", "ls", 0}, {"lst", "ls", 1}, {"sl", "ls", 1}, {"expirse", "expires", 1}, {"abc", "xyz", 3}, {"", "abc", 3}, {"kitten", "sitting", 3}} {
		if got := editDistance(c.a, c.b); got != c.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// Tab offers what can be typed next: commands, options, topics — and, after
// rm, set, extend and info, the shares that are there.
func TestCompletions(t *testing.T) {
	put := func(recs ...stateRec) {
		des, _ := os.ReadDir(stateDir())
		for _, de := range des {
			os.Remove(stateDir() + "/" + de.Name())
		}
		for _, r := range recs {
			if err := writeJSON(stateFile(r.ID), r); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer put()
	dead := stateRec{ID: "dEad01", Title: "old.iso", Mode: "file", PID: 0}
	put(append(testRecs("aB3xYz", "report.pdf", "a9Kq1m", "My Photos", "Zk81Lp", "notes", "Qq7TtR", "notes"), dead)...)

	has := func(words []string, want ...string) {
		t.Helper()
		got := completions(words)
		for _, w := range want {
			neg := strings.HasPrefix(w, "!")
			w = strings.TrimPrefix(w, "!")
			found := false
			for _, g := range got {
				found = found || g == w
			}
			if found == neg {
				t.Errorf("completions(%q): %q offered=%v\n%v", words, w, found, got)
			}
		}
	}
	has([]string{""}, completeFiles, "ls", "rm", "set", "extend", "help", "doctor", "completion", "!list", "!stop", "!__complete", "!-x")
	has([]string{"do"}, "doctor", "!ls")
	has([]string{"--exp"}, "--expires", "!--password", "!"+completeFiles)
	has([]string{"-"}, "-e", "-p", "--once", "!--__daemon")
	has([]string{"-b", ""}, completeFiles)
	has([]string{"-b", "--pa"}, "--password")
	// a share by its id, and by its name where the name says which
	has([]string{"set", ""}, "aB3xYz", "report.pdf", "My Photos", "Zk81Lp", "Qq7TtR", "!notes", "!dEad01", "!"+completeFiles)
	has([]string{"set", "rep"}, "report.pdf", "!aB3xYz")
	has([]string{"info", "my"}, "My Photos")
	has([]string{"extend", "a"}, "aB3xYz", "a9Kq1m", "!Zk81Lp")
	has([]string{"set", "aB3xYz", "-"}, "-p", "--no-password", "-e", "-x", "-n")
	// rm clears dead shares away too, and doesn't offer one twice
	has([]string{"rm", ""}, "dEad01", "old.iso", "aB3xYz")
	has([]string{"rm", "report.pdf", ""}, "!aB3xYz", "!report.pdf", "a9Kq1m")
	has([]string{"rm", "--"}, "--all")
	has([]string{"help", "tr"}, "trust", "transforms", "!modes")
	has([]string{"help", ""}, "all", "topics", "on-demand")
	has([]string{"completion", ""}, "zsh", "bash", "fish")

	if got := bashQuote("My Photos"); got != `My\ Photos` {
		t.Errorf("bash gets a name with its space escaped, got %q", got)
	}
	for sh, script := range completionScripts {
		if !strings.Contains(script, "tshare __complete") {
			t.Errorf("the %s script doesn't ask tshare what fits", sh)
		}
	}
}
