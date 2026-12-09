//go:build unix

package main

// The option catalogue and the command builder: the model behind every
// point-and-click front end (the -w/--webwiz terminal checklist, `tshare gui`,
// the MCP server for AI agents).
//
// None of it is a second copy of the options. Rows come from registerFlags
// (aliases folded together by the variable they set, or by sharing a --help
// row); explanations and sections come from the --help text. A flag can't be
// missing here, and its explanation can't drift from --help.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ---------------------------------------------------------------------------
// the option catalogue: flag set + --help, joined

type helpEntry struct {
	section string
	names   []string // as listed: "p", "password"
	hint    string   // "<pw>", "[dir]"
	desc    string
	order   int
}

var (
	helpHeadingRe = regexp.MustCompile(`^[A-Z][A-Z0-9 &/,'-]+$`)
)

// parseHelp reads the flag rows out of a --help text: section headings are
// all-caps lines, a flag row starts with "-x, --long <hint>" and its
// explanation continues on deeper-indented lines.
func parseHelp(text string) []helpEntry {
	var out []helpEntry
	section := ""
	var cur []int // the entries a continuation line extends (a combo row has two)
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			cur = nil
		case !strings.HasPrefix(line, " ") && helpHeadingRe.MatchString(headingName(trimmed)):
			section, cur = headingName(trimmed), nil
		case strings.HasPrefix(trimmed, "-") && len(line)-len(strings.TrimLeft(line, " ")) <= 6:
			spec, desc := splitHelpRow(line)
			groups, hint := splitHelpSpec(spec)
			cur = nil
			for _, g := range groups {
				out = append(out, helpEntry{section: section, names: g, hint: hint, desc: desc, order: len(out)})
				cur = append(cur, len(out)-1)
			}
		case cur != nil && strings.HasPrefix(line, "                    "):
			for _, i := range cur {
				out[i].desc = strings.TrimSpace(out[i].desc + " " + trimmed)
			}
		default:
			cur = nil
		}
	}
	return out
}

// helpDescCol is where --help starts every explanation column.
const helpDescCol = 26

// headingName drops a heading's parenthetical: "MEDIA TRANSFORMS (need …)".
func headingName(h string) string {
	if i := strings.Index(h, " ("); i > 0 {
		return h[:i]
	}
	return h
}

// splitHelpRow separates "  -p, --password <pw>     require a password" into
// spec and explanation. Most rows reach the explanation column with two or
// more spaces; a long spec can arrive with just one ("--abuse-contact <s> show"),
// so the column itself wins when it lines up — unless what stands there is
// the value's hint of a flag so long that its explanation starts on the next
// line ("--ollama-max-tokens <n>").
func splitHelpRow(line string) (spec, desc string) {
	if len(line) > helpDescCol && line[helpDescCol-1] == ' ' && !strings.ContainsRune(` <["`, rune(line[helpDescCol])) {
		return line[:helpDescCol], strings.TrimSpace(line[helpDescCol:])
	}
	body := strings.TrimLeft(line, " ")
	if i := strings.Index(body, "  "); i >= 0 {
		return body[:i], strings.TrimSpace(body[i:])
	}
	return body, ""
}

// splitHelpSpec turns a row's spec into alias groups: "-p, --password <pw>" is
// one option ([[p password]], "<pw>"), while "--mirotalk-dir/-port" is two
// options that share a row ([[mirotalk-dir] [mirotalk-port]]).
func splitHelpSpec(spec string) (groups [][]string, hint string) {
	var aliases []string
	for _, tok := range strings.Fields(strings.ReplaceAll(spec, ",", " ")) {
		switch {
		case strings.HasPrefix(tok, "-"):
			base, alt, combo := strings.Cut(strings.TrimLeft(tok, "-"), "/-")
			if !combo {
				aliases = append(aliases, base)
				continue
			}
			groups = append(groups, []string{base})
			if i := strings.LastIndex(base, "-"); i > 0 {
				groups = append(groups, []string{base[:i+1] + alt})
			}
		case hint == "":
			hint = tok
		default:
			hint += " " + tok
		}
	}
	if len(aliases) > 0 {
		groups = append([][]string{aliases}, groups...)
	}
	return groups, hint
}

type option struct {
	names   []string // every alias, short first
	primary string   // the name used in the composed command
	section string
	desc    string // everything --help says about it
	short   string // the first clause of that: what it does, without the particulars
	hint    string
	isBool  bool
	secret  bool
	order   int
	def     string // the flag's default, offered when you start typing a value
	defOn   bool   // a boolean that's ON by default (--copy, --lan)

	on    bool
	value string
}

// gist is the first clause of a --help row: what the option does, without the
// particulars. The rows are written so that it stands on its own, and a test
// keeps it short enough to sit beside the flag on one line.
func gist(desc string) string {
	cut := len(desc)
	for _, sep := range []string{". ", ": ", "; ", " — ", " ("} {
		if i := strings.Index(desc, sep); i >= 0 && i < cut {
			cut = i
		}
	}
	return strings.TrimRight(strings.TrimSpace(desc[:cut]), ".:;,")
}

func (o *option) flag() string {
	if len(o.primary) == 1 {
		return "-" + o.primary
	}
	return "--" + o.primary
}

// label is how a row names itself: "-p, --password".
func (o *option) label() string {
	var short []string
	for _, n := range o.names {
		if len(n) == 1 && n != o.primary {
			short = append(short, "-"+n)
		}
	}
	return strings.Join(append(short, o.flag()), ", ")
}

const otherSection = "OTHER"

// catalogOptions builds one row per real option. Aliases (-p/--password,
// --site/--web, --room/--mirotalk) are registered on the same variable, so
// they're folded by the address their flag.Value points at.
func catalogOptions() []*option {
	fs := flag.NewFlagSet("webwiz", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerFlags(fs, defaultConfig())

	helpEntries := parseHelp(usageText)
	help := map[string]helpEntry{}
	for _, e := range helpEntries {
		for _, n := range e.names {
			if _, seen := help[n]; !seen {
				help[n] = e
			}
		}
	}

	// Fold aliases into one row. Two signals, joined with a union-find: flags
	// registered on the same variable (-p/--password share a *string), and
	// flags --help lists together (-e, --expires wrap their duration in a
	// fresh flag.Value each, so pointers alone miss them).
	var flags []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) {
		if !strings.HasPrefix(f.Name, "__") && !wizardFlag(f.Name) && legacyFlags[f.Name] == "" {
			flags = append(flags, f)
		}
	})
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	for _, f := range flags {
		parent[f.Name] = f.Name
	}
	byVar := map[uintptr]string{}
	for _, f := range flags {
		if rv := reflect.ValueOf(f.Value); rv.Kind() == reflect.Pointer {
			if first, ok := byVar[rv.Pointer()]; ok {
				union(f.Name, first)
			} else {
				byVar[rv.Pointer()] = f.Name
			}
		}
	}
	for _, e := range helpEntries {
		for _, n := range e.names[1:] {
			if _, ok := parent[n]; ok {
				if _, ok := parent[e.names[0]]; ok {
					union(n, e.names[0])
				}
			}
		}
	}
	byRoot := map[string]*option{}
	var opts []*option
	for _, f := range flags {
		root := find(f.Name)
		o := byRoot[root]
		if o == nil {
			b, isBool := f.Value.(interface{ IsBoolFlag() bool })
			o = &option{isBool: isBool && b.IsBoolFlag(), def: f.DefValue}
			o.defOn = o.isBool && f.DefValue == "true"
			o.on = o.defOn
			byRoot[root] = o
			opts = append(opts, o)
		}
		o.names = append(o.names, f.Name)
	}

	for _, o := range opts {
		sort.Slice(o.names, func(i, j int) bool {
			if len(o.names[i]) == 1 != (len(o.names[j]) == 1) {
				return len(o.names[i]) == 1
			}
			return o.names[i] < o.names[j]
		})
		o.section, o.order = otherSection, 1<<20
		for _, n := range o.names {
			if e, ok := help[n]; ok {
				o.section, o.desc, o.hint, o.order = e.section, e.desc, e.hint, e.order
				for _, hn := range e.names { // the help's own long name leads
					if len(hn) > 1 && hasName(o.names, hn) {
						o.primary = hn
						break
					}
				}
				break
			}
		}
		if o.primary == "" {
			o.primary = o.names[len(o.names)-1]
			for _, n := range o.names {
				if len(n) > len(o.primary) {
					o.primary = n
				}
			}
		}
		if o.desc == "" {
			o.desc = "(not described in --help)"
		}
		o.short = gist(o.desc)
		for _, n := range o.names {
			if strings.Contains(n, "pass") || strings.HasSuffix(n, "-key") {
				o.secret = true
			}
		}
	}
	sort.SliceStable(opts, func(i, j int) bool {
		if opts[i].order != opts[j].order {
			return opts[i].order < opts[j].order
		}
		return opts[i].primary < opts[j].primary
	})
	return opts
}

// wizardFlag is -w/--webwiz: it opens the option list rather than being one.
func wizardFlag(name string) bool { return name == "w" || name == "webwiz" }

func hasName(names []string, n string) bool {
	for _, x := range names {
		if x == n {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// builder state: what's ticked, and the command it adds up to

const webSection = "WEBSITES & APPS" // pinned first: this is a website builder

type builder struct {
	opts     []*option
	sections []string // display order
	target   string
	host     bool // website mode: compose `tshare host <dir>` (auto static/app)
	stack    string
	app      string // an app's command: compose `tshare run -- <cmd…>`
	chosen   string // the type of share that was asked for, until a flag or a target says it
}

// newBuilder prefills from a command line, so `tshare -w -p pw ./blog`
// opens with -p ticked and the target set. Anything it can't read is left out.
func newBuilder(args []string) *builder {
	b := emptyBuilder()
	b.load(args, false)
	return b
}

// parseBuilder reads a whole command, as typed into the screen's command
// line: unlike a prefill, a mistake is an error, and website mode is on only
// if it says `host`.
func parseBuilder(args []string) (*builder, error) {
	b := emptyBuilder()
	return b, b.load(args, true)
}

func emptyBuilder() *builder {
	b := &builder{opts: catalogOptions()}
	seen := map[string]bool{}
	for _, o := range b.opts {
		if !seen[o.section] {
			seen[o.section] = true
			b.sections = append(b.sections, o.section)
		}
	}
	sort.SliceStable(b.sections, func(i, j int) bool {
		rank := func(s string) int {
			switch s {
			case webSection:
				return 0
			case otherSection:
				return 2
			}
			return 1
		}
		return rank(b.sections[i]) < rank(b.sections[j])
	})
	return b
}

// load ticks what args say, with flags before or after the target, as the
// command line takes them. exact: `host` alone decides website mode.
func (b *builder) load(args []string, exact bool) error {
	var clean []string
	for _, a := range args {
		if !wizardFlag(flagName(a)) {
			clean = append(clean, a)
		}
	}
	host := len(clean) > 0 && clean[0] == "host"
	if host {
		clean = clean[1:]
	}
	run := len(clean) > 0 && clean[0] == "run"
	var cmd []string
	if run { // tshare run [flags] -- <cmd…>: the flags are tshare's, the rest is the app's
		clean, cmd = splitRunArgs(clean[1:])
	}
	clean = optionalLimits(clean) // a typed or pasted --k-trust may leave its limit off
	fs := flag.NewFlagSet("webwiz-prefill", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerFlags(fs, defaultConfig())
	fs.VisitAll(func(f *flag.Flag) { // keep values as typed: -e 1w, not 168h0m0s
		raw := &rawValue{Value: f.Value}
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			f.Value = &rawBool{raw}
		} else {
			f.Value = raw
		}
	})
	var rest []string
	var err error
	for {
		if err = fs.Parse(clean); err != nil || fs.NArg() == 0 {
			break
		}
		rest, clean = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	if err != nil && exact {
		return fmt.Errorf("%v", strings.TrimPrefix(err.Error(), "flag provided but not defined: "))
	}
	fs.Visit(func(f *flag.Flag) {
		for _, o := range b.opts {
			if hasName(o.names, f.Name) {
				o.on, o.value = true, f.Value.String()
				if r, ok := f.Value.(*rawValue); ok && r.set {
					o.value = r.raw
				} else if r, ok := f.Value.(*rawBool); ok && r.set {
					o.value = r.raw
				}
				if o.isBool && o.value == "false" {
					o.on = false
				}
			}
		}
	})
	if run {
		if len(cmd) == 0 { // no "--": the command is what the flags left over
			cmd = rest
		}
		if len(cmd) == 0 && exact {
			return errors.New("run needs a command: tshare run -- npm start")
		}
		b.setTarget("")
		b.app = joinWords(cmd)
		return nil
	}
	if len(rest) > 1 && exact {
		return fmt.Errorf("one target at a time here (got %s)", strings.Join(rest, ", "))
	}
	target := ""
	if len(rest) > 0 {
		target = rest[0]
	}
	b.setTarget(target)
	if k := b.kind(); exact || host {
		b.host = host && b.isDirTarget()
	} else if k.id != "site" {
		b.host = false // -u <folder>, -g <folder>: the flag says what it is, not what's in the folder
	}
	return nil
}

// rawValue remembers what was typed for a flag, as well as setting it.
type rawValue struct {
	flag.Value
	raw string
	set bool
}

func (v *rawValue) Set(s string) error { v.raw, v.set = s, true; return v.Value.Set(s) }

type rawBool struct{ *rawValue }

func (v *rawBool) IsBoolFlag() bool { return true }

// shellWords splits a command line the way a shell would for the simple
// cases: spaces between words, quotes and backslashes keep them together.
func shellWords(line string) ([]string, error) {
	var words []string
	var cur strings.Builder
	in, quote, esc := false, byte(0), false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case esc:
			cur.WriteByte(c)
			esc, in = false, true
		case quote != 0:
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
		case c == '\\':
			esc = true
		case c == '\'' || c == '"':
			quote, in = c, true
		case c == ' ' || c == '\t' || c == '\n':
			if in {
				words = append(words, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteByte(c)
			in = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote isn't closed")
	}
	if in {
		words = append(words, cur.String())
	}
	return words, nil
}

// joinWords is the reverse of shellWords: one line that splits back into them.
func joinWords(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		if out[i] = w; w == "" || strings.ContainsAny(w, " \t'\"$`\\!*?[]{}()<>|&;#~") {
			out[i] = shQuote(w)
		}
	}
	return strings.Join(out, " ")
}

// setTarget re-detects what the target is; a folder defaults to website mode.
func (b *builder) setTarget(t string) {
	b.target, b.stack, b.host, b.app = t, "", false, ""
	if t == "" {
		return
	}
	if fi, err := os.Stat(t); err == nil && fi.IsDir() {
		abs, _ := filepath.Abs(t)
		if _, kind := detectStack(abs); kind != "" {
			b.stack, b.host = kind, true
		}
	}
}

func (b *builder) isDirTarget() bool {
	fi, err := os.Stat(b.target)
	return err == nil && fi.IsDir()
}

// argv is the real command, with real values: exactly what `r` runs.
func (b *builder) argv() []string {
	var flags []string
	for _, o := range b.opts {
		switch {
		case o.isBool && o.on != o.defOn:
			if o.on {
				flags = append(flags, o.flag())
			} else {
				flags = append(flags, o.flag()+"=false")
			}
		case !o.isBool && o.on:
			flags = append(flags, o.flag(), o.value)
		}
	}
	if b.app != "" {
		words, err := shellWords(b.app)
		if err != nil {
			words = strings.Fields(b.app)
		}
		return append(append(append([]string{"run"}, flags...), "--"), words...)
	}
	if b.host && b.isDirTarget() {
		return append([]string{"host", b.target}, flags...)
	}
	if b.target != "" {
		flags = append(flags, b.target)
	}
	return flags
}

// find returns the option a name (or any alias of it) belongs to.
func (b *builder) find(name string) *option {
	name = strings.TrimLeft(name, "-")
	for _, o := range b.opts {
		if hasName(o.names, name) {
			return o
		}
	}
	return nil
}

// set ticks an option by any of its names: a boolean takes true/false, a
// valued option takes its value ("" unticks it). Used by front ends that
// receive choices as data rather than keystrokes.
func (b *builder) set(name string, v any) error {
	o := b.find(name)
	if o == nil {
		return fmt.Errorf("--%s isn't a tshare option", strings.TrimLeft(name, "-"))
	}
	if strings.HasPrefix(o.primary, "__") || wizardFlag(o.primary) || reservedFlags[o.primary] {
		return fmt.Errorf("%s can't be set here", o.flag())
	}
	switch x := v.(type) {
	case bool:
		if !o.isBool {
			return fmt.Errorf("%s needs a value, not true/false", o.flag())
		}
		o.on = x
	case string:
		if o.isBool {
			switch x {
			case "true", "1", "on", "yes":
				o.on = true
			case "false", "0", "off", "no", "":
				o.on = false
			default:
				return fmt.Errorf("%s is on/off, not %q", o.flag(), x)
			}
			return nil
		}
		o.value, o.on = x, x != ""
	case float64: // JSON numbers
		if o.isBool {
			return fmt.Errorf("%s is on/off", o.flag())
		}
		o.value, o.on = strconv.FormatFloat(x, 'f', -1, 64), true
	default:
		return fmt.Errorf("%s: unsupported value %v", o.flag(), v)
	}
	return nil
}

// noTargetFlags are the shares that take no path: an inbox, the hub, a room or
// call, and the services tshare fronts. Every front end reads this one list.
var noTargetFlags = []string{"upload", "blackhole", "hub", "room", "call", "kuma", "dashboard", "ollama", "syncthing", "k-trust"}

// needsNoTarget: the options ticked so far make a share that needs no path.
func (b *builder) needsNoTarget() bool {
	if b.app != "" { // an app: its command is what it shares
		return true
	}
	for _, name := range noTargetFlags {
		if o := b.find(name); o != nil && o.on {
			return true
		}
	}
	return false
}

// argsNeedNoTarget is the same question for raw arguments, by any spelling of
// the flag (-u and --upload are one option).
func argsNeedNoTarget(args []string) bool {
	b := newBuilder(nil)
	for _, a := range args {
		if !strings.HasPrefix(a, "-") || a == "-" {
			continue
		}
		o := b.find(flagName(a))
		for _, name := range noTargetFlags {
			if o != nil && hasName(o.names, name) {
				return true
			}
		}
	}
	return false
}

// commandLine renders argv for a shell, masking secrets when asked.
func (b *builder) commandLine(mask bool) string {
	argv := b.argv()
	parts := []string{"tshare"}
	app := false // after "--" the words are an app's own: its -p is not a password of ours
	for i, a := range argv {
		if mask && !app && i > 0 && b.isSecretFlag(argv[i-1]) {
			a = "••••••"
		} else if a == "" || strings.ContainsAny(a, " \t'\"$`\\!*?[]{}()<>|&;#~") {
			a = shQuote(a)
		}
		app = app || argv[i] == "--"
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

func (b *builder) isSecretFlag(tok string) bool {
	name := flagName(tok)
	for _, o := range b.opts {
		if o.secret && !o.isBool && hasName(o.names, name) {
			return true
		}
	}
	return false
}

// selected counts options changed from their defaults.
func (b *builder) selected() int {
	n := 0
	for _, o := range b.opts {
		if o.on != o.defOn {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// the type of share: what stands behind the link

// shareType is one type of share. Most are a flag; the rest are told apart by
// what the share is of: a path, a URL, a command.
type shareType struct {
	id, name, icon string
	about          string // what it is, where its flag's --help row doesn't say it
	flag           string // the option that makes a share this type
	want           string // what it is of: "path", "dir", "url", "cmd", "name" — "" for nothing
	ask            string // the words that ask for that
	need           bool   // it can't start without one
	spell          string // how the command line says it, where it isn't just the flag
	key            string // its letter in step 2 of tshare -w: its flag's, where that is one letter
}

// shareTypes, in the order `tshare -w` lists them: the first ten have a
// letter there, the rest are picked by the keys of their flag.
var shareTypes = []shareType{
	{id: "files", name: "files", icon: "📄", about: "a file or a folder, to browse and download",
		want: "path", ask: "a file or folder", need: true, spell: "<path>", key: "f"},
	{id: "site", name: "website", icon: "🌐", about: "a folder as a live site, or the app in it",
		flag: "site", want: "dir", ask: "its folder", need: true, spell: "--site, host", key: "b"},
	{id: "server", name: "server", icon: "🔌", about: "one that is already running, by its URL",
		flag: "server", want: "url", ask: "its URL, like http://localhost:8000", need: true, spell: "-s <url>", key: "s"},
	{id: "app", name: "app", icon: "🚀", about: "a command that starts a server",
		want: "cmd", ask: "the command, like npm start", need: true, spell: "run -- <cmd>", key: "a"},
	{id: "download", name: "download", icon: "🎬", about: "a video or file URL, fetched first",
		want: "url", ask: "a URL", need: true, spell: "<url>", key: "d"},
	{id: "inbox", name: "inbox", icon: "📥", flag: "upload", want: "dir", ask: "a folder for what arrives (none: ./tshare-inbox)", key: "u"},
	{id: "hub", name: "hub", icon: "🔁", flag: "hub", want: "dir", ask: "its folder (none: ./tshare-hub)", key: "h"},
	{id: "room", name: "room", icon: "🎥", flag: "room", want: "name", ask: "a name for the room (none: a random one)", key: "m"},
	{id: "call", name: "call", icon: "📞", flag: "call", key: "c"},
	{id: "ollama", name: "ollama", icon: "🤖", flag: "ollama", key: "o"},
	{id: "blackhole", name: "blackhole", icon: "🚫", flag: "blackhole"},
	{id: "game", name: "game", icon: "🎮", flag: "gamelink", want: "path", ask: "the game's folder or page", need: true},
	{id: "kuma", name: "kuma", icon: "📈", flag: "kuma"},
	{id: "dashboard", name: "dashboard", icon: "📱", flag: "dashboard"},
	{id: "syncthing", name: "syncthing", icon: "🔄", flag: "syncthing", want: "dir", ask: "a folder to sync (none: all of them)"},
}

func typeNamed(id string) *shareType {
	for i := range shareTypes {
		if shareTypes[i].id == id {
			return &shareTypes[i]
		}
	}
	return &shareTypes[0]
}

// typeOfFlag is the type of share an option makes, if it makes one.
func typeOfFlag(o *option) *shareType {
	for i := range shareTypes {
		if f := shareTypes[i].flag; f != "" && hasName(o.names, f) {
			return &shareTypes[i]
		}
	}
	return nil
}

// kind is the type of share the builder holds: what its command says, and
// until it says anything, what was picked.
func (b *builder) kind() *shareType {
	if b.app != "" {
		return typeNamed("app")
	}
	site := typeNamed("site")
	for i := range shareTypes { // a flag that names a type outranks what the folder looks like
		if o := b.find(shareTypes[i].flag); &shareTypes[i] != site && shareTypes[i].flag != "" && o != nil && o.on {
			return &shareTypes[i]
		}
	}
	switch o := b.find(site.flag); {
	case b.host, o != nil && o.on:
		return site
	case looksLikeURL(b.target) && isLocalServerURL(b.target): // tshare http://localhost:8000 is -s
		return typeNamed("server")
	case looksLikeURL(b.target):
		return typeNamed("download")
	case b.target == "":
		return typeNamed(b.chosen) // files, when nothing was
	}
	return typeNamed("files")
}

// subject is what the share is of: its target, or an app's command.
func (b *builder) subject() string {
	if b.app != "" {
		return b.app
	}
	return b.target
}

// sameSubject are the types one target can pass between: a folder shared as
// files is the folder served as a site.
var sameSubject = map[string]bool{"files": true, "site": true, "game": true}

// setKind makes the share one type: the flags that say another are cleared,
// and a target that can't be this type's is forgotten.
func (b *builder) setKind(id string) {
	k, was, subject := typeNamed(id), b.kind(), b.target
	for i := range shareTypes {
		if o := b.find(shareTypes[i].flag); shareTypes[i].flag != "" && o != nil {
			o.on, o.value = false, ""
		}
	}
	if !sameSubject[k.id] || !sameSubject[was.id] || k.want == "dir" && !b.isDirTarget() {
		subject = ""
	}
	b.target, b.stack, b.host, b.app, b.chosen = "", "", false, "", k.id
	if o := b.find(k.flag); k.flag != "" && o != nil {
		o.on = true
	}
	b.aim(subject)
}

// aim sets what the share is of, as its type takes it: an app's command, a
// website's folder (hosted as the app it is, when it is one), or the target.
func (b *builder) aim(t string) {
	k, site := b.kind(), b.find("site")
	if k.want == "cmd" {
		b.target, b.stack, b.host, b.app = "", "", false, t
		return
	}
	asSite := k.id == "site" && (b.chosen == "site" || site != nil && site.on)
	b.setTarget(t) // a folder that is a site or an app says so: b.host
	switch {
	case asSite && site != nil:
		site.on = !b.host
	case b.chosen != "" || k.flag != "":
		b.host = false // it was said to be something else
	}
}

// ---------------------------------------------------------------------------
// what a running share looks like to a front end

// shareLink is one address a running share answers on.
type shareLink struct {
	Icon  string // what it is at a glance — and, in the TUI, what you click to copy it
	Label string // "link", "LAN", "download", "join", "host"
	URL   string
}

// shareLinks lists every address worth handing out for a share, the main one
// first: the link itself, the game join/host links, the direct LAN address,
// and for a file its forced-download form.
func shareLinks(r stateRec) []shareLink {
	links := []shareLink{{shareIcon(r), "link", r.URL}}
	if r.Trust != "" && r.Trust != r.URL { // alone, the trust link is the share's link already
		links = append(links, shareLink{"🔑", "trust link (it makes a device trusted)", r.Trust})
	}
	if r.Mesh != "" {
		links = append(links, shareLink{"📡", "mesh address (whoever sends it the code " + r.MeshCode + " is trusted)", r.Mesh})
	}
	if r.GameJoin != "" {
		links = append(links, shareLink{"🎮", "join", r.GameJoin})
	}
	if r.GameHost != "" {
		links = append(links, shareLink{"🎯", "host", r.GameHost})
	}
	if r.LAN != "" && r.LAN != r.URL {
		links = append(links, shareLink{"🏠", "LAN", r.LAN})
	}
	if r.Mode == "file" && r.URL != "" {
		sep := "?"
		if strings.Contains(r.URL, "?") {
			sep = "&"
		}
		links = append(links, shareLink{"💾", "download", r.URL + sep + "dl=1"})
	}
	return links
}

// shareIcon is the share's kind as one emoji. A few of the dashboard's icons
// (🖼 🖥 ☎️) are text-presentation characters that terminals draw one column
// wide or two depending on the font; those are swapped for always-wide ones so
// a row of icons lines up everywhere.
func shareIcon(r stateRec) string {
	icon := dashIcon(r.Mode, dashRawName(r))
	if r.Mode == "dashboard" {
		icon = "📋"
	}
	if wide, ok := map[string]string{"🖼": "📷", "🖥": "💻", "☎️": "📞"}[icon]; ok {
		return wide
	}
	return icon
}

// dashboardCtl turns the dashboard share on and off for a front end, and
// remembers the password it minted: the share itself only records that it has
// one, so whoever starts it is the only one who can show it.
type dashboardCtl struct {
	mu sync.Mutex
	pw map[string]string // share id → password
}

// running returns the live dashboard share and, if this front end started it,
// its password.
func (d *dashboardCtl) running() (rec stateRec, password string, ok bool) {
	for _, r := range liveShares() {
		if r.Mode == "dashboard" {
			d.mu.Lock()
			defer d.mu.Unlock()
			return r, d.pw[r.ID], true
		}
	}
	return stateRec{}, "", false
}

func (d *dashboardCtl) set(on bool) error {
	rec, _, running := d.running()
	switch {
	case on == running:
		return nil
	case !on:
		return stopShare(rec.ID)
	}
	pw := randID() // typed by hand into a browser prompt: no leading dash either
	rec, err := launchShare([]string{"dash", "-p", pw})
	if err != nil {
		return err
	}
	d.mu.Lock()
	if d.pw == nil {
		d.pw = map[string]string{}
	}
	d.pw[rec.ID] = pw
	d.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// shortcuts: the key for an option is its flag
//
// A one-letter flag is that key (p is -p). Every other option is "-" and a
// few letters of its name: pieces that each start one of the name's words, in
// order, the first starting the first word (later words may be skipped). So
// --persist is -pe, --copyparty-bin is -cb, --ollama-max-tokens is -ot. The
// finder takes an option the moment the letters fit only one.

// abbreviates reports whether typed abbreviates a long flag name. A "-" in
// typed ends a piece: the next letters must start a later word.
func abbreviates(typed, name string) bool {
	typed = strings.ToLower(strings.TrimLeft(typed, "-"))
	if typed == "" {
		return true
	}
	words := strings.Split(strings.ToLower(name), "-")
	var try func(t string, from int, first bool) bool
	try = func(t string, from int, first bool) bool {
		t = strings.TrimLeft(t, "-")
		if t == "" {
			return true
		}
		last := len(words) - 1
		if first {
			last = 0
		}
		for j := from; j <= last; j++ {
			w := words[j]
			for k := 1; k <= len(t) && k <= len(w) && t[k-1] == w[k-1]; k++ {
				if try(t[k:], j+1, false) {
					return true
				}
			}
		}
		return false
	}
	return try(typed, 0, true)
}

// longNames are the names abbreviations are made from.
func (o *option) longNames() []string {
	var out []string
	for _, n := range o.names {
		if len(n) > 1 {
			out = append(out, n)
		}
	}
	return out
}

// shortFlag is the option's one-letter flag, if it has one.
func (o *option) shortFlag() string {
	for _, n := range o.names {
		if len(n) == 1 {
			return n
		}
	}
	return ""
}

// exactly reports whether typed is one of the option's names, dashes aside:
// a one-letter flag as typed, a long name in any case.
func (o *option) exactly(typed string) bool {
	typed = strings.TrimLeft(typed, "-")
	if l := o.shortFlag(); l != "" && typed == l {
		return true
	}
	t := strings.ReplaceAll(strings.ToLower(typed), "-", "")
	for _, n := range o.longNames() {
		if strings.ReplaceAll(n, "-", "") == t {
			return true
		}
	}
	return false
}

// finder lists the options typed letters could mean, best first: an exact
// name (so -i is -i, as on the command line), then the shortest names.
func finder(opts []*option, typed string) []*option {
	var out []*option
	for _, o := range opts {
		if o.exactly(typed) {
			out = append(out, o)
			continue
		}
		for _, n := range o.longNames() {
			if abbreviates(typed, n) {
				out = append(out, o)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ei, ej := out[i].exactly(typed), out[j].exactly(typed)
		if ei != ej {
			return ei
		}
		return len(out[i].primary) < len(out[j].primary)
	})
	return out
}

// shortcut is what to type for an option: its letter; or "-" and the fewest
// letters that fit only it ("-pe"); or, when fewer keys that way, letters
// that put it first in the list, and ⏎ ("-la⏎" for --lan).
type shortcut struct {
	keys string
	cost int // keystrokes, including the "-" and any ⏎
}

func shortcuts(opts []*option) map[*option]shortcut {
	out := map[*option]shortcut{}
	groups := groupShortcuts(opts)
	for _, o := range opts {
		if l := o.shortFlag(); l != "" {
			out[o] = shortcut{l, 1}
			continue
		}
		if s, ok := groups[o]; ok {
			out[o] = s
			continue
		}
		var best shortcut
		for _, n := range o.longNames() {
			if s := cheapest(opts, o, n); s.keys != "" && (best.keys == "" || s.cost < best.cost) {
				best = s
			}
		}
		out[o] = best
	}
	return out
}

// groupOf splits a flag named for a kind of trust (trust.go): --k-trust is
// kind k, the rest "trust".
func groupOf(o *option) (letter, rest string) {
	l, rest, ok := strings.Cut(o.primary, "-")
	if !ok || len(l) != 1 {
		return "", ""
	}
	return l, strings.ReplaceAll(rest, "-", "")
}

// groupShortcuts gives those flags their kind's letter as a key of its own,
// then the first letters of the rest that fit only one: k t is --k-trust. A
// letter that is already a flag (s is -s) stays that flag, and its kind's
// flags are found like any other (-sn).
func groupShortcuts(opts []*option) map[*option]shortcut {
	short, groups := map[string]bool{}, map[string][]*option{}
	for _, o := range opts {
		if l := o.shortFlag(); l != "" {
			short[l] = true
		}
		if g, _ := groupOf(o); g != "" {
			groups[g] = append(groups[g], o)
		}
	}
	out := map[*option]shortcut{}
	for g, members := range groups {
		if short[g] {
			continue
		}
		for _, o := range members {
			_, rest := groupOf(o)
			for n := 1; n <= len(rest); n++ {
				if len(groupMatches(members, rest[:n])) == 1 {
					out[o] = shortcut{g + rest[:n], 1 + n}
					break
				}
			}
		}
	}
	return out
}

// groupMatches is the members of a kind whose name, after the letter, starts
// with what was typed.
func groupMatches(members []*option, typed string) []*option {
	var out []*option
	for _, o := range members {
		if _, rest := groupOf(o); strings.HasPrefix(rest, typed) {
			out = append(out, o)
		}
	}
	return out
}

// cheapest is the fewest keys that take o by abbreviating name: letters it
// alone fits, or letters that rank it first plus ⏎.
func cheapest(opts []*option, o *option, name string) shortcut {
	words := strings.Split(name, "-")
	letters := len(strings.ReplaceAll(name, "-", ""))
	var best shortcut
	for size := 1; size <= letters && (best.keys == "" || size+1 <= best.cost); size++ { // a tie goes to no ⏎
		for _, cand := range abbrevsOfSize(words, size) {
			m := finder(opts, cand)
			switch {
			case len(m) == 1 && m[0] == o:
				return shortcut{"-" + cand, 1 + size}
			case len(m) > 1 && m[0] == o && best.keys == "":
				best = shortcut{"-" + cand + "⏎", 2 + size}
			}
		}
	}
	return best
}

// abbrevsOfSize lists the abbreviations of a name with exactly n letters, the
// ones taking more of the first word first.
func abbrevsOfSize(words []string, n int) []string {
	var out []string
	var walk func(prefix string, from, left int, first bool)
	walk = func(prefix string, from, left int, first bool) {
		if left == 0 {
			out = append(out, prefix)
			return
		}
		last := len(words) - 1
		if first {
			last = 0
		}
		for j := from; j <= last; j++ {
			for k := min(left, len(words[j])); k >= 1; k-- {
				walk(prefix+words[j][:k], j+1, left-k, false)
			}
		}
	}
	walk("", 0, n, true)
	return out
}
