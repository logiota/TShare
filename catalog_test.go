//go:build unix

package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseHelpRows(t *testing.T) {
	text := `SECURITY FLAGS
  -p, --password <pw>     require a password (HTTP Basic)
                          (or set env TSHARE_PASSWORD)
      --abuse-contact <s> show a takedown line
      --mirotalk-dir/-port   where it lives / its port
      --ollama-max-tokens <n>
                          stop after about n tokens

DOWNLOADS & STREAMS (URLs, yt-dlp, stdin)
  -Y, --yt-dlp            force yt-dlp
`
	got := map[string]helpEntry{}
	for _, e := range parseHelp(text) {
		for _, n := range e.names {
			got[n] = e
		}
	}
	pw := got["password"]
	if pw.hint != "<pw>" || pw.section != "SECURITY FLAGS" || !strings.Contains(pw.desc, "TSHARE_PASSWORD") {
		t.Errorf("password row: %+v", pw)
	}
	if got["p"].desc != pw.desc {
		t.Error("-p and --password are one row")
	}
	if ab := got["abuse-contact"]; ab.hint != "<s>" || ab.desc != "show a takedown line" {
		t.Errorf("one-space row: hint=%q desc=%q", ab.hint, ab.desc)
	}
	if got["mirotalk-port"].desc != "where it lives / its port" {
		t.Error("--x-dir/-port should document both --x-dir and --x-port")
	}
	if mt := got["ollama-max-tokens"]; mt.hint != "<n>" || mt.desc != "stop after about n tokens" {
		t.Errorf("a flag so long its hint reaches the explanation column: hint=%q desc=%q", mt.hint, mt.desc)
	}
	if got["yt-dlp"].section != "DOWNLOADS & STREAMS" {
		t.Errorf("a heading with a lowercase parenthetical: section=%q", got["yt-dlp"].section)
	}
}

// Every real option is a wizard row, aliases fold into one row, and every row
// is explained by --help — so a new flag without docs fails here.
func TestCatalogCoversEveryOption(t *testing.T) {
	opts := catalogOptions()
	owner := map[string]*option{}
	for _, o := range opts {
		for _, n := range o.names {
			if owner[n] != nil {
				t.Errorf("--%s is in two rows", n)
			}
			owner[n] = o
		}
		if o.desc == "(not described in --help)" {
			t.Errorf("%s has no explanation in --help — add a row to usageText", o.label())
		}
		if o.section == otherSection {
			t.Errorf("%s isn't under any --help section", o.label())
		}
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerFlags(fs, defaultConfig())
	fs.VisitAll(func(f *flag.Flag) {
		if !strings.HasPrefix(f.Name, "__") && !wizardFlag(f.Name) && legacyFlags[f.Name] == "" && owner[f.Name] == nil {
			t.Errorf("--%s is missing from the catalogue", f.Name)
		}
	})
	if o := owner["password"]; o == nil || o != owner["p"] || o.primary != "password" || !o.secret {
		t.Error("-p/--password should be one secret row led by --password")
	}
	if o := owner["site"]; o == nil || o != owner["web"] {
		t.Error("--site/--web should be one row")
	}
}

// What an option list shows beside a flag is the first clause of its --help
// row. Every row is written so that clause says what the flag does and fits
// on the line: at 80 columns, 42 are left beside the key and the flag.
func TestEveryOptionHasAShortDescription(t *testing.T) {
	for in, want := range map[string]string{
		"require a password (HTTP Basic; curl -u :<pw>), or set env X": "require a password",
		"expire after a time: 30m, 2h, 1d, 1w, never":                  "expire after a time",
		"serve a folder as a live website. Like a static host: …":      "serve a folder as a live website",
		"also answer directly on the LAN — ON by default":              "also answer directly on the LAN",
		"watch a shared folder; announce new files":                    "watch a shared folder",
		"re-encode video to a clean, streamable MP4":                   "re-encode video to a clean, streamable MP4",
		"": "",
	} {
		if got := gist(in); got != want {
			t.Errorf("gist(%q) = %q, want %q", in, got, want)
		}
	}
	for _, o := range catalogOptions() {
		n := utf8.RuneCountInString(o.short)
		switch {
		case n < 8 || !strings.HasPrefix(o.desc, o.short):
			t.Errorf("%s: %q doesn't say what it does — start its --help row with that", o.label(), o.short)
		case n > 42:
			t.Errorf("%s: %q is %d characters, and 42 fit beside a flag — put the particulars after a \". \", \": \" or \" (\" in its --help row",
				o.label(), o.short, n)
		case strings.HasSuffix(o.short, "e.g") || strings.HasSuffix(o.short, "i.e"):
			t.Errorf("%s: %q stops mid-sentence", o.label(), o.short)
		}
	}
}

func TestBuilderComposesTheCommand(t *testing.T) {
	site := t.TempDir()
	os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>x</h1>"), 0o644)
	file := filepath.Join(t.TempDir(), "report.pdf")
	os.WriteFile(file, []byte("%PDF"), 0o644)

	// prefilled from the command line; a website folder means `tshare host`
	w := newBuilder([]string{"--webwiz", "-p", "hunter2", "--root", site})
	if !w.host {
		t.Fatal("a website folder should default to website mode")
	}
	got := strings.Join(w.argv(), " ")
	if want := "host " + site + " --password hunter2 --root"; got != want {
		t.Errorf("argv = %q, want %q", got, want)
	}
	if line := w.commandLine(true); strings.Contains(line, "hunter2") || !strings.Contains(line, "••••••") {
		t.Errorf("preview leaks the password: %q", line)
	}
	if line := w.commandLine(false); !strings.Contains(line, "hunter2") {
		t.Errorf("the printed command must work: %q", line)
	}
	if got := strings.Join(newBuilder([]string{site, "-w", "-p", "x"}).argv(), " "); got != "host "+site+" --password x" {
		t.Errorf("-w should open the wizard, not be an option in it: %q", got)
	}

	// a file is a plain share; an option that's ON by default emits =false
	w = newBuilder([]string{file})
	if w.host {
		t.Error("a file is not website mode")
	}
	for _, o := range w.opts {
		if o.primary == "copy" {
			if !o.on {
				t.Fatal("--copy is on by default, so it starts ticked")
			}
			o.on = false
		}
	}
	if got := strings.Join(w.argv(), " "); got != "--copy=false "+file {
		t.Errorf("argv = %q", got)
	}
}

// Every front end asks one list which shares need no path. A flag missing from
// it can be ticked but never started ("set a target first").
func TestSharesThatNeedNoTarget(t *testing.T) {
	for _, name := range noTargetFlags {
		b := newBuilder(nil)
		if b.find(name) == nil {
			t.Fatalf("--%s is listed as needing no target but isn't an option", name)
		}
		if b.needsNoTarget() {
			t.Fatal("nothing ticked: a target is needed")
		}
		var on any = true
		if !b.find(name).isBool { // --k-trust: a trust link, good for a limit
			on = "1x"
		}
		if err := b.set(name, on); err != nil {
			t.Fatalf("--%s: %v", name, err)
		}
		if !b.needsNoTarget() {
			t.Errorf("--%s ticked should need no target", name)
		}
	}
	for _, args := range [][]string{{"-u"}, {"-i"}, {"--ollama"}, {"-p", "x", "--hub"}, {"--room=standup"}, {"--k-trust", "1x"}, {"--k-trust"}} {
		if !argsNeedNoTarget(args) {
			t.Errorf("%v should need no target", args)
		}
	}
	for _, args := range [][]string{nil, {"-p", "x"}, {"--ollama-models", "small"}, {"-e", "1d", "--persist"}, {"--k-lock"}, {"--r-trust", "1x"}} {
		if argsNeedNoTarget(args) {
			t.Errorf("%v still needs a target", args)
		}
	}
}

// --k-trust and --r-trust take a limit that may be left out. The flag package
// has no optional values, so the default is written in before it parses.
func TestOptionalTrustLimits(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"--k-trust", "--k-trust=1x,10m"},
		{"-k-trust", "--k-trust=1x,10m"},
		{"--r-trust", "--r-trust=1x,10m"},
		{"--k-trust 5x", "--k-trust 5x"},
		{"--k-trust 1d,5x album", "--k-trust 1d,5x album"},
		{"--k-trust=5x album", "--k-trust=5x album"},
		{"--k-trust album", "--k-trust=1x,10m album"},     // a path is no limit
		{"--k-trust --no-qr", "--k-trust=1x,10m --no-qr"}, // nor is the next flag
		{"-l --k-trust --k-name al", "-l --k-trust=1x,10m --k-name al"},
		{"album --r-trust", "album --r-trust=1x,10m"},
		{"run -- app --k-trust", "run -- app --k-trust"}, // after --, it is the app's own
		{"k-trust --k-lock x", "k-trust --k-lock x"},     // a file called k-trust
		{"", ""},
	} {
		if got := strings.Join(optionalLimits(strings.Fields(c.in)), " "); got != c.want {
			t.Errorf("optionalLimits(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// and the wizard reads a typed command the same way
	b := newBuilder([]string{"--k-trust"})
	if o := b.find("k-trust"); o == nil || !o.on || o.value != "1x,10m" || !b.needsNoTarget() {
		t.Errorf("--k-trust alone should tick it with its default limit, and need no target: %+v", o)
	}
	if o := newBuilder([]string{"--k-trust", "/tmp"}).find("k-trust"); !o.on || o.value != "1x,10m" {
		t.Errorf("--k-trust <path>: the path is the target, not the limit: %+v", o)
	}
}

// A command says what type of share it is: by a flag, by `run` or `host`, or
// by what its target is. Every front end reads that off the one builder.
func TestBuilderTypesOfShare(t *testing.T) {
	site := t.TempDir()
	os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>x</h1>"), 0o644)
	plain := t.TempDir()
	for args, want := range map[string]string{
		"": "files", "report.pdf": "files", plain: "files",
		site: "site", "host " + site: "site", "--site " + plain: "site",
		"-s http://example.com:8080": "server", "http://localhost:3000": "server",
		"https://youtu.be/abc": "download", "run -- npm start": "app", "run npm start": "app",
		"-u": "inbox", "--hub": "hub", "--room": "room", "--call": "call", "--ollama": "ollama",
		"-i": "blackhole", "-g " + site: "game", "--kuma": "kuma", "--dashboard": "dashboard",
	} {
		if got := newBuilder(strings.Fields(args)).kind().id; got != want {
			t.Errorf("tshare %s is a %s, want a %s", args, got, want)
		}
	}
	for _, typ := range shareTypes {
		if typ.flag != "" && newBuilder(nil).find(typ.flag) == nil {
			t.Errorf("the %s type is made by --%s, which isn't an option", typ.id, typ.flag)
		}
	}

	// an app: `tshare run [flags] -- <cmd…>`, read and written back the same
	b, err := parseBuilder(strings.Fields("run --tailnet -p pw -- node app.js -x 1"))
	if err != nil || b.app != "node app.js -x 1" || !b.needsNoTarget() {
		t.Fatalf("run: %v, app %q", err, b.app)
	}
	if got := strings.Join(b.argv(), " "); got != "run --password pw --tailnet -- node app.js -x 1" {
		t.Errorf("argv = %q", got)
	}
	// only tshare's own password is masked: after --, a -p is the app's
	b = newBuilder([]string{"run", "-p", "ours", "--", "srv", "-p", "theirs"})
	if line := b.commandLine(true); strings.Contains(line, "ours") || !strings.Contains(line, "-- srv -p theirs") {
		t.Errorf("the preview should mask tshare's password and leave the app's words alone: %q", line)
	}
	if _, err := parseBuilder([]string{"run"}); err == nil {
		t.Error("run with no command should be an error when it's typed")
	}

	// picking a type clears the flags that say another; a folder goes along
	// from files to a website, and nowhere else
	b = newBuilder([]string{"--call", "-p", "x"})
	b.setKind("inbox")
	if got := strings.Join(b.argv(), " "); got != "--password x --upload" {
		t.Errorf("inbox after call: %q", got)
	}
	b = newBuilder(nil)
	b.setKind("files")
	b.aim(site)
	if b.host || strings.Join(b.argv(), " ") != site {
		t.Errorf("files, asked for by name, stay files even of a website's folder: %v", b.argv())
	}
	if b.setKind("site"); !b.host || strings.Join(b.argv(), " ") != "host "+site {
		t.Errorf("the same folder as a website: %v", b.argv())
	}
	if b.aim(plain); b.host || strings.Join(b.argv(), " ") != "--site "+plain {
		t.Errorf("a folder that is no app is served with --site: %v", b.argv())
	}
	if b.setKind("room"); b.target != "" || strings.Join(b.argv(), " ") != "--room" {
		t.Errorf("a room isn't of a folder: %v", b.argv())
	}
	b.setKind("app")
	if b.aim("npm start"); b.kind().id != "app" || strings.Join(b.argv(), " ") != "run -- npm start" {
		t.Errorf("an app is of its command: %v", b.argv())
	}
}
