//go:build unix

package main

import (
	"flag"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// recs are shares as `tshare ls` reads them, all alive (this process's pid).
func testRecs(pairs ...string) []stateRec {
	var out []stateRec
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, stateRec{ID: pairs[i], Title: pairs[i+1], Mode: "file", PID: os.Getpid(), Created: time.Now()})
	}
	return out
}

func ids(recs []stateRec) string {
	var s []string
	for _, r := range recs {
		s = append(s, r.ID)
	}
	return strings.Join(s, ",")
}

// A share is named by its id, by what it shares, or by the start of either.
// The whole of an id or a name beats the start of another, and the start of
// several is all of them: the caller then asks which.
func TestSharesAreNamedByIdOrByWhatTheyShare(t *testing.T) {
	recs := testRecs("aB3xYz", "report.pdf", "a9Kq1m", "Photos", "Zk81Lp", "a.txt", "Qq7TtR", "Report.pdf", "phx001", "demo")
	for arg, want := range map[string]string{
		"aB3xYz":     "aB3xYz",        // an id
		"aB":         "aB3xYz",        // the start of one
		"photos":     "a9Kq1m",        // a name, in any case
		"a.txt":      "Zk81Lp",        // a name in full, though two ids start with "a"
		"report.pdf": "aB3xYz,Qq7TtR", // two shares of that name
		"a":          "aB3xYz,a9Kq1m,Zk81Lp",
		"ph":         "a9Kq1m,phx001", // the start of a name and the start of an id
		"demo":       "phx001",
		"AB3":        "", // ids are as written
		"zzz":        "",
		"":           "",
		"hotos":      "", // the start, not the middle
	} {
		if got := ids(matchShares(recs, arg)); got != want {
			t.Errorf("matchShares(%q) = %q, want %q", arg, got, want)
		}
	}
	// an id is that share, even when another share is called the same
	if got := ids(matchShares(testRecs("aB3xYz", "report.pdf", "Zk81Lp", "aB3xYz"), "aB3xYz")); got != "aB3xYz" {
		t.Errorf("a whole id names one share, got %q", got)
	}
	if _, err := oneShare(recs, "a"); err == nil || !strings.Contains(err.Error(), "any of 3 shares") ||
		!strings.Contains(err.Error(), "Photos") || strings.Contains(err.Error(), "demo") {
		t.Errorf("a name that fits several must list them, and only them: %v", err)
	}
	if _, err := oneShare(recs, "zzz"); err == nil || !strings.Contains(err.Error(), `no share is called "zzz"`) || !strings.Contains(err.Error(), "demo") {
		t.Errorf("a name that fits none must say so and show what there is: %v", err)
	}
	if _, err := oneShare(nil, "zzz"); err == nil || !strings.Contains(err.Error(), "none is running") {
		t.Errorf("with nothing running: %v", err)
	}
	if r, err := oneShare(recs, "demo"); err != nil || r.ID != "phx001" {
		t.Errorf("oneShare(demo) = %v, %v", r.ID, err)
	}
}

// The share a command is about needn't be named when one is running, and an
// argument that names no share can be the first of the rest (`extend 2d`).
func TestTheShareNeedsNoNameWhenOneIsRunning(t *testing.T) {
	isTime := func(a string) bool { d, err := parseDuration(a); return err == nil && d > 0 }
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

	put()
	if _, _, err := theShare(nil, nil); err == nil || !strings.Contains(err.Error(), "no share is running") {
		t.Errorf("nothing running: %v", err)
	}

	one := testRecs("aB3xYz", "report.pdf")
	put(one...)
	if r, rest, err := theShare([]string{"-e", "2d"}, nil); err != nil || r.ID != "aB3xYz" || strings.Join(rest, " ") != "-e 2d" {
		t.Errorf("set -e 2d with one share: %v %v %v", r.ID, rest, err)
	}
	if r, rest, err := theShare([]string{"2d"}, isTime); err != nil || r.ID != "aB3xYz" || len(rest) != 1 || rest[0] != "2d" {
		t.Errorf("extend 2d with one share: %v %v %v", r.ID, rest, err)
	}
	if r, rest, err := theShare([]string{"report.pdf", "2d"}, isTime); err != nil || r.ID != "aB3xYz" || len(rest) != 1 {
		t.Errorf("extend report.pdf 2d: %v %v %v", r.ID, rest, err)
	}
	if _, _, err := theShare([]string{"nope", "-e", "2d"}, nil); err == nil || !strings.Contains(err.Error(), `no share is called "nope"`) {
		t.Errorf("a name that fits nothing is an error, not the only share: %v", err)
	}
	if r, _, err := theShare(nil, nil); err != nil || r.ID != "aB3xYz" {
		t.Errorf("info with one share: %v %v", r.ID, err)
	}

	two := testRecs("aB3xYz", "report.pdf", "2dXy12", "Photos")
	put(two...)
	if _, _, err := theShare([]string{"-e", "2d"}, nil); err == nil || !strings.Contains(err.Error(), "2 shares are running") || !strings.Contains(err.Error(), "Photos") {
		t.Errorf("two shares and no name: %v", err)
	}
	if r, rest, err := theShare([]string{"2d"}, isTime); err != nil || r.ID != "2dXy12" || len(rest) != 0 {
		t.Errorf("a share comes before a time: %v %v %v", r.ID, rest, err) // `extend 2d` where an id starts with 2d
	}
	dead := two[1]
	dead.PID = 0 // not running: not what a command means
	put(two[0], dead)
	if r, _, err := theShare(nil, nil); err != nil || r.ID != "aB3xYz" {
		t.Errorf("a dead share isn't one of the running ones: %v %v", r.ID, err)
	}
}

func TestChangeWords(t *testing.T) {
	for in, want := range map[string]string{
		"-p secret":             "password=secret",
		"--password=s3 -e 2d":   "expires=2d&password=s3",
		"--no-password":         "password=",
		"-e never -n 5":         "expires=never&max=5",
		"--expires 1w --max 0":  "expires=1w&max=0",
		"-x":                    "extend=double",
		"-x 2d":                 "extend=2d",
		"--extend=3h -p -dash-": "extend=3h&password=-dash-",
		"-x -n 3":               "extend=double&max=3",
		"":                      "",
	} {
		form, err := parseChanges(strings.Fields(in), false)
		if err != nil || form.Encode() != want {
			t.Errorf("parseChanges(%q) = %q, %v; want %q", in, form.Encode(), err, want)
		}
	}
	for _, bad := range []string{"-p", "-e", "-n", "--once", "report.pdf", "-e 2d -x", "x 2d", "extend"} {
		if form, err := parseChanges(strings.Fields(bad), false); err == nil {
			t.Errorf("parseChanges(%q) = %q, want an error", bad, form.Encode())
		}
	}
	// at the share itself, x and extend need no dash; nothing else is a bare word
	for in, want := range map[string]string{"x": "extend=double", "extend 2d": "extend=2d", "-x 1h": "extend=1h"} {
		if form, err := parseChanges(strings.Fields(in), true); err != nil || form.Encode() != want {
			t.Errorf("typed %q = %q, %v; want %q", in, form.Encode(), err, want)
		}
	}
	if _, err := parseChanges([]string{"password", "x"}, true); err == nil {
		t.Error("a bare word that is no change must be refused")
	}
}

// Changes are made all together or not at all, and say what they did.
func TestApplyChangesIsAllOrNothing(t *testing.T) {
	c := defaultConfig()
	c.Quiet = true
	s := &share{cfg: c, shutdown: make(chan string, 1), password: "old"}
	s.expiresAt = time.Now().Add(time.Hour)
	s.maxDL.Store(7)

	for _, bad := range []url.Values{
		{"password": {"new"}, "expires": {"soon"}},
		{"password": {"new"}, "max": {"-1"}},
		{"password": {"new"}, "max": {"many"}},
		{"password": {"new"}, "extend": {"-2d"}},
	} {
		if changed, err := s.applyChanges(bad); err == nil {
			t.Errorf("%v: changed %v, want an error", bad, changed)
		}
		if s.getPassword() != "old" || s.maxDL.Load() != 7 {
			t.Fatalf("%v: half of it was applied (password %q, max %d)", bad, s.getPassword(), s.maxDL.Load())
		}
	}

	changed, err := s.applyChanges(url.Values{"password": {""}, "max": {"3"}, "extend": {"double"}})
	if err != nil || len(changed) != 3 {
		t.Fatalf("applyChanges: %v %v", changed, err)
	}
	if s.getPassword() != "" || s.maxDL.Load() != 3 {
		t.Errorf("password %q, max %d", s.getPassword(), s.maxDL.Load())
	}
	if left := time.Until(s.getExpires()); left < 119*time.Minute || left > 121*time.Minute {
		t.Errorf("-x doubles what's left: %v", left)
	}
	if got := strings.Join(changed, "; "); !strings.Contains(got, "password cleared") || !strings.Contains(got, "stops after 3 downloads") {
		t.Errorf("what it says: %q", got)
	}
	if changed, _ := s.applyChanges(url.Values{"expires": {"never"}, "max": {"0"}}); strings.Join(changed, "; ") != "never expires; no download limit" {
		t.Errorf("what it says: %q", changed)
	}
	if !s.getExpires().IsZero() {
		t.Error("-e never")
	}
}

// The -b child must always see its daemon markers as tshare flags. When they
// were appended to argv they landed inside `run … -- cmd`, the child never knew
// it was the daemon, and re-daemonized itself in an unbounded chain.
func TestInsertArgsKeepsDaemonMarkersOutOfRunCommand(t *testing.T) {
	for _, argv := range [][]string{
		{"run", "-b", "--port", "8766", "--", "python3", "-m", "http.server", "8766"},
		{"run", "-b", "python3", "-m", "http.server"},
		{"run", "-b", "--", "node", "app.js", "--name", "demo", "--tmux"},
	} {
		got := insertArgs(argv, "--__daemon", "--__id", "abc123")
		if got[0] != "run" {
			t.Fatalf("%v: subcommand moved: %v", argv, got)
		}
		flags, cmd := splitRunArgs(got[1:])
		for _, a := range cmd {
			if strings.HasPrefix(a, "--__") || a == "abc123" {
				t.Errorf("%v: daemon marker leaked into the command: %v", argv, cmd)
			}
		}
		c := defaultConfig()
		if err := parseArgs(flags, c); err != nil {
			t.Fatalf("%v: parse: %v", argv, err)
		}
		if !c.daemonChild || c.daemonID != "abc123" {
			t.Errorf("%v: child wouldn't know it's the daemon (child=%v id=%q)", argv, c.daemonChild, c.daemonID)
		}
	}
}

func TestInsertArgsBareShare(t *testing.T) {
	got := insertArgs([]string{"-b", "report.pdf"}, "--__daemon", "--__id", "x")
	want := []string{"--__daemon", "--__id", "x", "-b", "report.pdf"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A resumed share is recognised by its name however the flag was spelled —
// and -n is --max-downloads, never a name.
func TestPersistName(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--s-name", "blog", "x"}, "blog"},
		{[]string{"--s-name=blog", "x"}, "blog"},
		{[]string{"-s-name", "blog"}, "blog"},
		{[]string{"--name", "old", "x"}, "old"},
		{[]string{"--name=old"}, "old"},
		{[]string{"-n", "5", "x"}, ""},
		{[]string{"name", "x"}, ""},
		{[]string{"--k-name", "alice", "x"}, ""},
		{nil, ""},
	} {
		if got := persistName(c.args); got != c.want {
			t.Errorf("persistName(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

// The arg splitter for `tshare run -- cmd` has to know every flag tshare owns
// and which ones consume the next token. Hand-written copies of that list drifted
// (20 value-taking flags were missing, and the --__daemon markers had to be
// appended by hand), so the sets are derived from registerFlags. This pins that.
func TestTshareFlagsMatchRegisterFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerFlags(fs, defaultConfig())

	n := 0
	fs.VisitAll(func(f *flag.Flag) {
		n++
		if !isTshareFlag("--" + f.Name) {
			t.Errorf("--%s is a real flag but the run splitter doesn't know it", f.Name)
		}
		b, isBool := f.Value.(interface{ IsBoolFlag() bool })
		wantValue := !(isBool && b.IsBoolFlag())
		if got := runValueFlag("--" + f.Name); got != wantValue {
			t.Errorf("runValueFlag(--%s) = %v, want %v", f.Name, got, wantValue)
		}
		if strings.HasPrefix(f.Name, "__") && !tshareInternalFlag("--"+f.Name) {
			t.Errorf("--%s is internal but wasn't detected as such", f.Name)
		}
	})
	if n < 50 {
		t.Fatalf("only %d flags introspected — registerFlags wiring looks broken", n)
	}
}

func TestFlagClassification(t *testing.T) {
	for _, tc := range []struct {
		tok        string
		known, val bool
	}{
		{"--name", true, true}, {"--tmux", true, false}, {"-p", true, true},
		{"--persist", true, false}, {"--__id", true, true}, {"--__daemon", true, false},
		{"--turn-user", true, true}, // was missing from the old hand-written table
		{"node", false, false}, {"--not-a-tshare-flag", false, false},
	} {
		if got := isTshareFlag(tc.tok); got != tc.known {
			t.Errorf("isTshareFlag(%q) = %v, want %v", tc.tok, got, tc.known)
		}
		if got := runValueFlag(tc.tok); got != tc.val {
			t.Errorf("runValueFlag(%q) = %v, want %v", tc.tok, got, tc.val)
		}
	}
	if tshareInternalFlag("--name") {
		t.Error("--name must not count as an internal marker")
	}
}

// Each file registers its own subcommands from init(). A lost registration makes
// `tshare run …` fall through to the share engine and try to SHARE the command —
// silent and confusing, so assert the table.
func TestSubcommandsRegistered(t *testing.T) {
	for _, name := range []string{
		"ls", "list", "rm", "stop", "set", "extend", "info", "doctor", "panic",
		"run", "host", "tmux", "room", "kuma", "dash", "dashboard",
		"resume", "decrypt", "template", "version", "help",
	} {
		if commands[name] == nil {
			t.Errorf("subcommand %q is not registered", name)
		}
	}
	if defaultRun == nil {
		t.Error("the default share engine is not registered")
	}
}

// A value flag's value must never become the start of the run command. The old
// hand-written table missed 20 value-taking flags, so `tshare run --turn-user
// bob npm start` treated "bob" as the command.
func TestSplitRunArgsConsumesValueFlags(t *testing.T) {
	for _, argv := range [][]string{
		{"--turn-user", "bob", "python3", "-m", "http.server"},
		{"--mirotalk-port", "7701", "node", "app.js"},
		{"--kuma-dir", "/tmp/k", "npm", "start"},
		{"--token-len", "24", "npm", "start"},
	} {
		flags, cmd := splitRunArgs(argv)
		if len(cmd) == 0 || cmd[0] == argv[1] || strings.HasPrefix(cmd[0], "-") {
			t.Errorf("%v: value leaked into the command: flags=%v cmd=%v", argv, flags, cmd)
		}
	}
}

// A clean shutdown SIGTERMs every process, and the share's own cleanup runs.
// Dropping the resume record there would delete exactly the shares --persist
// exists to bring back, so only a deliberate stop forgets a share.
func TestKeepsResumeRecord(t *testing.T) {
	cases := map[string]bool{
		"terminated":       true,  // SIGTERM — machine going down
		"interrupt":        false, // Ctrl-C
		"expired":          false,
		"stop requested":   false,
		"byte cap reached": false,
		"":                 false,
	}
	for reason, want := range cases {
		if got := keepsResumeRecord(reason); got != want {
			t.Errorf("keepsResumeRecord(%q) = %v, want %v", reason, got, want)
		}
	}
}
