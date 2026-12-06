//go:build unix && !notui

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// typed is text as the keys that type it.
func typed(s string) []string { return strings.Split(s, "") }

// stepsRig is a TUI at a step, with a file, a website folder and a plain one.
func stepsRig(t *testing.T, step int, args ...string) (r *rig, file, site, plain string) {
	t.Helper()
	dir := t.TempDir()
	file, site, plain = filepath.Join(dir, "report.pdf"), filepath.Join(dir, "blog"), filepath.Join(dir, "photos")
	os.WriteFile(file, []byte("%PDF-1.4 a report"), 0o644)
	os.Mkdir(site, 0o755)
	os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>blog</h1>"), 0o644)
	os.Mkdir(plain, 0o755)
	os.WriteFile(filepath.Join(plain, "a.jpg"), []byte("jpg"), 0o644)
	r = newRig(t, 24, 80, args...)
	r.step = step
	return r, file, site, plain
}

// tshare -w is three steps, and space is next: the platform, the type of
// share, the options. The bar on top says which one this is and what each
// holds; ⌫ goes back; after the last there is only sharing left.
func TestStepsSpaceIsNext(t *testing.T) {
	r, file, _, _ := stepsRig(t, 1)
	scr := r.frame().all()
	for _, want := range []string{"▶ 1 PLATFORM", "○ 2 TYPE OF SHARE", "○ 3 OPTIONS", "🌍 internet", "files: which?", "none set",
		"Where does the link work, and who gets in?", "space ▸ 2 type of share"} {
		if !strings.Contains(scr, want) {
			t.Errorf("step 1 should show %q:\n%s", want, scr)
		}
	}
	r.key(" ")
	if scr = r.frame().all(); r.step != 2 || !strings.Contains(scr, "✓ 1 PLATFORM") || !strings.Contains(scr, "▶ 2 TYPE OF SHARE") ||
		!strings.Contains(scr, "What is behind the link?") || !strings.Contains(scr, "⚠ files needs a file or folder") {
		t.Fatalf("space should be step 2 (step %d):\n%s", r.step, scr)
	}
	// files can't do without a file: space asks for it, and goes on once it has one
	r.key(" ")
	if r.step != 2 || r.mode != "edit" || r.editID != "target" || !strings.Contains(r.frame().line(24), "files — a file or folder:") {
		t.Fatalf("space on a type with nothing to share should ask for it: step %d, mode %q, %q", r.step, r.mode, r.frame().line(24))
	}
	r.keys(typed(file)...)
	r.key("\r")
	if scr = r.frame().all(); r.step != 3 || r.target != file || !strings.Contains(scr, "▶ 3 OPTIONS") ||
		!strings.Contains(scr, "📄 report.pdf") || !strings.Contains(scr, "Anything else?") {
		t.Fatalf("given the file, it should be step 3 (step %d, target %q):\n%s", r.step, r.target, scr)
	}
	if r.key(" "); r.step != 3 || !strings.Contains(r.status, "the last step") || !strings.Contains(r.status, "⏎ shares it") {
		t.Errorf("space after the last step should say what is left: step %d, %q", r.step, r.status)
	}
	if len(r.launched) != 0 {
		t.Error("space never shares: that is ⏎")
	}
	if r.key("\x7f"); r.step != 2 {
		t.Errorf("⌫ should go back to step 2, not %d", r.step)
	}
	if r.keys("\x7f", "\x7f"); r.step != 1 || !strings.Contains(r.status, "first step") {
		t.Errorf("⌫ on the first step stays there: step %d, %q", r.step, r.status)
	}
	// arrows scroll, as everywhere: they don't walk the steps
	if r.keys("\x1b[C", "\x1b[D"); r.step != 1 || !strings.Contains(r.status, "space is the next step") {
		t.Errorf("an arrow should say how the steps are walked: step %d, %q", r.step, r.status)
	}

	// the question is asked once: esc, and space again goes on without an answer
	r, _, _, _ = stepsRig(t, 2)
	if r.keys(" ", "\x1b"); r.step != 2 || r.mode != "" || !strings.Contains(r.status, "space again goes on") {
		t.Fatalf("esc at the question: step %d, mode %q, %q", r.step, r.mode, r.status)
	}
	if r.key(" "); r.step != 3 || r.mode != "" {
		t.Errorf("space again should go on without it: step %d, mode %q", r.step, r.mode)
	}
	if r.key(" "); !strings.Contains(r.status, "files needs a file or folder") {
		t.Errorf("the last step should say what is still missing: %q", r.status)
	}
	// and a type that is of nothing isn't asked for anything
	r, _, _, _ = stepsRig(t, 2)
	if r.keys("9", " "); r.step != 3 || r.mode != "" {
		t.Errorf("a call needs nothing: space should go on: step %d, mode %q", r.step, r.mode)
	}
}

// Step 1, the platform: how far the link reaches is one of three, and the
// LAN, the mesh and the passkeys go with any of them. Every row has a digit.
func TestStepsPlatform(t *testing.T) {
	r, _, _, _ := stepsRig(t, 1)
	r.h, r.w = 30, 100
	on := func(names ...string) string { // the platform flags that are set
		var got []string
		for _, n := range []string{"tailnet", "local", "lan", "r-send", "r-notify", "r-trust", "k-lock", "k-only", "k-trust"} {
			if o := r.opt(n); o.on != o.defOn {
				got = append(got, strings.TrimSpace(n+" "+o.value))
			}
		}
		return strings.Join(got, ", ")
	}
	for _, c := range []struct{ keys, want string }{
		{"2", "tailnet"}, {"3", "local"}, {"2", "tailnet"}, {"1", ""}, // one of three
		{"4", "lan"}, {"4", ""}, // the LAN beside it: on unless it's turned off
		{"8", "k-lock"}, {"0", "k-lock, k-trust 1x,10m"}, {"0", "k-lock, k-trust 5x,1d"},
		{"8", "k-trust 5x,1d"}, // a digit after a stepped value is the next row, not a value typed
		{"7", "r-trust 1x,10m, k-trust 5x,1d"}, {"77", "k-trust 5x,1d"},
		{"5alice\r", "r-send alice, k-trust 5x,1d"}, {"6bob\r", "r-send alice, r-notify bob, k-trust 5x,1d"},
		{"9alice,bob\r", "r-send alice, r-notify bob, k-only alice,bob, k-trust 5x,1d"},
	} {
		r.keys(typed(c.keys)...)
		if got := on(); got != c.want || r.mode != "" {
			t.Fatalf("after %q the platform is %q (mode %q), want %q", c.keys, got, r.mode, c.want)
		}
	}
	// the picture under the rows: a line for each way in
	scr := r.frame().all()
	for _, want := range []string{" 1 (•) internet", " 5 [✓] send the link", "alice · send the link over Reticulum", "you ━┳━", "internet ━", "anyone with the link",
		"this network ━", "the link goes to alice", "its alerts go to bob", "only alice,bob get in", "becomes a trusted device (5x,1d)"} {
		if !strings.Contains(scr, want) {
			t.Errorf("step 1 should show %q:\n%s", want, scr)
		}
	}
	// LAN only is the LAN: the row beside it has nothing to add
	if r.keys("3", "4"); !r.opt("local").on || !r.opt("lan").on || !strings.Contains(r.status, "LAN only is the LAN already") {
		t.Errorf("LAN as well, on LAN only: %q", r.status)
	}
	if scr = r.frame().all(); !strings.Contains(scr, "you ━┳━ 🏠 this network") || strings.Contains(scr, "🌍 internet ━") {
		t.Errorf("LAN only should leave the internet out of the picture:\n%s", scr)
	}
	// a letter is its flag in every step, and a click is the row's key
	if r.key("t"); !r.opt("tailnet").on || !strings.Contains(r.frame().all(), " 2 (•) tailnet") {
		t.Error("t is -t in step 1 too, and its row shows it")
	}
	if r.click("p:internet"); r.opt("tailnet").on || r.opt("local").on {
		t.Error("a click on internet should put the link back on the internet")
	}
	if r.key("p"); r.mode != "edit" || r.editID != "password" {
		t.Errorf("p is -p in step 1 too: mode %q, editing %q", r.mode, r.editID)
	}
	// the keys of the shares screen stay there
	r.key("\x1b")
	if r.key("D"); !strings.Contains(r.status, "shares screen") || r.busy != "" {
		t.Errorf("D belongs to the shares screen: %q", r.status)
	}
}

// Step 2, the type of share: one of them, by its digit — and whatever it is
// of (a path, a URL, a command, a name) is asked for when it can't do without.
func TestStepsTypeOfShare(t *testing.T) {
	_, file, site, plain := stepsRig(t, 2)
	for _, c := range []struct{ keys, kind, want string }{
		{"1" + file + "\r", "files", file},
		{"1" + plain + "\r", "files", plain},
		{"2" + site + "\r", "site", "host " + site},     // a folder that is a site: hosted as what it is
		{"2" + plain + "\r", "site", "--site " + plain}, // any other folder: served as one
		{"3localhost:8000\r", "server", "--server http://localhost:8000"},
		{"4npm start\r", "app", "run -- npm start"},
		{"5https://example.com/talk.mp4\r", "download", "https://example.com/talk.mp4"},
		{"6", "inbox", "--upload"},
		{"66" + plain + "\r", "inbox", "--upload " + plain}, // its digit again: the folder it fills
		{"7", "hub", "--hub"},
		{"8", "room", "--room"},
		{"88standup\r", "room", "--room standup"},
		{"9", "call", "--call"},
		{"0", "ollama", "--ollama"},
		{"i", "blackhole", "--blackhole"}, // the rarer types have no digit: the key of their flag
		{"g", "game", "--gamelink"},
		{"-da", "dashboard", "--dashboard"},
		{"69", "call", "--call"}, // one at a time: the last one picked
	} {
		r, _, _, _ := stepsRig(t, 2)
		r.keys(typed(c.keys)...)
		if got := strings.Join(r.argv(), " "); r.kind().id != c.kind || got != c.want || r.mode != "" || r.step != 2 {
			t.Errorf("after %q: a %s, `tshare %s` (mode %q, step %d) — want a %s, `tshare %s`", c.keys, r.kind().id, got, r.mode, r.step, c.kind, c.want)
		}
	}
	// the screen: the type that is picked, what it is of, and what that turned out to be
	r, _, _, _ := stepsRig(t, 2)
	r.keys(typed("2" + site + "\r")...)
	scr := r.frame().all()
	for _, want := range []string{" 1 ( ) files", " 2 (•) website", "🌐 blog", "a folder · 1 thing in it · static", "2 changes it", "$ tshare host "} {
		if !strings.Contains(scr, want) {
			t.Errorf("step 2 should show %q:\n%s", want, scr)
		}
	}
	// a folder stays when it turns from a site into files; it isn't a call's
	if r.key("1"); r.kind().id != "files" || r.target != site || r.mode != "" || strings.Join(r.argv(), " ") != site {
		t.Errorf("files, of the same folder: a %s of %q (mode %q): %v", r.kind().id, r.target, r.mode, r.argv())
	}
	if r.key("9"); r.subject() != "" || strings.Join(r.argv(), " ") != "--call" {
		t.Errorf("a call is of nothing: %v", r.argv())
	}
	// a type that can't do without is asked for it at once; ⏎ on nothing leaves it missing
	if r.key("4"); r.mode != "edit" || !strings.Contains(r.frame().line(24), "app — the command, like npm start:") {
		t.Fatalf("an app should ask for its command: mode %q, %q", r.mode, r.frame().line(24))
	}
	r.key("\r")
	if scr = r.frame().all(); r.kind().id != "app" || !strings.Contains(scr, "⚠ app needs the command") || !strings.Contains(scr, "app: which?") {
		t.Errorf("an app with no command yet:\n%s", scr)
	}
	if r.key("\r"); len(r.launched) != 0 || r.mode != "edit" || !strings.Contains(r.status, "app needs the command, like npm start first") {
		t.Errorf("⏎ can't share an app with no command: it asks: mode %q, %q", r.mode, r.status)
	}
	// a file dropped on the window is a share of that file, whatever was picked
	r.key("\x1b")
	r.keys("\x1b[200~", file, "\x1b[201~")
	if r.kind().id != "files" || r.target != file {
		t.Errorf("a dropped file: a %s of %q", r.kind().id, r.target)
	}
	// what isn't there is said, not shared in silence
	r.keys(typed("1")...)
	r.keys("\x15")
	r.keys(typed("/no/such/file\r")...)
	if scr = r.frame().all(); !strings.Contains(scr, "⚠") || !strings.Contains(scr, "nothing is there by that name") {
		t.Errorf("a path that isn't there:\n%s", scr)
	}
}

// The three add up to any command: here an app, on the tailnet, behind a
// password. ⏎ shares it from the last step, and shows it among the shares.
func TestStepsBuildAnyCommand(t *testing.T) {
	r, _, _, _ := stepsRig(t, 1)
	r.keys(typed("2 4npm start\r phunter2\r")...)
	if r.step != 3 || r.mode != "" {
		t.Fatalf("platform, type, options: step %d, mode %q", r.step, r.mode)
	}
	scr := r.frame().all()
	for _, want := range []string{"✓ 1 PLATFORM", "✓ 2 TYPE OF SHARE", "▶ 3 OPTIONS", "🔒 tailnet", "🚀 npm start", "-p ••••••",
		" $ tshare run --password •••••• --tailnet -- npm start", "[⏎ Share] [! run here] [C copy cmd]"} {
		if !strings.Contains(scr, want) {
			t.Errorf("the last step should show %q:\n%s", want, scr)
		}
	}
	if strings.Contains(scr, "hunter2") {
		t.Error("the password is on the screen")
	}
	r.key("\r")
	if got := strings.Join(r.started(), " "); got != "run --password hunter2 --tailnet -- npm start" {
		t.Errorf("⏎ started `tshare %s`", got)
	}
	if scr = r.frame().all(); r.step != 0 || !strings.Contains(scr, "SHARES") || !strings.Contains(r.status, "sharing new") {
		t.Errorf("once it is shared the steps are done: step %d, %q\n%s", r.step, r.status, scr)
	}
	// the command line is the same thing: typed or pasted, the steps follow it
	r.key("w")
	r.key("$")
	if r.editBuf != "tshare run --password •••••• --tailnet -- npm start" {
		t.Fatalf("$ should hold the command: %q", r.editBuf)
	}
	r.keys("\x15")
	r.keys(typed("tshare run --once -- python3 -m http.server 8000\r")...)
	if r.kind().id != "app" || r.app != "python3 -m http.server 8000" || !r.opt("once").on || r.opt("tailnet").on {
		t.Errorf("a typed command should set the steps: a %s of %q: %v (%s)", r.kind().id, r.app, r.argv(), r.status)
	}
	// trust alone is a share of nothing: no type is asked for
	r, _, _, _ = stepsRig(t, 1)
	r.keys("0", " ", " ")
	if scr = r.frame().all(); r.step != 3 || r.mode != "" || !strings.Contains(scr, "🔑 trust link only") {
		t.Fatalf("--k-trust on its own needs no type: step %d, mode %q\n%s", r.step, r.mode, scr)
	}
	r.key("\r")
	if got := strings.Join(r.started(), " "); got != "--k-trust 1x,10m" {
		t.Errorf("⏎ started `tshare %s`", got)
	}
}

// Step 3 is every flag that isn't a row of step 1 or 2 — and a filter looks
// through all of them, so none is out of reach there.
func TestStepsOptionsAreTheRest(t *testing.T) {
	r, _, _, _ := stepsRig(t, 3)
	r.h = 200
	r.frame()
	for _, name := range []string{"tailnet", "local", "lan", "r-send", "k-trust", "upload", "site", "server", "ollama", "dashboard"} {
		if r.index("o:"+name) >= 0 {
			t.Errorf("--%s is a row of step 1 or 2: step 3 shouldn't list it again", name)
		}
	}
	for _, name := range []string{"password", "expires", "persist", "no-lan", "k-name", "s-name", "ollama-models", "root"} {
		if r.index("o:"+name) < 0 {
			t.Errorf("--%s should be listed in step 3", name)
		}
	}
	if title := r.frame().line(3); !strings.Contains(title, "Anything else?") || !strings.Contains(title, "more flags") || !strings.Contains(title, "/ filter") {
		t.Errorf("step 3's title: %q", title)
	}
	r.keys(typed("/tailnet\r")...)
	if r.frame(); r.index("o:tailnet") < 0 {
		t.Error("a filter should find a flag of another step too")
	}
	// every row of steps 1 and 2 that is a flag is a real one
	for _, f := range platformFlags {
		if r.find(f.flag) == nil {
			t.Errorf("step 1 has a row for --%s, which isn't an option", f.flag)
		}
	}
	if rows := r.platformRows(); len(rows) != 10 || rows[9].key != "0" {
		t.Errorf("step 1 should have ten rows, a digit each: %d", len(rows))
	}
	if rows := r.kindRows(); len(rows) != len(shareTypes) || rows[9].key != "0" || rows[10].key != "i" {
		t.Errorf("step 2 should list every type of share, ten of them by digit: %d rows", len(rows))
	}
}
