//go:build unix && !notui

package main

// The wizard plan (docs/wizard-plan.md), held to its numbers: the key for an
// option is its flag, and every row of the plan's cost table is a test with
// a fixed key budget.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The totals are pinned on purpose: a new flag that makes others slower to
// reach changes them, and should be a decision, not an accident.
func TestShortcutsAreTheFlags(t *testing.T) {
	r := newRig(t, 30, 110)
	opts := r.visibleOpts("")
	hist := map[int]int{}
	baseline := map[string]bool{}
	for _, o := range r.opts {
		baseline[o.primary] = o.on
	}
	for _, o := range opts {
		sc, ok := r.keyOf[o]
		if !ok || sc.keys == "" {
			t.Fatalf("%s has no shortcut", o.flag())
		}
		hist[sc.cost]++
		if l := o.shortFlag(); l != "" && sc.keys != l {
			t.Errorf("%s's key should be its letter %q, is %q", o.flag(), l, sc.keys)
		}
		// typing the shortcut, in a fresh screen, takes exactly this option
		fresh := newRig(t, 30, 110)
		fo := fresh.find(o.primary)
		before := fo.on
		if sc.keys == "s" || sc.keys == "q" {
			fresh.key(sc.keys) // the first press explains what the key used to do
		}
		fresh.keys(splitKeys(strings.ReplaceAll(sc.keys, "⏎", "\r"))...)
		if fo.on == before && fresh.mode != "edit" {
			t.Errorf("typing %q didn't take %s (status %q)", sc.keys, o.flag(), fresh.status)
		}
		if fresh.mode == "edit" && fresh.editID != o.primary {
			t.Errorf("typing %q opened %s, not %s", sc.keys, fresh.editID, o.primary)
		}
		for _, other := range fresh.opts {
			if other != fo && other.on != baseline[other.primary] {
				t.Errorf("typing %q for %s also changed %s", sc.keys, o.flag(), other.flag())
			}
		}
	}
	want := map[int]int{1: 15, 2: 8, 3: 55, 4: 22, 5: 4, 7: 2} // 100 of 106 in ≤4
	if !reflect.DeepEqual(hist, want) {
		t.Errorf("keystrokes per option = %v, want %v (update docs/wizard-plan.md too)", hist, want)
	}
	fast := 0
	for cost, n := range hist {
		if cost <= 4 {
			fast += n
		}
	}
	t.Logf("%d options, %d in four keys or fewer", len(opts), fast)
}

// r and k are kinds of trust (trust.go): the letter, then the first letter of
// the rest of the flag. k t is --k-trust.
func TestTUITrustKeys(t *testing.T) {
	r := newRig(t, 30, 110)
	for keys, flag := range map[string]string{
		"kt": "k-trust", "kl": "k-lock", "ko": "k-only", "kn": "k-name",
		"rt": "r-trust", "rs": "r-send", "rn": "r-notify",
	} {
		o := r.find(flag)
		if o == nil || r.keyOf[o].keys != keys || r.keyOf[o].cost != 2 {
			t.Fatalf("--%s should be the keys %q: %+v", flag, keys, r.keyOf[o])
		}
	}
	// s is -s (--server), so the secret link's flags are found the usual way
	if k := r.keyOf[r.find("s-name")].keys; k != "-sn" {
		t.Errorf("--s-name is %q, want -sn", k)
	}
	r.frame()
	r.key("k")
	if r.mode != "group" || !strings.Contains(r.status, "t --k-trust") || !strings.Contains(r.status, "l --k-lock") {
		t.Fatalf("k should offer the passkey flags: mode=%q status=%q", r.mode, r.status)
	}
	r.key("t")
	if o := r.find("k-trust"); !o.on || o.value != "1x,10m" || r.mode != "" {
		t.Fatalf("k t should be --k-trust 1x,10m, what it is with no limit: on=%v value=%q mode=%q", o.on, o.value, r.mode)
	}
	r.keys("k", "t") // again: the next common limit
	if o := r.find("k-trust"); o.value != "5x,1d" {
		t.Errorf("k t again should step to 5x,1d, is %q", o.value)
	}
	r.keys("k", "l", "r", "n")
	if !r.find("k-lock").on || r.mode != "edit" || r.editID != "r-notify" {
		t.Errorf("k l ticks --k-lock, r n types --r-notify: lock=%v mode=%q editing %q", r.find("k-lock").on, r.mode, r.editID)
	}
	r.keys(append(splitKeys("alice"), "\r")...)
	if line := r.commandLine(false); !strings.Contains(line, "--k-trust 5x,1d") || !strings.Contains(line, "--k-lock") || !strings.Contains(line, "--r-notify alice") {
		t.Errorf("the command should carry them: %s", line)
	}
	r.keys("k", "x")
	if r.mode != "" || !strings.Contains(r.status, "no --k- flag starts with x") {
		t.Errorf("k x: mode=%q status=%q", r.mode, r.status)
	}
	r.keys("r", "\x1b")
	if r.mode != "" || r.action != "" {
		t.Errorf("esc after r should only cancel it: mode=%q action=%q", r.mode, r.action)
	}
	// a trust link needs no target, so ⏎ starts it; a mesh swap alone runs in this terminal
	fresh := newRig(t, 30, 110)
	fresh.frame()
	fresh.keys("k", "t", "\r")
	if argv := fresh.started(); strings.Join(argv, " ") != "--k-trust 1x,10m" {
		t.Errorf("k t ⏎ should start a trust link: %q", argv)
	}
	swap := newRig(t, 30, 110)
	swap.frame()
	swap.keys("r", "t", "\r")
	if swap.action != "run" || len(swap.launched) != 0 {
		t.Errorf("r t ⏎ should run the swap in this terminal: action=%q launched=%v", swap.action, swap.launched)
	}
}

func TestAbbreviations(t *testing.T) {
	for _, c := range []struct {
		typed, name string
		want        bool
	}{
		{"pe", "persist", true}, {"cb", "copyparty-bin", true}, {"ot", "ollama-max-tokens", true},
		{"omt", "ollama-max-tokens", true}, {"o-t", "ollama-max-tokens", true}, {"t", "ollama-max-tokens", false},
		{"mt", "ollama-max-tokens", false}, {"root", "root", true}, {"roo", "room", true}, {"rooms", "room", false},
		{"nocopy", "no-copy", true}, {"no-copy", "no-copy", true}, {"", "anything", true},
	} {
		if got := abbreviates(c.typed, c.name); got != c.want {
			t.Errorf("abbreviates(%q, %q) = %v", c.typed, c.name, got)
		}
	}
}

// The plan's table: what it costs to share, counting every key after the
// target is set.
func TestTUIKeysCostWhatThePlanSays(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.pdf")
	os.WriteFile(file, []byte("%PDF"), 0o644)
	site := t.TempDir()
	os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>hi</h1>"), 0o644)

	budget := func(t *testing.T, r *rig, keys []string, max int) []string {
		t.Helper()
		if len(keys) > max {
			t.Fatalf("%d keys, the plan says %d", len(keys), max)
		}
		r.frame()
		r.keys(keys...)
		return r.started()
	}
	has := func(t *testing.T, argv []string, want ...string) {
		t.Helper()
		line := " " + strings.Join(argv, " ") + " "
		for _, w := range want {
			if !strings.Contains(line, " "+w+" ") {
				t.Errorf("command %q is missing %q", line, w)
			}
		}
	}

	t.Run("defaults: 1", func(t *testing.T) {
		r := newRig(t, 30, 110, file)
		if argv := budget(t, r, []string{"\r"}, 1); !reflect.DeepEqual(argv, []string{file}) {
			t.Errorf("argv = %v", argv)
		}
	})
	t.Run("a made-up password and a day: 5", func(t *testing.T) {
		r := newRig(t, 30, 110, file)
		argv := budget(t, r, []string{"p", "\r", "e", "e", "\r"}, 5)
		pw := r.find("password").value
		has(t, argv, "--password", pw, "--expires", "1d")
		if len(pw) != 19 || len(r.copied) == 0 || r.copied[len(r.copied)-1] != "https://h.ts.net/new/\npassword: "+pw {
			t.Errorf("the link and the made-up password should be copied together: %q", r.copied)
		}
	})
	t.Run("a new share comes into view, wherever the list was", func(t *testing.T) {
		r := newRig(t, 24, 110, file)
		r.liveFn = func() []stateRec {
			return append(append([]stateRec(nil), testShares...), stateRec{ID: "newone", Mode: "file", URL: "https://h.ts.net/new/"})
		}
		budget(t, r, splitKeys("-noo\r"), 5)
		if _, _, _, ok := r.screenPos("s:newone:0"); !ok {
			t.Errorf("the new share should be on screen (scroll %d)", r.scroll)
		}
	})
	t.Run("website at the root, tailnet only, survives reboots: 10", func(t *testing.T) {
		r := newRig(t, 30, 110, site)
		argv := budget(t, r, splitKeys("-roott-pe\r"), 10)
		has(t, argv, "host", "--root", "--tailnet", "--persist")
	})
	t.Run("Ollama, two models, a 50k-token budget", func(t *testing.T) {
		r := newRig(t, 30, 110)
		// 14 keys, plus the 14 characters of the values themselves
		keys := splitKeys("-ol\r-om\rsmall,big\r-ot50000\r\r")
		argv := budget(t, r, keys, 14+len("small,big")+len("50000"))
		has(t, argv, "--ollama", "--ollama-models", "small,big", "--ollama-max-tokens", "50000")
	})
}

func TestTUIFinder(t *testing.T) {
	r := newRig(t, 30, 110)
	r.frame()
	r.keys("-", "c")
	if r.mode != "find" || r.step == 0 {
		t.Fatalf("- should open the finder over the option list: mode=%q", r.mode)
	}
	r.frame()
	var body []string
	for _, row := range r.body {
		body = append(body, rowText(row))
	}
	if all := strings.Join(body, "\n"); !strings.Contains(all, "--copyparty-bin") || strings.Contains(all, "--persist") {
		t.Errorf("the list should narrow to what the letters fit:\n%s", all)
	}
	r.key("b") // -cb fits only --copyparty-bin: taken at once, its value asked for
	if r.mode != "edit" || r.editID != "copyparty-bin" {
		t.Fatalf("-cb should take --copyparty-bin: mode=%q editing %q", r.mode, r.editID)
	}
	r = newRig(t, 30, 110)
	r.keys("-", "c", "\x1b")
	if r.mode != "" || r.step > 0 {
		t.Error("esc closes the finder, and the list it opened")
	}
	// -i is -i, as on the command line, even though --inline starts with i
	r.keys("-", "i", "\r")
	if !r.opt("blackhole").on || r.opt("inline").on {
		t.Error("-i ⏎ should take -i (--blackhole)")
	}
	// letters that fit nothing are refused, and esc leaves
	r.keys("-", "x", "x")
	if r.mode != "find" || r.editBuf != "" || !strings.Contains(r.status, "nothing fits -x") {
		t.Errorf("-x fits nothing: mode %q buffer %q, status %q", r.mode, r.editBuf, r.status)
	}
	r.key("\x1b")
}

func TestTUIPresets(t *testing.T) {
	r := newRig(t, 30, 110)
	exp := r.opt("expires")
	steps := []string{"1h", "1d", "1w", "30d", "never", ""}
	for _, want := range steps {
		r.key("e")
		if exp.value != want || exp.on != (want != "") {
			t.Fatalf("e should step to %q, got %q (on=%v)", want, exp.value, exp.on)
		}
	}
	// digits right after a preset type a value of your own
	r.keys("e", "2", "h", "\r")
	if exp.value != "2h" || r.mode != "" {
		t.Errorf("e then 2h⏎ = %q (mode %q)", exp.value, r.mode)
	}
	r.key("e") // not a preset: back to the first
	if exp.value != "1h" {
		t.Errorf("e from a custom value = %q", exp.value)
	}
	// ...but anywhere else, a digit copies a share's link
	r.keys("\x1b[B", "1")
	if exp.value != "1h" || len(r.copied) != 1 {
		t.Errorf("a digit after moving on should copy a link: expiry %q, copied %v", exp.value, r.copied)
	}
	r.keys("n", "n")
	if o := r.opt("max"); o.value != "3" {
		t.Errorf("n n = --max %q, want 3", o.value)
	}
}

func TestTUIDigitsCopyEveryLink(t *testing.T) {
	r := newRig(t, 30, 110)
	r.keys("1", "1", "1", "1", "2", "2", "2", "9")
	want := []string{
		testShares[0].URL, testShares[0].LAN, testShares[0].URL + "?dl=1", testShares[0].URL,
		testShares[1].URL, testShares[1].GameJoin, testShares[1].GameHost,
	}
	if !reflect.DeepEqual(r.copied, want) {
		t.Errorf("copied:\n%q\nwant:\n%q", r.copied, want)
	}
	if !strings.Contains(r.status, "no share 9") {
		t.Errorf("9 with three shares: %q", r.status)
	}
}

func TestTUIEscAsksBeforeLosingWork(t *testing.T) {
	r := newRig(t, 30, 110, "/tmp")
	r.key("\x1b")
	if r.action != "quit" {
		t.Fatal("esc with nothing changed should just quit")
	}
	r = newRig(t, 30, 110, "/tmp")
	r.keys("t", "\x1b")
	if r.action != "" || r.mode != "confirm" {
		t.Fatalf("esc with a share half built should ask: action=%q mode=%q", r.action, r.mode)
	}
	r.key("n")
	if r.action != "" {
		t.Fatal("n keeps working")
	}
	r.keys("\x1b", "y")
	if r.action != "quit" {
		t.Error("y quits")
	}
	r = newRig(t, 30, 110)
	r.keys("t", "\x03")
	if r.action != "quit" {
		t.Error("ctrl-c always quits")
	}
}

func TestTUIOldKeysExplainThemselves(t *testing.T) {
	r := newRig(t, 30, 110, "/tmp")
	r.key("s")
	if r.mode != "" || !strings.Contains(r.status, "⏎") || len(r.launched) != 0 {
		t.Fatalf("the first s should explain, not share or edit: mode=%q status=%q", r.mode, r.status)
	}
	r.key("s")
	if !r.opt("server").on {
		t.Errorf("the second s is -s: status %q", r.status)
	}
	r.keys("q", "q")
	if !r.opt("qr").on || r.action != "" {
		t.Errorf("q q should tick --qr and not quit: qr=%v action=%q", r.opt("qr").on, r.action)
	}
}

func TestTUICommandLineIsAnInput(t *testing.T) {
	dir := t.TempDir()
	r := newRig(t, 30, 110)
	r.frame()
	r.key("$")
	if r.mode != "edit" || r.editID != "cmd" || r.editBuf != "tshare" {
		t.Fatalf("$ should edit the command: mode=%q buffer=%q", r.mode, r.editBuf)
	}
	r.keys(splitKeys(" -p 'two words' --persist " + dir + " -e 1w\r")...)
	if r.mode != "" || r.target != dir || r.opt("password").value != "two words" ||
		!r.opt("persist").on || r.opt("expires").value != "1w" {
		t.Fatalf("the boxes should follow the command: mode=%q target=%q status=%q", r.mode, r.target, r.status)
	}
	// the password is masked in the line; editing around it keeps it
	r.key("$")
	if strings.Contains(r.editBuf, "two words") || !strings.Contains(r.editBuf, "••••••") {
		t.Fatalf("the line being edited shows the password: %q", r.editBuf)
	}
	r.keys(splitKeys(" -t\r")...)
	if r.opt("password").value != "two words" || !r.opt("tailnet").on {
		t.Errorf("a masked password should survive an edit: %q", r.opt("password").value)
	}
	// a mistake is said, and the line stays open to fix
	r.key("$")
	r.keys(splitKeys(" --nope\r")...)
	if r.mode != "edit" || !strings.Contains(r.status, "nope") {
		t.Errorf("an unknown flag: mode=%q status=%q", r.mode, r.status)
	}
	r.key("\x1b")
	// a whole command pasted onto the window
	r.keys("\x1b[200~", "tshare --once ", dir, "\x1b[201~")
	if !r.opt("once").on || r.opt("persist").on {
		t.Errorf("a pasted command should replace the boxes: status %q", r.status)
	}
}

func TestTUITabCompletesPaths(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "alpha"), 0o755)
	os.WriteFile(filepath.Join(dir, "alpine.txt"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, ".alpaca"), nil, 0o644)
	r := newRig(t, 30, 110)
	r.frame()
	r.key(" ")
	r.keys(splitKeys(dir + "/al\t")...)
	if r.editBuf != dir+"/alp" || !strings.Contains(r.status, "alpha/") || strings.Contains(r.status, "alpaca") {
		t.Errorf("tab = %q, choices %q", r.editBuf, r.status)
	}
	r.keys("h", "\t")
	if r.editBuf != dir+"/alpha/" {
		t.Errorf("tab = %q, want the folder", r.editBuf)
	}
}

func TestShellWords(t *testing.T) {
	for line, want := range map[string][]string{
		`tshare -p 'two words' x`:     {"tshare", "-p", "two words", "x"},
		`a "b \"c\"" d\ e`:            {"a", `b "c"`, "d e"},
		`x ` + shQuote("it's") + ` y`: {"x", "it's", "y"},
		"  spaced   out  ":            {"spaced", "out"},
		`--name=''`:                   {"--name="},
	} {
		if got, err := shellWords(line); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("shellWords(%q) = %q, %v", line, got, err)
		}
	}
	if _, err := shellWords(`a 'b`); err == nil {
		t.Error("an open quote is an error")
	}
}

func TestGenPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p := genPassword()
		if len(p) != 19 || strings.Count(p, "-") != 3 || strings.ContainsAny(p, "0O1lI") || seen[p] {
			t.Fatalf("bad password %q", p)
		}
		seen[p] = true
	}
}

func TestTUIHelpScrollsOnASmallWindow(t *testing.T) {
	r := newRig(t, 20, 80)
	r.frame()
	r.key("?")
	scr := r.frame()
	if !strings.Contains(scr.line(20), "scroll") || strings.Contains(scr.all(), "--no-notify") {
		t.Fatalf("a tall help should say it scrolls:\n%s", scr.all())
	}
	for i := 0; i < 80 && !strings.Contains(r.frame().all(), "--no-notify"); i++ {
		r.key("\x1b[B")
	}
	if !strings.Contains(r.frame().all(), "--no-notify") || r.mode != "overlay" {
		t.Error("↓ should scroll the help to its end without closing it")
	}
	r.key("x")
	if r.mode != "" {
		t.Error("another key closes it")
	}
}

// A share's digit makes o, q and x its keys for the next key only: after
// anything else they are what they always are.
func TestTUIShareKeysAreForTheNextKeyOnly(t *testing.T) {
	r := newRig(t, 30, 110, "/tmp")
	r.hinted["q"] = true // the old-key explanation is tested elsewhere
	r.keys("2", "o")
	if len(r.opened) != 1 || r.opened[0] != testShares[1].URL {
		t.Fatalf("2 o should open the second share: %q", r.opened)
	}
	r.key("o") // no digit before it: o is no flag
	if len(r.opened) != 1 || !strings.Contains(r.status, "isn't a flag") {
		t.Errorf("o alone should open nothing: opened %q, status %q", r.opened, r.status)
	}
	r.keys("1", "t", "q") // t came between: q is --qr again
	if !r.opt("tailnet").on || !r.opt("qr").on || r.mode != "" {
		t.Errorf("1 t q should tick --tailnet and --qr: mode %q, status %q", r.mode, r.status)
	}
	r.keys("3", "x")
	if r.mode != "confirm" || !strings.Contains(r.prompt, "Ollama") {
		t.Fatalf("3 x should ask before stopping the third share: mode %q prompt %q", r.mode, r.prompt)
	}
	r.key("n")
	if r.key("x"); r.mode != "" || !strings.Contains(r.status, "isn't a flag") {
		t.Errorf("x alone should stop nothing: mode %q, status %q", r.mode, r.status)
	}
}

// With no cursor to untick a box, a value's own key has to be able to take it
// away again: emptying it turns the flag off.
func TestTUIAValueIsRemovedByItsKey(t *testing.T) {
	r := newRig(t, 30, 110, "/tmp")
	pw := r.opt("password")
	r.keys("p", "\r")
	if !pw.on || len(pw.value) != 19 {
		t.Fatalf("p ⏎ should make a password up: %q", pw.value)
	}
	r.keys("p", "\x15")
	if scr := r.frame().all(); !strings.Contains(scr, "⏎ on empty removes it") {
		t.Errorf("the prompt should say what ⏎ does now:\n%s", scr)
	}
	r.key("\r")
	if pw.on || strings.Contains(r.commandLine(false), "password") || r.mode != "" {
		t.Errorf("emptying a set password should remove it: on=%v value=%q", pw.on, pw.value)
	}
	r.keys(splitKeys("-mb5G\r")...)
	if o := r.opt("max-bytes"); !o.on || o.value != "5G" {
		t.Fatalf("-mb 5G: %q", o.value)
	}
	r.keys(splitKeys("-mb")...)
	r.keys("\x15", "\r")
	if o := r.opt("max-bytes"); o.on {
		t.Errorf("emptying --max-bytes should turn it off: %q", o.value)
	}
}

// Keys for things that aren't there say so instead of doing something else.
func TestTUIKeysForWhatIsNotThere(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(file, []byte("a"), 0o644)
	r := newRig(t, 30, 110, file)
	if r.key("H"); r.host || !strings.Contains(r.status, "for a folder") {
		t.Errorf("H with a file as the target: host=%v status %q", r.host, r.status)
	}
	if r.key("0"); len(r.copied) != 0 || !strings.Contains(r.status, "D starts it") {
		t.Errorf("0 with no dashboard: copied %q, status %q", r.copied, r.status)
	}
	if r.key("M"); len(r.copied) != 0 || !strings.Contains(r.status, "no mesh messages") {
		t.Errorf("M with no messages: copied %q, status %q", r.copied, r.status)
	}
	r.shares = nil
	if r.key("1"); len(r.copied) != 0 || !strings.Contains(r.status, "no share 1") {
		t.Errorf("1 with no shares: copied %q, status %q", r.copied, r.status)
	}
	if r.key("x"); r.mode != "" {
		t.Errorf("x after a digit that found no share should do nothing: mode %q", r.mode)
	}
}
