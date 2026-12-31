//go:build unix && !notui

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// harness: a TUI with no terminal, and a screen that replays what it draws

// screen is a just-enough terminal: cursor addressing, line and screen clears,
// and wide characters taking two columns. Everything else the TUI emits
// (colours, mode switches, clipboard) changes nothing on the grid.
type screen struct {
	w, h int
	grid [][]string // grid[y][x]: the character there; "" is the right half of a wide one
	x, y int
	osc  []string // OSC payloads seen (the terminal-clipboard copies)
}

func newScreen(h, w int) *screen {
	s := &screen{w: w, h: h}
	s.clear()
	return s
}

func (s *screen) clear() {
	s.grid = make([][]string, s.h)
	for y := range s.grid {
		s.grid[y] = blankLine(s.w)
	}
}

func blankLine(w int) []string {
	l := make([]string, w)
	for i := range l {
		l[i] = " "
	}
	return l
}

func (s *screen) write(out string) {
	for len(out) > 0 {
		switch {
		case strings.HasPrefix(out, "\x1b]"): // OSC … BEL
			end := strings.IndexByte(out, 0x07)
			if end < 0 {
				return
			}
			s.osc = append(s.osc, out[2:end])
			out = out[end+1:]
		case strings.HasPrefix(out, "\x1b["):
			i := 2
			for i < len(out) && (out[i] < 0x40 || out[i] > 0x7e) {
				i++
			}
			params, final := out[2:i], out[i]
			out = out[i+1:]
			switch {
			case final == 'H':
				row, col, _ := strings.Cut(params, ";")
				s.y, _ = strconv.Atoi(row)
				s.x, _ = strconv.Atoi(col)
				s.y, s.x = s.y-1, s.x-1
			case final == 'K' && params == "2":
				if s.y >= 0 && s.y < s.h {
					s.grid[s.y] = blankLine(s.w)
				}
			case final == 'J' && params == "2":
				s.clear()
			}
		default:
			r, size := utf8.DecodeRuneInString(out)
			out = out[size:]
			cw := displayWidth(string(r))
			if cw == 0 || s.y < 0 || s.y >= s.h {
				continue
			}
			if s.x+cw > s.w { // no-wrap mode: what doesn't fit is dropped
				s.x = s.w
				continue
			}
			s.grid[s.y][s.x] = string(r)
			if cw == 2 {
				s.grid[s.y][s.x+1] = ""
			}
			s.x += cw
		}
	}
}

// at reads n columns starting at 1-based column x on 1-based row y.
func (s *screen) at(y, x, n int) string {
	if y < 1 || y > s.h {
		return ""
	}
	end := min(x-1+n, s.w)
	return strings.Join(s.grid[y-1][x-1:end], "")
}

func (s *screen) line(y int) string { return strings.TrimRight(s.at(y, 1, s.w), " ") }

func (s *screen) all() string {
	var b strings.Builder
	for y := 1; y <= s.h; y++ {
		b.WriteString(s.line(y) + "\n")
	}
	return b.String()
}

type rig struct {
	*tui
	t        *testing.T
	out      bytes.Buffer
	copied   []string
	opened   []string
	launched [][]string
	h, w     int
}

var testShares = []stateRec{
	{ID: "aaaaaa", Mode: "file", Title: "report.pdf", URL: "https://h.ts.net/tok1/report.pdf",
		LAN: "http://10.0.0.2:5000/tok1/report.pdf", Password: true},
	{ID: "bbbbbb", Mode: "site", Title: "game", URL: "https://h.ts.net/g/",
		GameJoin: "https://h.ts.net/g/#gnjoin=1", GameHost: "https://h.ts.net/g/#gnhost=1"},
	{ID: "cccccc", Mode: "server", Title: ollamaTitle, URL: "https://h.ts.net/tok3/"},
}

// newRig builds a TUI over a fixed-size fake terminal, with its own HOME so
// nothing on the real machine (shares, the login agent) is read or touched.
func newRig(t *testing.T, h, w int, args ...string) *rig {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	r := &rig{t: t, h: h, w: w}
	r.tui = newTUI(newBuilder(args), false)
	r.tui.out, r.tui.color, r.tui.osc52 = &r.out, false, false
	r.tui.size = func() (int, int) { return r.h, r.w }
	r.tui.copyFn = func(s string) bool { r.copied = append(r.copied, s); return true }
	r.tui.openFn = func(s string) { r.opened = append(r.opened, s) }
	r.tui.launchFn = func(argv []string) (stateRec, error) {
		r.launched = append(r.launched, argv)
		return stateRec{ID: "newone", Mode: "file", Title: "new", URL: "https://h.ts.net/new/"}, nil
	}
	r.tui.liveFn = func() []stateRec { return append([]stateRec(nil), testShares...) }
	r.tui.shares = r.tui.liveFn()
	return r
}

// started is the share ⏎ launched, once its background start has reported back.
func (r *rig) started() []string {
	r.t.Helper()
	select {
	case done := <-r.post:
		done()
	case <-time.After(5 * time.Second):
		r.t.Fatal("no share was started")
	}
	return r.launched[len(r.launched)-1]
}

// frame renders and returns the screen as a terminal would show it.
func (r *rig) frame() *screen {
	r.t.Helper()
	r.out.Reset()
	r.render()
	s := newScreen(r.h, r.w)
	s.write(r.out.String())
	return s
}

func (r *rig) keys(ks ...string) {
	for _, k := range ks {
		r.key(k)
	}
}

// screenPos is where a widget is on screen right now (ok=false if scrolled off).
func (r *rig) screenPos(id string) (x, y int, w placed, ok bool) {
	r.t.Helper()
	r.layout()
	i := r.index(id)
	if i < 0 {
		r.t.Fatalf("no widget %q on this frame", id)
	}
	w = r.widgets[i]
	switch w.region {
	case 0:
		return w.x, w.line + 1, w, true
	case 1:
		row := w.line - r.scroll
		return w.x, len(r.head) + 1 + row, w, row >= 0 && row < r.bodyH()
	}
	return w.x, r.h - len(r.foot) + w.line + 1, w, true
}

func (r *rig) click(id string) {
	r.t.Helper()
	x, y, w, ok := r.screenPos(id)
	if !ok {
		r.t.Fatalf("widget %q is scrolled out of view", id)
	}
	r.key(fmt.Sprintf("\x1b[<0;%d;%dM", x+w.w/2, y))
	r.key(fmt.Sprintf("\x1b[<0;%d;%dm", x+w.w/2, y)) // and the release
}

func (r *rig) opt(name string) *option {
	r.t.Helper()
	o := r.find(name)
	if o == nil {
		r.t.Fatalf("no option %q", name)
	}
	return o
}

// ---------------------------------------------------------------------------

// The promise the frame model makes: what is drawn at a widget's position is
// that widget. If these ever disagree, clicks land on the wrong thing.
func TestTUIDrawsWidgetsWhereItSaysTheyAre(t *testing.T) {
	for _, size := range [][2]int{{30, 110}, {24, 80}, {18, 64}, {50, 200}} {
		r := newRig(t, size[0], size[1], "/tmp")
		r.step = 3
		scr := r.frame()
		seen := 0
		for _, w := range r.widgets {
			x, y, _, ok := r.screenPos(w.id)
			if !ok {
				continue
			}
			seen++
			want := strings.TrimRight(stripANSI(w.text), " ")
			if got := strings.TrimRight(scr.at(y, x, w.w), " "); got != want && x+w.w-1 <= size[1] {
				t.Errorf("%dx%d: widget %q at row %d col %d shows %q, want %q", size[0], size[1], w.id, y, x, got, want)
			}
		}
		if seen < 15 {
			t.Errorf("%dx%d: only %d widgets on screen", size[0], size[1], seen)
		}
		// and no two widgets on a line overlap, or a click would be ambiguous
		for i, a := range r.widgets {
			for _, b := range r.widgets[i+1:] {
				if a.region == b.region && a.line == b.line && a.x < b.x+b.w && b.x < a.x+a.w {
					t.Errorf("%dx%d: %q and %q overlap", size[0], size[1], a.id, b.id)
				}
			}
		}
	}
}

// "All links copied by clicking the emoji, for all types."
func TestTUIClickAnEmojiToCopyThatLink(t *testing.T) {
	r := newRig(t, 30, 120)
	scr := r.frame()
	for _, sh := range testShares {
		for i, l := range shareLinks(sh) {
			id := fmt.Sprintf("s:%s:%d", sh.ID, i)
			x, y, w, _ := r.screenPos(id)
			if got := strings.TrimSpace(scr.at(y, x, w.w)); got != l.Icon {
				t.Errorf("%s %s: the screen shows %q there, want %s", sh.Title, l.Label, got, l.Icon)
			}
			r.copied = nil
			r.click(id)
			if len(r.copied) != 1 || r.copied[0] != l.URL {
				t.Errorf("clicking %s on %s copied %q, want %q", l.Icon, sh.Title, r.copied, l.URL)
			}
			if !strings.Contains(r.status, l.URL) {
				t.Errorf("the status line should say what was copied: %q", r.status)
			}
		}
	}
	// the three kinds the request names: a file has LAN + download, a game has join + host
	labels := func(r stateRec) string {
		var out []string
		for _, l := range shareLinks(r) {
			out = append(out, l.Label)
		}
		return strings.Join(out, ",")
	}
	if got := labels(testShares[0]); got != "link,LAN,download" {
		t.Errorf("file share links = %s", got)
	}
	if got := labels(testShares[1]); got != "link,join,host" {
		t.Errorf("game share links = %s", got)
	}
	if shareIcon(testShares[2]) != "🦙" {
		t.Errorf("an Ollama share's icon = %s", shareIcon(testShares[2]))
	}
	// the URL text copies too; open opens; a click on empty space does nothing
	r.copied = nil
	r.click("s:aaaaaa:url")
	r.click("s:aaaaaa:open")
	if len(r.copied) != 1 || r.copied[0] != testShares[0].URL || len(r.opened) != 1 || r.opened[0] != testShares[0].URL {
		t.Errorf("url/open: copied %q opened %q", r.copied, r.opened)
	}
	before := len(r.copied)
	r.key("\x1b[<0;119;8M")
	if len(r.copied) != before || r.mode != "" {
		t.Error("a click on nothing must do nothing")
	}
}

func TestTUICheckboxesBuildTheCommand(t *testing.T) {
	r := newRig(t, 30, 110, "/tmp")
	r.frame()
	r.click("q:persist")
	r.click("q:tailnet")
	if !r.opt("persist").on || !r.opt("tailnet").on {
		t.Fatal("clicking a checkbox should tick it")
	}
	r.click("q:tailnet")
	if r.opt("tailnet").on {
		t.Fatal("clicking it again should untick it")
	}
	// a valued option: click → type → ⏎, and the value never shows on screen
	r.click("q:password")
	if r.mode != "edit" {
		t.Fatalf("clicking password should ask for one, mode=%q", r.mode)
	}
	r.keys("h", "u", "n", "t", "e", "r", "2")
	scr := r.frame()
	if strings.Contains(scr.all(), "hunter2") {
		t.Error("the password is visible while being typed")
	}
	r.key("\r")
	scr = r.frame()
	if !r.opt("password").on || r.opt("password").value != "hunter2" || strings.Contains(scr.all(), "hunter2") {
		t.Errorf("password not set, or shown on screen: on=%v", r.opt("password").on)
	}
	if got := r.commandLine(false); got != "tshare host /tmp --password hunter2 --persist" && got != "tshare --password hunter2 --persist /tmp" {
		t.Errorf("command = %q", got)
	}
	if !strings.Contains(scr.all(), "--password ••••••") {
		t.Errorf("the command preview should mask the password:\n%s", scr.all())
	}
	// expiry is chips: one click picks one, a second clears it; its key and
	// then digits type any other value
	r.frame()
	r.click("q:expires=1d")
	if o := r.opt("expires"); !o.on || o.value != "1d" {
		t.Errorf("the 1d chip gave expiry %q", o.value)
	}
	r.click("q:expires=1d")
	if r.opt("expires").on {
		t.Error("clicking the chosen chip again should clear it")
	}
	r.keys("e", "9", "0", "m", "\r")
	if o := r.opt("expires"); o.value != "90m" {
		t.Errorf("typed expiry = %q, want 90m", o.value)
	}
	if r.frame(); r.index("q:expires=90m") < 0 {
		t.Error("a value of your own should show as a chip too")
	}
	// the flag's key re-opens a set value; esc cancels without changing it
	r.keys("p", "x", "\x1b")
	if o := r.opt("password"); o.value != "hunter2" || !o.on || r.mode != "" {
		t.Errorf("esc should cancel the edit: value=%q on=%v mode=%q", o.value, o.on, r.mode)
	}
	// clicking a set value's box unticks it, keeping the value for next time
	r.click("q:password")
	if o := r.opt("password"); o.on || strings.Contains(r.commandLine(false), "password") {
		t.Error("clicking a ticked value should untick it")
	}
	// a value longer than the window shows its end, where the cursor is
	r.opt("expires").on = false
	r.key(" ")
	r.keys(splitKeys(strings.Repeat("a", 200) + "/the-end")...)
	scr = r.frame()
	if !strings.Contains(scr.all(), "/the-end") {
		t.Errorf("typing past the window edge should keep the end in view:\n%s", scr.line(r.h-1))
	}
	r.key("\x1b")
}

// There is no cursor: everything on the screen has a key of its own. Every
// widget of every screen — the shares, and each of the three steps — is
// pressed here by its key, on a fresh screen, and must do what a click on it
// does. A widget added without a key fails.
func TestTUIEverythingHasItsOwnKey(t *testing.T) {
	type calls struct{ dash, agent []bool }
	full := func(step int) (*rig, *calls) {
		r, c := newRig(t, 60, 130, "/tmp"), &calls{}
		r.step = step
		r.mesh = []meshMsg{{From: strings.Repeat("a", 32), Text: "newest"}, {From: strings.Repeat("b", 32), Text: "before"}}
		r.dashOn, r.dashAt, r.dashPW = true, stateRec{ID: "dash00", URL: "https://h.ts.net/dash/"}, "dash-pw"
		r.dashFn = func(on bool) error { c.dash = append(c.dash, on); return nil }
		r.agentFn = func(on bool) error { c.agent = append(c.agent, on); return nil }
		r.frame()
		return r, c
	}
	type at struct {
		step int
		id   string
	}
	var all []at
	for step := 0; step <= lastStep; step++ {
		first, _ := full(step)
		for _, w := range first.widgets {
			all = append(all, at{step, w.id})
		}
	}
	if len(all) < 150 {
		t.Fatalf("the four screens should hold every option, share and switch; they have %d widgets", len(all))
	}
	rowKeys := func(r *rig, id string) []string { // the key a row of step 1 or 2 shows beside it
		rows := r.platformRows()
		if r.step == 2 {
			rows = r.kindRows()
		}
		for _, row := range rows {
			if row.id == id && row.key != "" {
				return splitKeys(strings.ReplaceAll(row.key, "⏎", "\r"))
			}
		}
		t.Fatalf("step %d has no row %s with a key", r.step, id)
		return nil
	}
	lastCopy := func(r *rig) string {
		if len(r.copied) == 0 {
			return ""
		}
		return r.copied[len(r.copied)-1]
	}
	done := func(r *rig) { // let a background action report back
		select {
		case f := <-r.post:
			f()
		case <-time.After(5 * time.Second):
			t.Fatal("the action never finished")
		}
	}
	optKeys := func(r *rig, name string) []string {
		return splitKeys(strings.ReplaceAll(r.keyOf[r.opt(name)].keys, "⏎", "\r"))
	}
	for _, a := range all {
		id := a.id
		r, c := full(a.step)
		part := strings.Split(id, ":")
		fail := func(format string, args ...any) {
			t.Helper()
			t.Errorf("step %d, %s: "+format, append([]any{a.step, id}, args...)...)
		}
		switch {
		case id == "agent":
			if r.key("A"); true {
				done(r)
			}
			if len(c.agent) != 1 || !c.agent[0] {
				fail("A should turn the login agent on: %v", c.agent)
			}
		case id == "dash":
			r.key("D")
			r.liveFn = func() []stateRec { return nil }
			done(r)
			if len(c.dash) != 1 || c.dash[0] {
				fail("D should turn the running dashboard off: %v", c.dash)
			}
		case id == "dash:link":
			if r.key("0"); lastCopy(r) != "https://h.ts.net/dash/" {
				fail("0 copied %q", r.copied)
			}
		case id == "dash:pw":
			if r.keys("0", "0"); lastCopy(r) != "dash-pw" {
				fail("0 0 copied %q", r.copied)
			}
		case id == "target":
			if r.key(" "); r.mode != "edit" || r.editID != "target" {
				fail("space should type the target: mode %q, editing %q", r.mode, r.editID)
			}
		case id == "host":
			if r.key("H"); r.kind().id != "site" {
				fail("H should make the folder a website: %s", r.commandLine(false))
			}
			if r.key("H"); r.kind().id != "files" {
				fail("H again should share it as files: %s", r.commandLine(false))
			}
		case id == "all":
			if r.key("w"); r.step != 1 {
				fail("w should open the three steps, at the first: step %d", r.step)
			}
		case id == "computers":
			if r.key("P"); !r.comp.on {
				fail("P should show the computers")
			}
			done(r)
		case part[0] == "step": // a step of the bar: space and ⌫ walk to it
			n, _ := strconv.Atoi(part[1])
			for i := 0; i < lastStep && r.step < n; i++ {
				r.key(" ")
			}
			for i := 0; i < lastStep && r.step > n; i++ {
				r.key("\x7f")
			}
			if r.step != n || r.mode != "" {
				fail("space and ⌫ should reach step %d: step %d, mode %q", n, r.step, r.mode)
			}
		case id == "next":
			if r.key(" "); r.step != a.step+1 {
				fail("space should be the next step: step %d", r.step)
			}
		case id == "back":
			if r.key("\x7f"); r.step != a.step-1 {
				fail("⌫ should be the step before: step %d", r.step)
			}
		case id == "p:internet":
			r.opt("tailnet").on = true
			if r.keys(rowKeys(r, id)...); r.opt("tailnet").on || r.opt("local").on {
				fail("its letter should put the link back on the internet: %s", r.commandLine(false))
			}
		case part[0] == "k": // a type of share: its letter, or the keys of its flag
			was := r.kind().id
			r.keys(rowKeys(r, id)...)
			switch {
			case was == part[1] && (r.mode != "edit" || r.editID != "target"):
				fail("the key of the type it already is should change what it is of: mode %q", r.mode)
			case r.kind().id != part[1]:
				fail("its key should make the share a %s, it is a %s: %s", part[1], r.kind().id, r.commandLine(false))
			}
		case id == "filter":
			if r.key("/"); r.mode != "filter" {
				fail("/ should filter: mode %q", r.mode)
			}
		case id == "cmd":
			if r.key("$"); r.mode != "edit" || r.editID != "cmd" {
				fail("$ should edit the command: mode %q, editing %q", r.mode, r.editID)
			}
		case id == "share":
			r.key("\r")
			if argv := r.started(); len(argv) == 0 {
				fail("⏎ should share")
			}
		case id == "runhere":
			if r.key("!"); r.action != "run" {
				fail("! should run it here: action %q", r.action)
			}
		case id == "copycmd":
			if r.key("C"); lastCopy(r) != r.commandLine(false) {
				fail("C copied %q", r.copied)
			}
		case part[0] == "mesh":
			n, _ := strconv.Atoi(part[1])
			r.keys(strings.Split(strings.Repeat("M", n+1), "")...)
			if lastCopy(r) != r.mesh[n].From {
				fail("M ×%d copied %q", n+1, r.copied)
			}
		case part[0] == "s": // a share: its digit, and then what to do with it
			n := -1
			for i, sh := range r.shares {
				if sh.ID == part[1] {
					n = i
				}
			}
			digit, sh := strconv.Itoa(n+1), r.shares[n]
			switch part[2] {
			case "url":
				if r.key(digit); lastCopy(r) != sh.URL {
					fail("%s copied %q", digit, r.copied)
				}
			case "open":
				if r.keys(digit, "o"); len(r.opened) != 1 || r.opened[0] != sh.URL {
					fail("%s o opened %q", digit, r.opened)
				}
			case "qr": // qrencode may not be installed: either way it is the QR code that was asked for
				if r.keys(digit, "q"); r.mode != "overlay" && !strings.Contains(r.status, "qrencode") || r.opt("qr").on {
					fail("%s q should show the share's QR code, not tick --qr: mode %q status %q", digit, r.mode, r.status)
				}
			case "stop":
				if r.keys(digit, "x"); r.mode != "confirm" || !strings.Contains(r.prompt, dashName(sh)) {
					fail("%s x should ask before stopping it: mode %q prompt %q", digit, r.mode, r.prompt)
				}
			default: // its nth link: the digit, n+1 times
				i, _ := strconv.Atoi(part[2])
				r.keys(strings.Split(strings.Repeat(digit, i+1), "")...)
				if lastCopy(r) != shareLinks(sh)[i].URL {
					fail("%s ×%d copied %q", digit, i+1, r.copied)
				}
			}
		case id == "q:password:gen":
			if r.keys("p", "\r"); len(r.opt("password").value) != 19 {
				fail("p ⏎ should make a password up: %q", r.opt("password").value)
			}
		case part[0] == "q" && strings.Contains(part[1], "="): // a chip: the flag's key, until it's that value
			name, want, _ := strings.Cut(part[1], "=")
			o := r.opt(name)
			for i := 0; i < 8 && !(o.on && o.value == want); i++ {
				r.keys(optKeys(r, name)...)
			}
			if !o.on || o.value != want {
				fail("its key should step to %s, got %q", want, o.value)
			}
		case part[0] == "q" || part[0] == "o": // an option: its flag's keys — in step 1, its row's
			o := r.opt(part[1])
			was := o.on
			keys := optKeys(r, part[1])
			if a.step == 1 {
				keys = rowKeys(r, id)
			}
			r.keys(keys...)
			if o.on == was && strings.Contains(r.status, "it used to") { // s and q explain themselves once
				r.keys(keys...)
			}
			switch {
			case o.isBool && o.on == was:
				fail("%q should flip it", r.keyOf[o].keys)
			case !o.isBool && optPresets[o.primary] == nil && (r.mode != "edit" || r.editID != o.primary):
				fail("%q should ask for its value: mode %q, editing %q", r.keyOf[o].keys, r.mode, r.editID)
			case !o.isBool && optPresets[o.primary] != nil && o.value != optPresets[o.primary][0]:
				fail("%q should pick its first common value, got %q", r.keyOf[o].keys, o.value)
			}
		default:
			fail("nothing in this test presses it: give it a key")
		}
	}
}

// Arrows and the wheel scroll; nothing is ever selected, and nothing on the
// screen is drawn as a cursor.
func TestTUIHasNoCursor(t *testing.T) {
	r := newRig(t, 24, 90, "/tmp")
	r.step = 3
	r.frame()
	cmd := r.commandLine(false)
	for _, k := range []string{"\x1b[B", "\x1b[B", "\x1b[6~", "\x1b[A", "\x1b[C", "\x1b[D", "\t", "\x1b[Z", "\x1b[F", "\x1b[H", "\x1b[6~"} {
		r.key(k)
		r.frame()
		if r.mode != "" || r.commandLine(false) != cmd || len(r.launched) != 0 || len(r.copied) != 0 {
			t.Fatalf("%q should only scroll: mode %q, command %q", k, r.mode, r.commandLine(false))
		}
		if strings.Contains(r.out.String(), "\x1b[7m") {
			t.Fatalf("after %q something is drawn in reverse video, like a cursor", k)
		}
	}
	if r.scroll == 0 {
		t.Error("PgDn should have scrolled the option list")
	}
	if r.key("\t"); !strings.Contains(r.status, "no cursor") {
		t.Errorf("tab should say there's no cursor: %q", r.status)
	}
	// End reaches the last option, Home the top
	r.key("\x1b[F")
	if scr := r.frame().all(); !strings.Contains(scr, "--no-") || r.scroll == 0 {
		t.Errorf("End should show the end of the list (scroll %d)", r.scroll)
	}
	if r.key("\x1b[H"); r.scroll != 0 {
		t.Errorf("Home should go back to the top: scroll %d", r.scroll)
	}
	// every control shows its key beside it: on the shares screen, and in a step
	for step, wants := range map[int][]string{
		0: {"dashboard D", "space", "website mode", " H", "[⏎ Share]", "[! run here]", "[C copy cmd]", " 1 ", "o open · q qr · x stop", "options w"},
		1: {" i  (•) internet", " t  ( ) tailnet", " rt [ ] swap addresses", "space ▸ 2 type of share", "[⏎ Share]"},
		2: {" f (•) files", " o ( ) ollama", "( ) blackhole i", "⌫ back", "space ▸ 3 options"},
	} {
		r.step = step
		scr := r.frame().all()
		for _, want := range wants {
			if !strings.Contains(scr, want) {
				t.Errorf("step %d should show %q:\n%s", step, want, scr)
			}
		}
	}
	// a scrolled click still hits the row under the pointer
	r.step, r.scroll = lastStep, 0
	for i := 0; i < 30; i++ {
		r.key("\x1b[<65;10;10M") // wheel down
	}
	r.frame()
	if r.scroll == 0 {
		t.Fatal("the wheel should scroll the option list")
	}
	var target placed
	for _, w := range r.widgets {
		if w.region == 1 && strings.HasPrefix(w.id, "o:") && w.line >= r.scroll+3 && target.id == "" {
			target = w
		}
	}
	if o := r.opt(strings.TrimPrefix(target.id, "o:")); o.isBool {
		was := o.on
		r.click(target.id)
		if o.on == was {
			t.Errorf("clicking %s after scrolling didn't toggle it", target.id)
		}
	}
}

func TestTUIFilterNarrowsTheOptions(t *testing.T) {
	r := newRig(t, 30, 100)
	r.frame()
	r.keys("/", "o", "l", "l", "a", "m", "a", "\r")
	scr := r.frame()
	n := 0
	for _, w := range r.widgets {
		if strings.HasPrefix(w.id, "o:") {
			n++
			if !strings.Contains(w.id, "ollama") && !strings.Contains(strings.ToLower(r.opt(strings.TrimPrefix(w.id, "o:")).desc), "ollama") {
				t.Errorf("filter %q left %s on screen", r.filter, w.id)
			}
		}
	}
	if n < 4 || !strings.Contains(scr.all(), "--ollama-models") {
		t.Errorf("filtering for ollama should leave its options (%d shown)", n)
	}
	r.keys("/", "\x1b") // esc clears it
	r.frame()
	if r.filter != "" {
		t.Error("esc should clear the filter")
	}
}

// w is -w: the key that opens the three steps is the flag that opens at them.
func TestTUIWOpensTheThreeSteps(t *testing.T) {
	r := newRig(t, 30, 100)
	if !strings.Contains(r.frame().all(), "▸ any share in three steps: platform, type of share, options w") {
		t.Error("the shares screen should say what w opens")
	}
	r.key("w")
	scr := r.frame().all()
	if r.step != 1 || !strings.Contains(scr, "▶ 1 PLATFORM") || r.index("p:internet") < 0 || r.index("target") >= 0 {
		t.Fatalf("w should open the steps at the first: step %d\n%s", r.step, scr)
	}
	r.keys(" ", "w") // folded at step 2 …
	if r.frame(); r.step != 0 || r.index("target") < 0 || r.index("k:files") >= 0 {
		t.Errorf("w again should show the shares: step %d", r.step)
	}
	if r.key("w"); r.step != 2 { // … w comes back to it
		t.Errorf("w should come back to the step it left: step %d", r.step)
	}
	// and tshare -w starts there
	if u := newTUI(newBuilder(nil), true); u.step != 1 {
		t.Errorf("tshare -w should open at step 1, not %d", u.step)
	}
}

// No row is spent on nothing, and nothing is said at length: one header row
// (two in the steps: the bar, and what each step holds), no blank rows, three
// rows under the body, and every row of a step on one line, with its key and
// a few words that all fit in 80 columns. Nothing is on two steps.
func TestTUIIsCompact(t *testing.T) {
	r := newRig(t, 24, 80)
	check := func(when string) {
		t.Helper()
		r.frame()
		head, foot := 1, 3 // a rule, the command, and what just happened
		if r.step > 0 {
			head, foot = 2, 4 // …and, once a share is being built, what ⏎ does
		}
		if len(r.head) != head || len(r.foot) != foot {
			t.Errorf("%s: %d header rows and %d footer rows; there should be %d and %d", when, len(r.head), len(r.foot), head, foot)
		}
		for i, row := range r.body {
			if strings.TrimSpace(rowText(row)) == "" {
				t.Errorf("%s: body row %d is blank", when, i+1)
			}
		}
	}
	check("folded")
	if r.index("q:persist") < 0 || r.index("target") < 0 {
		t.Fatal("folded, the options people reach for are in view")
	}
	if got := rowText(r.body[4]); !strings.HasPrefix(got, " NEW SHARE  space to type a file") {
		t.Errorf("the new share's heading and its target are one row: %q", got)
	}
	r.key("w")
	for r.step = 1; r.step <= 2; r.step++ { // steps 1 and 2: every row whole, at 80 columns
		check(fmt.Sprintf("step %d", r.step))
		for _, row := range r.body {
			if text := rowText(row); strings.Contains(text, "…") {
				t.Errorf("step %d: a row is cut short: %q", r.step, text)
			}
		}
	}
	r.step = lastStep
	check("the options")
	if r.index("q:persist") >= 0 || r.index("o:persist") < 0 || r.index("o:tailnet") >= 0 || r.index("o:upload") >= 0 {
		t.Error("step 3 is every option that isn't a row of step 1 or 2: nothing is listed twice")
	}
	seen := 0
	for _, row := range r.body {
		for _, c := range row {
			name, ok := strings.CutPrefix(c.id, "o:")
			if !ok {
				continue
			}
			seen++
			o, text := r.opt(name), rowText(row)
			if strings.Contains(text, "…") || !strings.HasSuffix(strings.TrimRight(text, " "), " "+o.short) {
				t.Errorf("--%s should be on one line with all of %q: %q", name, o.short, text)
			}
			if !strings.HasPrefix(text, " "+r.keyOf[o].keys+" ") {
				t.Errorf("--%s should start with its key: %q", name, text)
			}
		}
	}
	owned := 0
	for _, o := range r.visibleOpts("") {
		if stepOwned(o) {
			owned++
		}
	}
	if all := len(r.visibleOpts("")); seen != all-owned || owned < 15 {
		t.Errorf("%d option rows in step 3, for %d options of which steps 1 and 2 have %d", seen, all, owned)
	}
	// a key says what it turned on, in those same few words
	r.key("t")
	if want := "--tailnet on · only your tailnet can open it"; r.status != want {
		t.Errorf("status = %q, want %q", r.status, want)
	}
	if foot := r.frame().line(24); !strings.Contains(foot, "--tailnet on") || !strings.HasSuffix(foot, "? keys · esc quit") {
		t.Errorf("the last line: %q", foot)
	}
	// no shares, a mesh message: still nothing blank
	r.step = 0
	r.shares, r.liveFn = nil, func() []stateRec { return nil }
	r.mesh = []meshMsg{{From: "a1b2", Text: "hello"}}
	check("nothing shared")
	if got := rowText(r.body[0]); !strings.Contains(got, "SHARES") || !strings.Contains(got, "nothing shared yet") {
		t.Errorf("no shares is one row: %q", got)
	}
}

// Dropping a file on a terminal pastes its path, quoted or backslash-escaped.
func TestTUIDropAFileToSetTheTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "my file.txt")
	os.WriteFile(path, []byte("x"), 0o644)
	for _, pasted := range []string{path, "'" + path + "'", strings.ReplaceAll(path, " ", `\ `) + " "} {
		r := newRig(t, 30, 100)
		r.frame()
		keys := append([]string{"\x1b[200~"}, splitKeys(pasted)...)
		r.keys(append(keys, "\x1b[201~")...)
		if r.target != path {
			t.Errorf("dropping %q set the target to %q, want %q", pasted, r.target, path)
		}
	}
	// pasted keys must never run as commands: a paste containing "q" doesn't quit
	r := newRig(t, 30, 100)
	r.keys(append(append([]string{"\x1b[200~"}, splitKeys("q s r x")...), "\x1b[201~")...)
	if r.action != "" {
		t.Errorf("pasted text ran as a hotkey: action=%q", r.action)
	}
}

func TestTUIStopAsksFirst(t *testing.T) {
	r := newRig(t, 30, 110)
	r.frame()
	r.click("s:aaaaaa:stop")
	scr := r.frame()
	if r.mode != "confirm" || !strings.Contains(scr.all(), "Stop sharing") {
		t.Fatalf("stop should ask first: mode=%q", r.mode)
	}
	r.key("n")
	if r.mode != "" || r.busy != "" || r.status != "cancelled" {
		t.Errorf("n should cancel: mode=%q busy=%q status=%q", r.mode, r.busy, r.status)
	}
	// with no target, ⏎ asks for one instead of starting anything
	r.key("\r")
	if r.busy != "" || len(r.launched) != 0 || r.mode != "edit" || r.editID != "target" {
		t.Errorf("share with no target: busy=%q mode=%q editing %q", r.busy, r.mode, r.editID)
	}
}

// Any window size, mid-edit or not: never a panic, never a row wider than the
// window, and a too-small window says so.
func TestTUISurvivesAnyWindowSize(t *testing.T) {
	r := newRig(t, 30, 100, "/tmp")
	n := 0
	for h := 1; h <= 40; h += 3 {
		for w := 1; w <= 170; w += 7 {
			n++
			r.h, r.w, r.step = h, w, n%(lastStep+1) // the shares, and each step, at every size
			scr := r.frame()
			r.keys("\x1b[B", "\t", "-", "o", "\x1b", "1", "p") // scroll, the finder, a share, then a field
			r.keys(splitKeys("a long value typed mid-resize, well past any narrow window's edge")...)
			r.frame()
			if w < tuiMinW || h < tuiMinH {
				if h >= 1 && w >= 30 && !strings.Contains(scr.line(1), "needs a window") {
					t.Errorf("%dx%d: should say the window is too small, shows %q", h, w, scr.line(1))
				}
				continue
			}
			for _, rows := range [][]row{r.head, r.body, r.foot} {
				for _, row := range rows {
					if rowWidth(row) > w {
						t.Fatalf("%dx%d (step %d, mode %q): a row is %d columns wide: %q", h, w, r.step, r.mode, rowWidth(row), rowText(row))
					}
				}
			}
			// every share keeps its buttons at every width
			for _, sh := range testShares {
				for _, part := range []string{":0", ":open", ":qr", ":stop"} {
					if r.step == 0 && r.index("s:"+sh.ID+part) < 0 {
						t.Fatalf("%dx%d: share %s lost its %s", h, w, sh.Title, part)
					}
				}
			}
			for n := 1; n <= lastStep; n++ { // and the bar keeps its three steps
				if r.step > 0 && r.index(fmt.Sprintf("step:%d", n)) < 0 {
					t.Fatalf("%dx%d: the bar lost step %d", h, w, n)
				}
			}
			if r.mode != "" { // leave whatever the keys opened, so sizes don't pile up state
				r.key("\x1b")
			}
			r.action = ""
		}
	}
}

func rowText(r row) string {
	var b strings.Builder
	for _, c := range r {
		b.WriteString(stripANSI(c.text))
	}
	return b.String()
}

func TestTUIOverSSHCopiesThroughTheTerminal(t *testing.T) {
	r := newRig(t, 30, 110)
	r.osc52 = true
	r.frame()
	r.out.Reset()
	r.click("s:aaaaaa:0")
	scr := newScreen(30, 110)
	scr.write(r.out.String())
	// base64("https://h.ts.net/tok1/report.pdf")
	if len(r.copied) != 0 || len(scr.osc) != 1 || !strings.HasPrefix(scr.osc[0], "52;c;aHR0cHM6Ly9oLnRzLm5ldC90b2sxL3JlcG9ydC5wZGY") {
		t.Errorf("over SSH the link should go to the terminal's clipboard (OSC 52): copied=%q osc=%q", r.copied, scr.osc)
	}
}

func TestTUIWithoutATerminalPrintsEverything(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var b bytes.Buffer
	newBuilder(nil).printChecklist(&b)
	out := b.String()
	for _, want := range []string{"1 PLATFORM — ", "2 TYPE OF SHARE — ", "3 OPTIONS — ", " i  (x) internet", " t  ( ) tailnet ", " kt [ ] trust a device ", " f    (x) files ", " o    ( ) ollama ",
		"(x) files ", "( ) app ", "run -- <cmd>", " -da  ( ) dashboard ", " -sy⏎ ( ) syncthing ", webSection, "--root", "--persist", "--ollama", "SECURITY FLAGS", "$ tshare"} {
		if !strings.Contains(out, want) {
			t.Errorf("checklist is missing %q", want)
		}
	}
	if strings.Index(out, webSection) > strings.Index(out, "SECURITY FLAGS") {
		t.Error("the website section should come first")
	}
	// a line an option: its key, its flag, a few words — and no blank lines
	rows := 0
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			t.Error("the checklist has a blank line")
		}
		if strings.Contains(l, " [ ] -") || strings.Contains(l, " [x] -") {
			rows++
		}
	}
	if !strings.Contains(out, "\n p ") || !strings.Contains(out, "[ ] -p, --password <pw>") || !strings.Contains(out, " require a password\n") {
		t.Errorf("a row is the key, the flag and a few words:\n%.400s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("3 OPTIONS — %d more flags", rows)) || rows < 70 {
		t.Errorf("%d option rows in step 3, one line each, should be the count it says:\n%.200s", rows, out)
	}
	if strings.Contains(out, "] -t, --tailnet") || strings.Contains(out, "] -u, --upload") {
		t.Error("a row of step 1 or 2 shouldn't be listed again in step 3")
	}
	b.Reset()
	printGlance(&b)
	if !strings.Contains(b.String(), "nothing shared right now") {
		t.Errorf("printGlance with no shares: %q", b.String())
	}
}

func TestSplitKeys(t *testing.T) {
	got := splitKeys("\x1b[Bj \x1b[5~é\r\x1b[<0;12;7M\x1b[200~")
	want := []string{"\x1b[B", "j", " ", "\x1b[5~", "é", "\r", "\x1b[<0;12;7M", "\x1b[200~"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("splitKeys = %q, want %q", got, want)
	}
	if btn, x, y, press, ok := parseMouse("\x1b[<0;12;7M"); !ok || btn != 0 || x != 12 || y != 7 || !press {
		t.Errorf("parseMouse press = %d %d %d %v %v", btn, x, y, press, ok)
	}
	if _, _, _, press, ok := parseMouse("\x1b[<0;12;7m"); !ok || press {
		t.Error("a lowercase m is a release")
	}
}

func TestTextHelpers(t *testing.T) {
	for in, want := range map[string]int{"abc": 3, "📋": 2, "🦙x": 3, "é": 1, "[✓]": 3, "": 0} {
		if got := displayWidth(in); got != want {
			t.Errorf("displayWidth(%q) = %d, want %d", in, got, want)
		}
	}
	if got := fitW("hello world", 8); got != "hello w…" || displayWidth(got) != 8 {
		t.Errorf("fitW cut = %q", got)
	}
	if got := fitW("hi", 5); got != "hi   " {
		t.Errorf("fitW pad = %q", got)
	}
	if got := fitW("📋📋📋", 5); displayWidth(got) != 5 {
		t.Errorf("fitW must land on the exact width even when a wide character doesn't fit: %q", got)
	}
	if got := midTrunc("https://host.ts.net/aaaaaaaaaaaaaaaa/file.pdf", 24); utf8.RuneCountInString(got) != 24 ||
		!strings.HasPrefix(got, "https://host") || !strings.HasSuffix(got, "le.pdf") {
		t.Errorf("midTrunc = %q", got)
	}
	if cleanPath(`/a/my\ file.txt `) != "/a/my file.txt" || cleanPath(`"/a/b c"`) != "/a/b c" {
		t.Error("cleanPath should undo a terminal's quoting")
	}
}

// "Incoming messages become … a pane in tshare tui": the last few, newest
// first, one row each, with nothing a stranger typed reaching the terminal.
func TestTUIShowsMeshMessages(t *testing.T) {
	r := newRig(t, 30, 110)
	if len(recentMesh(3)) != 0 || strings.Contains(r.frame().all(), "MESH") {
		t.Fatal("no messages: no pane")
	}
	dir := filepath.Join(os.Getenv("HOME"), ".tshare", "rns")
	os.MkdirAll(dir, 0o700)
	now := time.Now().Format(time.RFC3339)
	var log strings.Builder
	log.WriteString(`{"time":"` + now + `","from":"` + strings.Repeat("a", 32) + `","name":"old","text":"first","verified":true}` + "\n")
	log.WriteString("not json\n")
	log.WriteString(`{"time":"` + now + `","from":"` + strings.Repeat("b", 32) + `","name":"Alice","title":"hi","text":"evil \u001b[2J\u202ehere\nsecond line","verified":true}` + "\n")
	log.WriteString(`{"time":"2020-01-02T12:00:00Z","from":"` + strings.Repeat("c", 32) + `","text":"who?"}` + "\n")
	os.WriteFile(filepath.Join(dir, "messages.jsonl"), []byte(log.String()), 0o600)

	r.mesh = recentMesh(2)
	if len(r.mesh) != 2 || r.mesh[0].From[0] != 'c' || r.mesh[1].Name != "Alice" {
		t.Fatalf("recentMesh(2) = %+v", r.mesh)
	}
	scr := r.frame().all()
	for _, want := range []string{"MESH", "Jan 2  <cccccccc…> (unverified): who?", "  Alice: hi — evil [2J here second line"} {
		if !strings.Contains(scr, want) {
			t.Errorf("the pane should show %q:\n%s", want, scr)
		}
	}
	if strings.Contains(r.out.String(), "\x1b[2J") || strings.Contains(r.out.String(), "\u202e") {
		t.Error("a control sequence from a message reached the terminal")
	}
	r.click("mesh:1")
	if len(r.copied) != 1 || r.copied[0] != strings.Repeat("b", 32) {
		t.Errorf("clicking a message copied %q, want the sender's address", r.copied)
	}
}
