//go:build unix && !notui

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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
	if r.keys("c", " "); r.step != 3 || r.mode != "" {
		t.Errorf("a call needs nothing: space should go on: step %d, mode %q", r.step, r.mode)
	}
}

// Step 1, the platform: how far the link reaches is one of three, and the
// LAN, the mesh and the passkeys go with any of them. Every row has a letter:
// its flag's (t, l), r or k and a letter for the mesh and the passkeys.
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
		{"t", "tailnet"}, {"l", "local"}, {"t", "tailnet"}, {"t", "tailnet"}, {"i", ""}, // one of three: its letter again changes nothing
		{"a", "lan"}, {"a", ""}, // the LAN beside it: on unless it's turned off
		{"kl", "k-lock"}, {"kt", "k-lock, k-trust 1x,10m"}, {"kt", "k-lock, k-trust 5x,1d"},
		{"kl", "k-trust 5x,1d"}, // a letter after a stepped value is the next row
		{"rt", "r-trust 1x,10m, k-trust 5x,1d"}, {"rtrt", "k-trust 5x,1d"},
		{"rt3x,2h\r", "r-trust 3x,2h, k-trust 5x,1d"}, {"rtrtrt", "k-trust 5x,1d"}, // digits after a stepped value type one: as in step 3
		{"rsalice\r", "r-send alice, k-trust 5x,1d"}, {"rnbob\r", "r-send alice, r-notify bob, k-trust 5x,1d"},
		{"koalice,bob\r", "r-send alice, r-notify bob, k-only alice,bob, k-trust 5x,1d"},
	} {
		r.keys(typed(c.keys)...)
		if got := on(); got != c.want || r.mode != "" {
			t.Fatalf("after %q the platform is %q (mode %q), want %q", c.keys, got, r.mode, c.want)
		}
	}
	// the picture under the rows: a line for each way in
	scr := r.frame().all()
	for _, want := range []string{" i  (•) internet", " rs [✓] send the link", " kt [✓] trust a device", "alice · send the link over Reticulum", "you ━┳━", "internet ━", "anyone with the link",
		"this network ━", "the link goes to alice", "its alerts go to bob", "only alice,bob get in", "becomes a trusted device (5x,1d)"} {
		if !strings.Contains(scr, want) {
			t.Errorf("step 1 should show %q:\n%s", want, scr)
		}
	}
	// LAN only is the LAN: the row beside it has nothing to add
	if r.keys("l", "a"); !r.opt("local").on || !r.opt("lan").on || !strings.Contains(r.status, "LAN only is the LAN already") {
		t.Errorf("LAN as well, on LAN only: %q", r.status)
	}
	if scr = r.frame().all(); !strings.Contains(scr, "you ━┳━ 🏠 this network") || strings.Contains(scr, "🌍 internet ━") {
		t.Errorf("LAN only should leave the internet out of the picture:\n%s", scr)
	}
	// a row that is a one-letter flag has that letter, and a click is the row's key
	if r.key("t"); !r.opt("tailnet").on || r.opt("local").on || !strings.Contains(r.frame().all(), " t  (•) tailnet") {
		t.Error("t is -t in step 1 too, and its row shows it")
	}
	if r.click("p:internet"); r.opt("tailnet").on || r.opt("local").on {
		t.Error("a click on internet should put the link back on the internet")
	}
	// a letter that is no row of the step is its flag, as in step 3
	if r.key("p"); r.mode != "edit" || r.editID != "password" {
		t.Errorf("p is -p in step 1 too: mode %q, editing %q", r.mode, r.editID)
	}
	// and a digit is nothing here: it says where digits are
	r.key("\x1b")
	if r.key("3"); r.opt("local").on || !strings.Contains(r.status, "every row has a letter") {
		t.Errorf("a digit in step 1: %q", r.status)
	}
	// the keys of the shares screen stay there
	if r.key("D"); !strings.Contains(r.status, "shares screen") || r.busy != "" {
		t.Errorf("D belongs to the shares screen: %q", r.status)
	}
}

// Step 2, the type of share: one of them, by its letter — and whatever it is
// of (a path, a URL, a command, a name) is asked for when it can't do without.
func TestStepsTypeOfShare(t *testing.T) {
	_, file, site, plain := stepsRig(t, 2)
	for _, c := range []struct{ keys, kind, want string }{
		{"f" + file + "\r", "files", file},
		{"f" + plain + "\r", "files", plain},
		{"b" + site + "\r", "site", "host " + site},                       // a folder that is a site: hosted as what it is
		{"b" + plain + "\r", "site", "--site " + plain},                   // any other folder: served as one
		{"slocalhost:8000\r", "server", "--server http://localhost:8000"}, // s is -s: the row's letter is its flag's
		{"anpm start\r", "app", "run -- npm start"},
		{"dhttps://example.com/talk.mp4\r", "download", "https://example.com/talk.mp4"}, // here d is the row, not -d
		{"u", "inbox", "--upload"},
		{"uu" + plain + "\r", "inbox", "--upload " + plain}, // its letter again: the folder it fills
		{"h", "hub", "--hub"},
		{"m", "room", "--room"},
		{"mmstandup\r", "room", "--room standup"},
		{"c", "call", "--call"},
		{"o", "ollama", "--ollama"},
		{"i", "blackhole", "--blackhole"}, // the rarer types have no letter of their own: the key of their flag
		{"g", "game", "--gamelink"},
		{"-da", "dashboard", "--dashboard"},
		{"uc", "call", "--call"},              // one at a time: the last one picked
		{"ce", "call", "--expires 1h --call"}, // a letter that is no row of the step is its flag: e is -e
	} {
		r, _, _, _ := stepsRig(t, 2)
		r.keys(typed(c.keys)...)
		if got := strings.Join(r.argv(), " "); r.kind().id != c.kind || got != c.want || r.mode != "" || r.step != 2 {
			t.Errorf("after %q: a %s, `tshare %s` (mode %q, step %d) — want a %s, `tshare %s`", c.keys, r.kind().id, got, r.mode, r.step, c.kind, c.want)
		}
	}
	// the screen: the type that is picked, what it is of, and what that turned out to be
	r, _, _, _ := stepsRig(t, 2)
	r.keys(typed("b" + site + "\r")...)
	scr := r.frame().all()
	for _, want := range []string{" f ( ) files", " b (•) website", " o ( ) ollama", "( ) blackhole i", "🌐 blog", "a folder · 1 thing in it · static", "b changes it", "$ tshare host "} {
		if !strings.Contains(scr, want) {
			t.Errorf("step 2 should show %q:\n%s", want, scr)
		}
	}
	// a folder stays when it turns from a site into files; it isn't a call's
	if r.key("f"); r.kind().id != "files" || r.target != site || r.mode != "" || strings.Join(r.argv(), " ") != site {
		t.Errorf("files, of the same folder: a %s of %q (mode %q): %v", r.kind().id, r.target, r.mode, r.argv())
	}
	if r.key("c"); r.subject() != "" || strings.Join(r.argv(), " ") != "--call" {
		t.Errorf("a call is of nothing: %v", r.argv())
	}
	// a type that can't do without is asked for it at once; ⏎ on nothing leaves it missing
	if r.key("a"); r.mode != "edit" || !strings.Contains(r.frame().line(24), "app — the command, like npm start:") {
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
	r.keys(typed("f")...)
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
	r.keys(typed("t anpm start\r phunter2\r")...)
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
	r.keys("k", "t", " ", " ")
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
	if rows := r.platformRows(); len(rows) != 10 || rows[0].key != "i" || rows[9].key != "kt" {
		t.Errorf("step 1 should have ten rows, a letter each: %d", len(rows))
	}
	if rows := r.kindRows(); len(rows) != len(shareTypes) || rows[9].key != "o" || rows[10].key != "i" {
		t.Errorf("step 2 should list every type of share, ten of them by letter: %d rows", len(rows))
	}
}

// The rows of steps 1 and 2 have letters, and the letters keep to rules: one
// lower-case letter, its own in the step; the letter of the row's flag where
// that is one letter, so a key means on the screen what it means on the
// command line; never w, r or k, which are the steps, the mesh and the
// passkeys everywhere. The mesh and the passkeys are their flags' two keys.
func TestStepRowsHaveLetters(t *testing.T) {
	r, _, _, _ := stepsRig(t, 1)
	for step, rows := range map[int][]stepRow{1: r.platformRows(), 2: r.kindRows()} {
		seen := map[string]string{}
		for _, row := range rows {
			if row.key == "" {
				t.Errorf("step %d: %s has no key", step, row.name)
				continue
			}
			if other, dup := seen[row.key]; dup {
				t.Errorf("step %d: %s and %s are both %q", step, row.name, other, row.key)
			}
			seen[row.key] = row.name
			flag := r.find(strings.TrimPrefix(row.id, "o:"))
			if strings.HasPrefix(row.id, "k:") {
				flag = r.find(typeNamed(strings.TrimPrefix(row.id, "k:")).flag)
			}
			switch {
			case row.chip || strings.HasPrefix(row.id, "o:r-") || strings.HasPrefix(row.id, "o:k-"):
				if flag == nil || row.key != r.keyOf[flag].keys { // its flag's own keys: what they are in step 3 too
					t.Errorf("step %d: %s should have the keys of its flag, not %q", step, row.name, row.key)
				}
				continue
			case len(row.key) != 1 || row.key[0] < 'a' || row.key[0] > 'z':
				t.Errorf("step %d: %s should have one lower-case letter, not %q", step, row.name, row.key)
			case strings.Contains("wrk", row.key):
				t.Errorf("step %d: %s can't be %s: that key is the steps, the mesh or the passkeys", step, row.name, row.key)
			case flag != nil && flag.shortFlag() != "" && flag.shortFlag() != row.key:
				t.Errorf("step %d: %s is -%s on the command line, so it should be %s here, not %s", step, row.name, flag.shortFlag(), flag.shortFlag(), row.key)
			}
			// and the key is the row: pressed in a fresh screen, the row flips — or,
			// for the type the share already is, asks what it is of
			fresh, _, _, _ := stepsRig(t, step)
			if row.id == "p:internet" {
				fresh.opt("tailnet").on = true // so that internet has something to change
			}
			isOn := func() bool {
				rows := fresh.platformRows()
				if step == 2 {
					rows = fresh.kindRows()
				}
				for _, n := range rows {
					if n.id == row.id {
						return n.on
					}
				}
				t.Fatalf("step %d lost its row %s", step, row.id)
				return false
			}
			before := isOn()
			fresh.key(row.key)
			switch {
			case row.id == "k:files":
				if fresh.mode != "edit" || fresh.editID != "target" {
					t.Errorf("step %d: %s on the type it is should ask what it is of: mode %q", step, row.key, fresh.mode)
				}
			case isOn() == before:
				t.Errorf("step %d: %s didn't flip %s (%q)", step, row.key, row.name, fresh.status)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// The wizard plan (docs/wizard-plan.md), held to its numbers: the key for an
// option is its flag, and every row of the plan's cost table is a test with
// a fixed key budget.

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

// compRig is a TUI whose computers are made up.
type compRig struct {
	*rig
	list    []computer
	news    []newsLine
	why     error
	invited [][]string
	joiner  *joinedRec
	dead    bool
	ended   []string
}

func newCompRig(t *testing.T, h, w int) *compRig {
	c := &compRig{rig: newRig(t, h, w)}
	was := updateNow
	t.Cleanup(func() { updateNow = was })
	updateNow = &computerWork{Label: "update the iPhone's apps now", Doing: "updating the iPhone's apps", Any: func() bool { return true },
		Do: func(say func(string, ...any)) error {
			say("Demo: building and signing…")
			say("✓ Demo: built from its current source")
			return errors.New("the iPhone is locked: unlock it")
		}}
	c.news = []newsLine{{"⚠", "Demo opens until Thu 31 Dec 12:43: Xcode is signed out of your Apple ID: sign in again under Xcode › Settings › Apple Accounts"}}
	c.list = []computer{
		{Name: "desk", Self: true, Here: true, id: "ME", Parts: []computerPart{{Icon: "📱", Does: "builds and signs 1 iPhone app", Todo: "Xcode is signed out of your Apple ID"}, {Icon: "🔄", Does: "syncs Notes, Pictures"}}},
		{Name: "studio", id: "S1", Seen: time.Now().Add(-50 * time.Hour), Parts: []computerPart{{Icon: "🪞", Does: "keeps copies of what is shared here: 2 of 4"}}}}
	sf := &specialFolder{Prefix: "tshare-ios-", Label: "tshare iPhone apps", Offer: "keep your iPhone's apps signed and up to date",
		Needs: "a Mac with Xcode, signed in to the same Apple ID, and the iPhone connected to it by cable once"}
	c.seams = compSeams{
		look: func() ([]computer, []newsLine) { return c.list, c.news },
		offer: func() ([]joinFolder, error) {
			return []joinFolder{{sf.Label, "/shared", sf}, {"Notes", "/data/Notes", nil}, {"My Pictures", "/data/My Pictures", nil}}, c.why
		},
		invite: func(paths []string) (stateRec, error) {
			c.invited = append(c.invited, paths)
			return stateRec{ID: "inv", URL: "https://a-machine.tail12345.ts.net/Zb3kPq0aXr7LmN2vZb3kPq0aXr7LmN2v/"}, nil
		},
		joined: func(string) (joinedRec, bool) {
			if c.joiner == nil {
				return joinedRec{}, false
			}
			return *c.joiner, true
		},
		alive: func(string) bool { return !c.dead },
		end:   func(id string) error { c.ended = append(c.ended, id); return nil },
	}
	return c
}

// settle lets whatever runs on the side report back.
func (c *compRig) settle() {
	c.t.Helper()
	for c.busy != "" || c.comp.reading {
		select {
		case done := <-c.post:
			done()
		case <-time.After(5 * time.Second):
			c.t.Fatal("it never came back: " + c.busy)
		}
	}
}

func (c *compRig) shows(when string, wants ...string) string {
	c.t.Helper()
	scr := c.frame().all()
	for _, want := range wants {
		if !strings.Contains(scr, want) {
			c.t.Errorf("%s: it should show %q:\n%s", when, want, scr)
		}
	}
	return scr
}

// The other route of tshare -w: P is your computers, and a adds one in three
// steps. Every screen says what it is waiting for, and nothing is cut short.
func TestTUIComputers(t *testing.T) {
	c := newCompRig(t, 30, 80)
	c.key("w")
	c.shows("step 1", "not a share? your computers", "⏎ Nothing to share yet: files needs a file or folder")
	c.key("P")
	c.shows("at first", "YOUR COMPUTERS", "asking them…")
	c.settle()
	c.shows("the list", "⚠ Demo opens until Thu 31 Dec 12:43", "Xcode › Settings › Apple Accounts", "● desk", "this one", "○ studio", "last seen 2d2h ago",
		"keeps copies of what is shared here: 2 of 4", "a  add a computer", "u  update the iPhone's apps now", "$ tshare computers")

	// u is done where it can be watched
	c.key("u")
	(<-c.post)()
	c.shows("updating", "HAPPENING NOW", "Demo: building and signing… 0s", "⏳ updating the iPhone's apps… 0s")
	c.settle()
	c.shows("updated", "WHAT WAS DONE", "built from its current source", "✗ the iPhone is locked: unlock it")

	// what it is for
	c.key("a")
	c.settle()
	c.shows("step 1 of adding", "▶ 1 WHAT IT IS FOR", "i [✓] iPhone apps", "n [ ] Notes", "m [ ] My Pictures", "THERE IT TAKES Syncthing, running; a Mac with Xcode", "$ tshare computers add --iphone")
	c.keys("i", " ")
	c.shows("nothing ticked", "tick at least one")
	c.keys("i", "m")
	c.shows("two ticked", "$ tshare computers add --iphone '/data/My Pictures'", "iPhone apps, My Pic")
	c.key(" ")
	c.shows("making it", "⏳ making the command")
	c.settle()

	// the command, whole, copied, and waited for
	if got := fmt.Sprint(c.invited); got != "[[/shared /data/My Pictures]]" {
		t.Errorf("the invite is for what was ticked: %s", got)
	}
	cmd := "curl -fsS https://a-machine.tail12345.ts.net/Zb3kPq0aXr7LmN2vZb3kPq0aXr7LmN2v/join.sh | sh"
	if len(c.copied) != 1 || c.copied[0] != cmd {
		t.Errorf("it should be copied: %q", c.copied)
	}
	scr := c.shows("waiting", "▶ 2 ONE COMMAND THERE", "Run this on the other computer", "waiting for that computer… 0s · good once", "puts tshare there", "nothing to accept on", "starts to sync iPhone apps, My Pictures")
	if whole := strings.NewReplacer("\n", "", " ", "").Replace(scr); !strings.Contains(whole, strings.ReplaceAll(cmd, " ", "")) {
		t.Errorf("the command should be there in full:\n%s", scr)
	}
	c.key(" ")
	c.shows("impatient", "it goes on by itself")
	// left alone, it is still there
	c.key("\x7f")
	c.shows("left waiting", "the computer being added")
	c.key("a")
	c.shows("back again", "waiting for that computer")

	// it joins: found, in touch, and what is left to do there
	c.joiner = &joinedRec{Share: "inv", Name: "couch", ID: "C1", At: time.Now()}
	c.compTick()
	c.shows("joined", "▶ 3 IT JOINS", "What is happening on couch", "the two are finding each other", "waiting for it to say what it can do")
	c.settle()
	c.list = append(c.list, computer{Name: "couch", id: "C1", Here: true, Parts: []computerPart{{Icon: "📱", Todo: "no iPhone is paired with it yet"}}})
	c.compLook()
	c.settle()
	c.shows("in touch", "it is in touch with this computer", "still to do there: no iPhone is paired with it yet", "My Pictures syncs")
	c.list[2].Parts[0] = computerPart{Icon: "📱", Does: "signs the iPhone apps when the others can't"}
	c.compLook()
	c.settle()
	c.shows("ready", "✓  iPhone apps: signs the iPhone apps when the others can't")
	c.key(" ")
	c.shows("done", "COMPUTERS 3", "● couch")
	c.key("\x7f")
	if c.comp.on || c.step != 1 {
		t.Errorf("⌫ goes back to where P was pressed: on %v, step %d", c.comp.on, c.step)
	}
}

func TestTUIComputersWhenItCannotGoOn(t *testing.T) {
	c := newCompRig(t, 30, 80)
	c.why = errors.New("adding a computer goes by Syncthing, which isn't on this one yet: brew install syncthing && brew services start syncthing")
	c.keys("P", "a")
	c.settle()
	c.shows("no Syncthing", "⚠ Adding a computer goes by Syncthing", "brew services start syncthing")
	if c.key(" "); len(c.invited) != 0 || !strings.Contains(c.status, "✗") {
		t.Errorf("space can't go on: %q", c.status)
	}
	c.why = nil
	c.keys("\x7f", "a")
	c.settle()
	c.key(" ")
	c.settle()
	c.key("x")
	c.settle()
	if fmt.Sprint(c.ended) != "[inv]" || c.comp.step != 0 || !strings.Contains(c.status, "doesn't work any more") {
		t.Errorf("x ends the invite: %v, step %d, %q", c.ended, c.comp.step, c.status)
	}
	c.key("a")
	c.settle()
	c.key(" ")
	c.settle()
	c.dead = true
	c.compTick()
	c.shows("run out", "That command has run out", "a make a new one")

	// quitting in the middle of something says so
	c.keys("\x7f", "u", "\x1b")
	if c.action != "" || !strings.Contains(c.frame().line(30), "Still updating the iPhone's apps") {
		t.Errorf("esc should ask first: %q %q", c.action, c.frame().line(30))
	}
	c.key("n")
	c.settle()
}

// Every place to click on these screens does what the key shown beside it does.
func TestTUIComputersByMouse(t *testing.T) {
	c := newCompRig(t, 40, 100)
	c.frame()
	c.click("computers")
	c.settle()
	c.click("c:add")
	c.settle()
	c.click("c:pick:/data/Notes")
	c.click("c:next")
	c.settle()
	if fmt.Sprint(c.invited) != "[[/shared /data/Notes]]" {
		t.Errorf("clicked: %v", c.invited)
	}
	c.click("c:copy")
	c.click("c:back")
	c.click("c:add")
	c.click("c:end")
	c.settle()
	if len(c.ended) != 1 || c.comp.step != 0 {
		t.Errorf("ended %v, step %d", c.ended, c.comp.step)
	}
	c.click("c:update")
	c.settle()
	c.click("copycmd")
	if got := c.copied[len(c.copied)-1]; got != "tshare computers" {
		t.Errorf("C copies the command of the screen: %q", got)
	}
	c.click("c:back")
	if c.comp.on {
		t.Error("back should leave the screen")
	}
}

// Before anything is shared, a line says in words what ⏎ will do.
func TestTUISaysWhatEnterDoes(t *testing.T) {
	for args, want := range map[string]string{
		"/tmp/report.pdf":                       "Shares /tmp/report.pdf · for anyone with the link · for 15 days",
		"-p x -e 1d /tmp/report.pdf":            "Shares /tmp/report.pdf · for anyone with the link and the password · for 1d",
		"-t --lan=false -p x /tmp/report.pdf":   "Shares /tmp/report.pdf · for your tailnet, with the password · for 15 days",
		"-l -e never --persist /tmp/report.pdf": "Shares /tmp/report.pdf · for this network only · until you stop it, also after a reboot",
		"--site /tmp":                           "Puts /tmp online as a website · for anyone with the link · until you stop it",
		"-s http://localhost:3000":              "Opens the server at http://localhost:3000 · for anyone with the link",
		"--call":                                "Opens a video call · for anyone with the link",
		"-u":                                    "Makes a link others upload to",
	} {
		r := newRig(t, 24, 120, strings.Fields(args)...)
		if scr := r.frame().all(); !strings.Contains(scr, "⏎ "+want) {
			t.Errorf("tshare %s should say %q:\n%s", args, want, scr)
		}
	}
	if scr := newRig(t, 24, 120).frame().all(); strings.Contains(scr, "⏎ Nothing") {
		t.Errorf("with nothing picked yet the shares screen has nothing to say:\n%s", scr)
	}
}
