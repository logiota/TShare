//go:build unix && !notui

package main

// `tshare tui`: everything at a glance in the terminal, by keyboard or mouse.
// There is no cursor: everything on the screen has a key of its own, shown
// beside it. A flag's key is the flag (p is -p, k t is --k-trust); what isn't
// a flag has a capital, a digit or a sign (D the dashboard, 1 the first
// share, $ the command line).
//
//   - every running share on one line: an emoji for each address it answers on
//     (click one to copy that link), its expiry, and open / QR / stop;
//   - a new share started right there: its target and the options people
//     reach for;
//   - the dashboard and the reboot-restore agent as switches in the header.
//
// `tshare -w` (--webwiz), or w on that screen, builds any share in three
// steps, a screen each: the platform, the type of share, its options. Space
// is next.
//
// A frame is rows of cells placed at explicit columns. A cell with an id is a
// widget: mouse hit-testing and drawing both read that one
// list, so they can't disagree about what is where — and because every cell
// is positioned on its own, an emoji a terminal draws wider or narrower than
// expected can't shift the click targets after it.
//
// Stdlib only (raw mode via stty). Shares it starts are detached `tshare -b`
// processes, so quitting takes nothing down. Without a terminal it prints the
// same information as text. Optional — build with -tags notui to leave it out.

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

func init() {
	register(func(args []string) { runTUI(args, false) }, "tui", "ui")
	register(func(args []string) { runTUI(args, true) }, "webwiz", "wiz")
}

func runTUI(args []string, wizard bool) {
	b := newBuilder(args)
	if !isatty(os.Stdin) || !isatty(os.Stdout) {
		if wizard {
			b.printChecklist(os.Stdout)
		} else {
			printGlance(os.Stdout)
		}
		return
	}
	u := newTUI(b, wizard)
	action, err := u.run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "tshare tui: %v\n", err)
		os.Exit(1)
	}
	switch action {
	case "run": // in this terminal, in the foreground: become the share
		fmt.Printf("$ %s\n", b.commandLine(true))
		exe, err := os.Executable()
		if err == nil {
			err = syscall.Exec(exe, append([]string{"tshare"}, b.argv()...), os.Environ())
		}
		fmt.Fprintf(os.Stderr, "tshare: could not start: %v\n", err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------------------
// no terminal: the same information as text

// printGlance lists the running shares with every link each answers on.
func printGlance(out io.Writer) {
	shares := liveShares()
	if len(shares) == 0 {
		fmt.Fprintln(out, "tshare — nothing shared right now")
	} else {
		fmt.Fprintf(out, "tshare — %d running\n", len(shares))
	}
	for _, r := range shares {
		fmt.Fprintf(out, "\n%s (%s, %s) · id %s\n", dashName(r), r.Mode, expiryText(r), r.ID)
		for _, l := range shareLinks(r) {
			fmt.Fprintf(out, "  %s %-9s %s\n", l.Icon, l.Label, l.URL)
		}
	}
	if mesh := recentMesh(3); len(mesh) > 0 {
		fmt.Fprintln(out, "\nmesh messages (tshare rns listen):")
		for _, m := range mesh {
			fmt.Fprintf(out, "  %s\n", m.line(time.Now()))
		}
	}
	fmt.Fprintln(out, "\nRun `tshare tui` in a terminal for the interactive view.")
}

func expiryText(r stateRec) string {
	if r.Expires.IsZero() {
		return "never expires"
	}
	return humanDur(time.Until(r.Expires)) + " left"
}

// ---------------------------------------------------------------------------
// the frame: rows of cells; a cell with an id is a widget

type cell struct {
	text string // what's drawn (may carry colour)
	w    int    // columns it occupies; the next cell starts w columns on
	id   string // widget id; "" for decoration
	act  func() // a click, or its key
}

type row []cell

func rowWidth(cells []cell) int {
	n := 0
	for _, c := range cells {
		n += c.w
	}
	return n
}

// spread puts left cells at the left edge and right cells at the right one.
func spread(width int, left, right []cell) row {
	gap := width - rowWidth(left) - rowWidth(right)
	if gap < 0 {
		gap = 0
	}
	return append(append(append(row{}, left...), cell{w: gap}), right...)
}

// placed is a widget with where the last frame put it.
type placed struct {
	cell
	region int // 0 header, 1 body (scrolls), 2 footer
	line   int // within its region
	x      int // first column, 1-based
}

const (
	tuiFootRows = 3 // a rule, the command, and one line of what just happened
	tuiMinW     = 60
	tuiMinH     = 10
)

type tui struct {
	*builder
	wizard  bool
	findWas int // the step the finder was opened from: it goes back there
	shares  []stateRec
	mesh    []meshMsg // the last messages tshare rns listen received, newest first
	dash    dashboardCtl
	dashOn  bool
	dashAt  stateRec
	dashPW  string

	scroll   int  // first visible body line
	step     int  // 0: the shares; 1-3: the steps of a new one
	stepWas  int  // the step w folded away
	thenNext bool // the target is being asked for by space: once given, on to the next step
	asked    bool // …and it has been, on this visit to the step: space again goes on without one
	filter   string

	mode       string // "", "edit", "filter", "confirm", "overlay"
	editID     string // what's being typed: "target" or an option name
	editBuf    string
	prompt     string
	yes        func()
	overlay    []string
	overlayTop int
	pasting    bool
	pasteBuf   string

	comp  compScreen // the computers screen
	seams compSeams
	alarm []newsLine // what is wrong on it, for the shares screen

	status string
	busy   string
	since  time.Time // …and since when
	action string    // set to leave the loop: "run", "quit"
	post   chan func()

	keyOf  map[*option]shortcut // what to type for each option (catalog.go)
	armed  string               // an option whose preset was just stepped: digits now type a value
	picked string               // the share a digit just copied from: o, q, x now act on it
	again  struct {             // the last key, and how often it's been pressed in a row
		key string
		n   int
	}
	group    string   // a kind's letter and what was typed after it: "k", then "kt" is --k-trust
	lastCopy struct { // the link a digit copied last, so pressing it again moves on
		id string
		i  int
	}
	hinted  map[string]bool // old keys (s, q) already explained this session
	genPW   string          // a password minted here: copied with the link when the share starts
	started string          // the command at launch: once it's changed, Esc asks before quitting

	color bool
	osc52 bool // copy through the terminal (OSC 52): the only way over SSH

	// seams, so a test can drive it without a terminal or a clipboard
	out      io.Writer
	size     func() (rows, cols int)
	copyFn   func(text string) bool
	openFn   func(link string)
	launchFn func(argv []string) (stateRec, error)
	liveFn   func() []stateRec
	meshFn   func() []meshMsg
	dashFn   func(on bool) error // start or stop the dashboard
	agentFn  func(on bool) error // install or remove the login agent

	// the last frame: what is where
	W, H             int
	head, body, foot []row
	widgets          []placed
}

func newTUI(b *builder, wizard bool) *tui {
	u := &tui{builder: b, wizard: wizard,
		post:  make(chan func(), 16),
		color: os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb",
		osc52: os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "",
		out:   os.Stdout, size: termSize, copyFn: copyClipboard, openFn: openBrowser, launchFn: launchShare, liveFn: liveShares,
		meshFn: func() []meshMsg { return recentMesh(3) }, hinted: map[string]bool{}}
	u.dashFn, u.seams = u.dash.set, realSeams()
	u.agentFn = func(on bool) error {
		if on {
			return loginAgent.Install()
		}
		return loginAgent.Remove()
	}
	if wizard {
		u.step = 1
	}
	u.useBuilder(b)
	return u
}

var (
	shortcutOnce   sync.Once
	shortcutByName map[string]shortcut
)

// useBuilder makes b the share being built: at launch, and when a whole
// command is typed or pasted.
func (u *tui) useBuilder(b *builder) {
	u.builder, u.armed, u.genPW = b, "", ""
	shortcutOnce.Do(func() { // the flag set is fixed per binary: work the keys out once
		shortcutByName = map[string]shortcut{}
		for o, sc := range shortcuts(u.visibleOpts("")) {
			shortcutByName[o.primary] = sc
		}
	})
	u.keyOf = map[*option]shortcut{}
	for _, o := range u.visibleOpts("") {
		u.keyOf[o] = shortcutByName[o.primary]
	}
	if u.started == "" {
		u.started = b.commandLine(false)
	}
}

func (u *tui) reload() {
	u.shares = u.shares[:0]
	for _, r := range u.liveFn() {
		if r.Mode != "dashboard" {
			u.shares = append(u.shares, r)
		}
	}
	u.dashAt, u.dashPW, u.dashOn = u.dash.running()
	u.mesh = u.meshFn()
	u.alarm = slices.DeleteFunc(computerNews(), func(n newsLine) bool { return n.Mark != "⚠" })
}

// meshMsg is one line of ~/.tshare/rns/messages.jsonl, where tshare rns
// listen keeps what it received. Reading the file, not the module, keeps the
// terminal UI whole in a build without Reticulum.
type meshMsg struct {
	Time     string `json:"time"`
	From     string `json:"from"`
	Name     string `json:"name"`
	Title    string `json:"title"`
	Text     string `json:"text"`
	Verified bool   `json:"verified"`
}

// recentMesh is the last n messages, newest first, from the end of the file.
func recentMesh(n int) []meshMsg {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	f, err := os.Open(filepath.Join(home, ".tshare", "rns", "messages.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	const tail = 32 << 10
	if fi, err := f.Stat(); err == nil && fi.Size() > tail {
		f.Seek(fi.Size()-tail, io.SeekStart) // a cut first line fails to parse and is skipped
	}
	b, _ := io.ReadAll(io.LimitReader(f, tail))
	lines := strings.Split(string(b), "\n")
	var out []meshMsg
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		var m meshMsg
		if json.Unmarshal([]byte(lines[i]), &m) == nil && m.From != "" {
			out = append(out, m)
		}
	}
	return out
}

// line is the message as one row: when, who, what — with nothing in it a
// terminal would act on.
func (m meshMsg) line(now time.Time) string {
	when := ""
	if t, err := time.Parse(time.RFC3339, m.Time); err == nil {
		t = t.Local()
		when = t.Format("Jan 2")
		if y, d := t.YearDay(), now.YearDay(); y == d && t.Year() == now.Year() {
			when = t.Format("15:04")
		}
	}
	who := m.Name
	if who == "" && len(m.From) >= 8 {
		who = "<" + m.From[:8] + "…>"
	}
	if !m.Verified {
		who += " (unverified)"
	}
	text := m.Text
	if m.Title != "" {
		text = m.Title + " — " + text
	}
	return when + "  " + plainLine(who+": "+text)
}

// plainLine drops control and bidi characters and folds every run of space
// into one: text from a stranger, shown on one row.
func plainLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// ---------------------------------------------------------------------------
// cells

func (u *tui) c(code, s string) string {
	if !u.color || code == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (u *tui) text(style, s string) cell { return cell{text: u.c(style, s), w: displayWidth(s)} }

func (u *tui) textW(style, s string, w int) cell { return cell{text: u.c(style, fitW(s, w)), w: w} }

// widget is a cell that does something: by its key, shown beside it, or by a
// click. There is no cursor to move onto it.
func (u *tui) widget(id, style, s string, w int, act func()) cell {
	return cell{text: u.c(style, fitW(s, w)), w: w, id: id, act: act}
}

// keyHint is the key of the control it follows, dimmed.
func (u *tui) keyHint(k string) cell { return u.text("2", " "+k) }

func tickBox(on bool) string {
	if on {
		return "[✓]"
	}
	return "[ ]"
}

func onStyle(on bool) string {
	if on {
		return "1"
	}
	return ""
}

// tuiQuick are the options most people want, kept in view above the full list.
var tuiQuick = []struct{ name, label string }{
	{"persist", "survive reboots"}, {"password", "password"}, {"expires", "expires"},
	{"root", "publish at the root"}, {"tailnet", "tailnet only"}, {"local", "local network only"},
	{"allow-upload", "visitors can upload"}, {"once", "one download"},
}

// optPresets are the common values of a value flag: its key steps through
// them (e e is --expires 1d), and the mouse picks one as a chip.
var optPresets = map[string][]string{
	"expires":           {"1h", "1d", "1w", "30d", "never"},
	"max":               {"1", "3", "10"},
	"max-rate":          {"1M", "5M", "20M"},
	"ban":               {"24h", "7d", "never"},
	"ollama-max-tokens": {"10000", "50000", "200000"},
	"on-demand":         {idleDefault, "10m", "never"},
	"r-trust":           {trustDefault, "5x,1d"},
	"k-trust":           {trustDefault, "5x,1d", "1d"},
}

func (u *tui) shown(o *option) string {
	if o.secret {
		return "••••••"
	}
	return o.value
}

// ---------------------------------------------------------------------------
// building a frame

func (u *tui) buildHead() []row {
	if u.comp.on {
		return u.compHead()
	}
	if u.step > 0 {
		return u.buildStepper()
	}
	left := []cell{u.text("1;36", " tshare"), u.text("2", " v"+version)}
	var right []cell
	if loginAgent != nil && runtime.GOOS == "darwin" {
		on := loginAgent.Installed()
		right = append(right, u.widget("agent", onStyle(on), tickBox(on)+" restore after reboot", 24, u.toggleAgent),
			u.keyHint("A"), u.text("", "  "))
	}
	right = append(right, u.widget("dash", onStyle(u.dashOn), tickBox(u.dashOn)+" dashboard", 13, u.toggleDash), u.keyHint("D"))
	if u.dashOn {
		right = append(right, u.text("", " "), u.widget("dash:link", "", "📋", 3,
			func() { u.copy(u.dashAt.URL, "dashboard link") }))
		if u.dashPW != "" {
			right = append(right, u.widget("dash:pw", "", "🔑", 3, func() { u.copy(u.dashPW, "dashboard password") }))
		}
		right = append(right, u.text("2", "0")) // the emoji before it brings the space
	}
	right = append(right, u.text("", " "))
	if rowWidth(left)+rowWidth(right) > u.W {
		left = left[:1] // tight: the switches matter more than the version
	}
	return []row{spread(u.W, left, right)}
}

// buildBody is everything between the header and the command, with no blank
// rows: the shares and the start of a new one — or, once that is being built
// in earnest, the step it has reached.
func (u *tui) buildBody() []row {
	if u.comp.on {
		return u.compBody()
	}
	if u.step > 0 {
		return u.buildStep()
	}
	W := u.W
	var rows []row
	shares := []cell{u.text("1;35", " SHARES"), u.text("2", fmt.Sprintf(" %d", len(u.shares)))}
	if len(u.shares) == 0 {
		rows = append(rows, row{shares[0], u.text("2", "  nothing shared yet — space sets a target, then ⏎ shares it")})
	} else {
		rows = append(rows, spread(W, shares,
			[]cell{u.text("2", u.fit(W-12, "1-9 copy its link · then o open · q qr · x stop ", "1-9 copy · then o q x "))}))
	}
	for i, r := range u.shares {
		rows = append(rows, u.shareRow(i, r))
	}
	if len(u.mesh) > 0 {
		rows = append(rows, spread(W,
			[]cell{u.text("1;35", " MESH"), u.text("2", " received by tshare r listen")},
			[]cell{u.text("2", u.fit(W-34, "M copies who sent it · again for the next ", "M copies who sent it "))}))
		now := time.Now()
		for i, m := range u.mesh {
			rows = append(rows, row{u.text("", "   "), u.widget(fmt.Sprintf("mesh:%d", i), "", m.line(now), max(1, W-4),
				func() { u.copy(m.From, "address") })})
		}
	}

	// the new share: its heading and its target are one row
	var mode []cell
	if u.isDirTarget() {
		site := u.kind().id == "site"
		label := tickBox(site) + " website mode"
		if u.stack != "" {
			label += " (" + u.stack + ")"
		}
		mode = []cell{u.widget("host", onStyle(site), label, min(displayWidth(label), W/2), u.toggleHost),
			u.keyHint("H"), u.text("", " ")}
	}
	title := u.text("1;35", " NEW SHARE  ")
	tv, style, key := u.subject(), "", u.keyHint("space")
	if tv == "" {
		tv, style, key = u.fit(W-title.w-1, "space to type a file, folder or URL — or drop one onto this window",
			"space: a file, folder or URL — or drop one here", "space: a file, folder or URL"), "2", cell{}
	}
	tw := max(1, min(displayWidth(tv), W-title.w-rowWidth(mode)-key.w-2))
	rows = append(rows, spread(W, []cell{title, u.widget("target", style, tv, tw, u.editTarget), key}, mode))
	rows = append(rows, u.flow(u.quickCells(), 1)...)
	steps := "▸ any share in three steps: platform, type of share, options"
	rows = append(rows, row{u.text("", " "), u.widget("all", "", steps, min(displayWidth(steps), max(1, W-4)), u.toggleSteps), u.text("2", " w")},
		u.computersRow("▸ your computers: what each does for the others, and add one"))
	for _, n := range u.alarm {
		rows = append(rows, u.para([]cell{u.text(markStyle[n.Mark], "   "+n.Mark+" ")}, "1;33", n.Text)...)
	}
	return rows
}

// optName is an option as its row shows it: its box, its flag, and its value
// — or, until it has one, what kind of value it takes.
func (u *tui) optName(o *option) string {
	name := tickBox(o.on) + " " + o.label()
	switch {
	case o.isBool:
	case o.on:
		name += " " + u.shown(o)
	case o.hint != "":
		name += " " + o.hint
	}
	return name
}

// optCols is how wide the key and the name of an option row are: as wide as
// the longest of each, whatever the filter shows, so the columns stay put. A
// long value typed for one may widen the names, up to a point.
func (u *tui) optCols() (keyW, nameW int) {
	for _, o := range u.visibleOpts("") {
		keyW = max(keyW, displayWidth(u.keyOf[o].keys))
		nameW = max(nameW, displayWidth(u.optName(o)))
	}
	return keyW + 1, min(nameW, 40)
}

// visibleOpts are the options the screen offers: all but the ones a launch
// sets itself, narrowed by the filter.
func (u *tui) visibleOpts(filter string) []*option {
	f := strings.ToLower(filter)
	var out []*option
	for _, sec := range u.sections {
		for _, o := range u.opts {
			if o.section != sec || reservedFlags[o.primary] {
				continue
			}
			if f == "" || strings.Contains(strings.ToLower(strings.Join(o.names, " ")+" "+o.desc), f) {
				out = append(out, o)
			}
		}
	}
	return out
}

func (u *tui) shareRow(n int, r stateRec) row {
	id := "s:" + r.ID
	icons := []cell{u.text("", "   ")}
	if n < 9 { // its digit: copies its link, and then o, q, x are for it
		icons = []cell{u.text("2", " "+strconv.Itoa(n+1)+" ")}
	}
	for i, l := range shareLinks(r) {
		icons = append(icons, u.widget(id+":"+strconv.Itoa(i), "", l.Icon, 3, func() { u.copy(l.URL, l.Label) }))
	}
	buttons := []cell{
		u.widget(id+":open", "", "[open]", 6, func() { u.open(r.URL) }), u.text("", " "),
		u.widget(id+":qr", "", "[qr]", 4, func() { u.showQR(r) }), u.text("", " "),
		u.widget(id+":stop", "31", "[stop]", 6, func() { u.askStop(r) }), u.text("", " "),
	}
	var badges []cell
	if r.Password {
		badges = append(badges, cell{text: "🔒", w: 3})
	}
	if isPersisted(r.ID) {
		badges = append(badges, cell{text: "🔁", w: 3})
	}
	when := "never"
	if !r.Expires.IsZero() {
		when = humanDur(time.Until(r.Expires)) + " left"
	}
	if r.Downloads > 0 {
		when += fmt.Sprintf(" · %d↓", r.Downloads)
	}
	// The icons and the buttons are what the row is for. Everything between
	// them is given up, in this order, as the window narrows: the link text,
	// then the expiry, then the badges; the name shrinks last.
	room := u.W - rowWidth(icons) - rowWidth(buttons)
	nameW := min(22, max(8, room-17-rowWidth(badges)))
	left := append(icons, u.textW("1", " "+dashName(r), nameW))
	var right []cell
	if room-nameW >= rowWidth(badges) {
		right = append(right, badges...)
	}
	if room-nameW-rowWidth(right) >= 17 {
		right = append(right, u.textW("2", when, 17))
	}
	right = append(right, buttons...)
	if urlW := u.W - rowWidth(left) - rowWidth(right) - 1; urlW >= 14 {
		left = append(left, u.widget(id+":url", "36", midTrunc(r.URL, urlW), urlW, func() { u.copy(r.URL, "link") }))
	}
	return spread(u.W, left, right)
}

func (u *tui) quickCells() [][]cell {
	var groups [][]cell
	for _, q := range tuiQuick {
		o := u.find(q.name)
		if o == nil {
			continue
		}
		id, keys := "q:"+q.name, u.text("2", " "+u.keyOf[o].keys)
		var cells []cell
		switch {
		case optPresets[q.name] != nil:
			cells = append(cells, u.widget(id, onStyle(o.on), q.label+":", displayWidth(q.label)+1, func() { u.editOpt(o) }))
			for _, p := range optPresets[q.name] {
				cells = append(cells, u.chip(id+"="+p, p, o, p))
			}
			if o.on && !slicesContains(optPresets[q.name], o.value) {
				cells = append(cells, u.chip(id+"="+o.value, o.value, o, o.value))
			}
			cells = append(cells, keys)
		case o.isBool:
			label := tickBox(o.on) + " " + q.label
			cells = append(cells, u.widget(id, onStyle(o.on), label, displayWidth(label), func() { u.toggleOpt(o) }), keys)
		default:
			label := tickBox(o.on) + " " + q.label
			if o.on {
				label += " " + u.shown(o)
			}
			cells = append(cells, u.widget(id, onStyle(o.on), label, displayWidth(label), func() { u.toggleOpt(o) }))
			if q.name == "password" && !o.on {
				cells = append(cells, u.text("", " "), u.widget(id+":gen", "", "[generate]", 10, u.generatePassword))
			}
			cells = append(cells, keys)
		}
		groups = append(groups, cells)
	}
	return groups
}

// chip is one preset of a value: click it to choose it, again to clear it.
func (u *tui) chip(id, label string, o *option, v string) cell {
	sel := o.on && o.value == v
	text, style := " "+label+" ", "2"
	if sel {
		text, style = "["+label+"]", "1;32"
	}
	return u.widget(id, style, text, displayWidth(text), func() {
		if sel {
			o.on, o.value, u.status = false, "", o.flag()+" off"
		} else {
			o.on, o.value, u.status = true, v, o.flag()+" "+v
		}
	})
}

func slicesContains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// flow lays groups of cells out left to right, wrapping between groups (a
// group wider than the window wraps between its cells).
func (u *tui) flow(groups [][]cell, indent int) []row {
	var rows []row
	cur := row{u.text("", strings.Repeat(" ", indent))}
	for _, g := range groups {
		if len(cur) > 1 && rowWidth(cur)+rowWidth(g) > u.W {
			rows = append(rows, cur)
			cur = row{u.text("", strings.Repeat(" ", indent))}
		}
		for _, c := range g {
			if len(cur) > 1 && rowWidth(cur)+c.w > u.W {
				rows = append(rows, cur)
				cur = row{u.text("", strings.Repeat(" ", indent))}
			}
			cur = append(cur, c)
		}
		if rowWidth(cur)+2 <= u.W {
			cur = append(cur, u.text("", "  "))
		}
	}
	return append(rows, cur)
}

func (u *tui) buildFoot(bodyH int) []row {
	W := u.W
	// The rule carries what would otherwise take the command's room: how far
	// the body is scrolled, and the three things to do with the command. The
	// command has the whole row under it.
	buttons := []cell{
		u.text("2", "─ "),
		u.widget("share", "1;32", "[⏎ Share]", 9, u.share), u.text("", " "),
		u.widget("runhere", "", "[! run here]", 12, func() { u.action = "run" }), u.text("", " "),
		u.widget("copycmd", "", "[C copy cmd]", 12, u.copyCmd), u.text("2", " ─"),
	}
	note := ""
	if len(u.body) > bodyH {
		from, to, of := u.scroll+1, min(u.scroll+bodyH, len(u.body)), len(u.body)
		note = u.fit(W-rowWidth(buttons)-2, fmt.Sprintf(" %d–%d of %d · scroll for more ", from, to, of), fmt.Sprintf(" %d–%d of %d ", from, to, of))
	}
	cmdW := max(1, W-4)
	cmd := row{u.text("1;32", " $ "), u.widget("cmd", "", fitW(u.commandLine(true), cmdW), cmdW, u.editCmd)}
	if u.comp.on { // there is no share to start there
		buttons = []cell{u.text("2", "─ "), u.widget("copycmd", "", "[C copy cmd]", 12, func() { u.compKey("C") }), u.text("2", " ─")}
		cmd = row{u.text("1;32", " $ "), u.textW("", u.compCommand(), cmdW)}
	}
	rule := append(row{u.text("2", strings.Repeat("─", max(0, W-displayWidth(note)-rowWidth(buttons)))), u.text("2", note)}, buttons...)

	// The line being typed shows its END when it's longer than the window:
	// that's where the cursor is. After it, the longest of the tails that fits.
	typing := func(label, value string, tails ...string) row {
		room := W - displayWidth(label) - 2
		cells := row{u.text("1;33", label), u.text("", tailW(value, max(1, room))), u.text("7", " ")}
		for _, t := range tails {
			if t != "" && rowWidth(cells)+displayWidth(t) <= W {
				return append(cells, u.text("2", t))
			}
		}
		return cells
	}
	var line row
	switch {
	case u.mode == "edit":
		what, shown := "target (a file, folder or URL)", u.editBuf
		kind := u.kind()
		switch {
		case u.editID == "cmd":
			what = "$"
		case u.step > 0 || u.chosen != "" || kind.id != "files": // a type was picked: ask for what it is of
			what = kind.name + " — " + kind.ask
		}
		if o := u.find(u.editID); u.editID != "target" && u.editID != "cmd" && o != nil {
			what = o.flag()
			if o.secret {
				shown = strings.Repeat("•", utf8.RuneCountInString(shown))
			}
		}
		tail, about := "   ⏎ ok · esc cancel", ""
		if o := u.find(u.editID); u.editID != "target" && u.editID != "cmd" && o != nil {
			about = "   " + o.short + " ·" + tail[2:]
		}
		switch {
		case u.editID == "target" && (kind.want == "path" || kind.want == "dir"):
			tail = "   tab completes · ⏎ ok · esc cancel"
		case u.editID == "password" && u.editBuf == "":
			tail, about = "   ⏎ on empty makes one up · esc cancel", ""
			if o := u.find("password"); o != nil && o.on {
				tail = "   ⏎ on empty removes it · esc cancel"
			}
		}
		line = typing(" "+what+": ", shown, about, tail)
	case u.mode == "filter":
		line = typing(" / ", u.editBuf, "   ⏎ ok · esc cancel")
	case u.mode == "find":
		tail := "   type letters of a flag's words · esc cancel"
		if m := finder(u.visibleOpts(""), u.editBuf); len(m) > 0 && u.editBuf != "" {
			tail = fmt.Sprintf("   %d fit · ⏎ takes %s · esc cancel", len(m), m[0].flag())
		}
		line = typing(" -", u.editBuf, tail)
	case u.mode == "confirm":
		line = row{u.textW("1;33", " "+u.prompt, W)}
	case u.busy != "":
		line = row{u.textW("33", " ⏳ "+u.busy+"… "+seconds(time.Since(u.since)), W)}
	case u.status != "":
		line = row{u.textW("", " "+u.status, W)}
		if more := "? keys · esc quit "; displayWidth(u.status)+displayWidth(more)+4 <= W {
			line = spread(W, []cell{u.text("", " "+u.status)}, []cell{u.text("2", more)})
		}
	case u.comp.on:
		line = row{u.textW("2", u.compLegend(), W)}
	case u.step == lastStep: // nothing has happened yet: how the keys of this step work
		line = row{u.textW("2", u.fit(W, " ⏎ share · ⌫ back · a letter is its flag: p is -p, -pe --persist, k t --k-trust · ? every key · esc quit",
			" ⏎ share · ⌫ back · a letter is its flag: p is -p · ? keys · esc quit",
			" ⏎ share · ⌫ back · ? keys · esc quit"), W)}
	case u.step > 0:
		line = row{u.textW("2", u.fit(W, " space next · ⌫ back · a letter ticks its row · any other letter is its flag: p is -p · ? every key · esc quit",
			" space next · ⌫ back · a letter is its row, or its flag · ? keys · esc quit",
			" space next · ⌫ back · ? keys · esc quit"), W)}
	default: // … how the keys work
		line = row{u.textW("2", u.fit(W, " letters are flags: p is -p, -pe --persist, k t --k-trust · ? every key · esc quit",
			" letters are flags: p is -p · ? every key · esc quit"), W)}
	}
	if says, ready := u.saying(); says != "" {
		style := "1;33"
		if ready {
			style = "1;32"
		}
		return []row{rule, append(row{u.text(style, " ⏎ ")}, u.textW("", capital(says), W-4)), cmd, line}
	}
	return []row{rule, cmd, line}
}

// saying is plainly, where there is a share being built.
func (u *tui) saying() (string, bool) {
	if u.comp.on {
		return "", false
	}
	return u.plainly()
}

// footRows: a rule, what ⏎ does when there is something to say of that, the
// command, and one line of what just happened.
func (u *tui) footRows() int {
	if says, _ := u.saying(); says != "" {
		return tuiFootRows + 1
	}
	return tuiFootRows
}

// layout builds the frame for the current state and terminal size, and
// records where every widget landed.
func (u *tui) layout() {
	u.H, u.W = u.size()
	u.head, u.body = u.buildHead(), u.buildBody()
	bodyH := u.bodyH()
	if u.scroll > len(u.body)-bodyH {
		u.scroll = len(u.body) - bodyH
	}
	if u.scroll < 0 {
		u.scroll = 0
	}
	u.foot = u.buildFoot(bodyH)
	u.widgets = u.widgets[:0]
	for region, rows := range [][]row{u.head, u.body, u.foot} {
		for li, r := range rows {
			x := 1
			for _, c := range r {
				if c.id != "" {
					u.widgets = append(u.widgets, placed{c, region, li, x})
				}
				x += c.w
			}
		}
	}
}

// fit is the longest of the texts that fits in w columns, or nothing.
func (u *tui) fit(w int, texts ...string) string {
	for _, t := range texts {
		if displayWidth(t) <= w {
			return t
		}
	}
	return ""
}

func (u *tui) bodyH() int { return max(1, u.H-len(u.head)-u.footRows()) }

func (u *tui) index(id string) int {
	for i := range u.widgets {
		if u.widgets[i].id == id {
			return i
		}
	}
	return -1
}

// vy is a widget's line in the whole document: header, then body, then footer.
func (u *tui) vy(w placed) int {
	switch w.region {
	case 0:
		return w.line
	case 1:
		return len(u.head) + w.line
	}
	return len(u.head) + len(u.body) + w.line
}

// ---------------------------------------------------------------------------
// drawing

func (u *tui) render() {
	u.layout()
	var b strings.Builder
	draw := func(y int, r row) {
		fmt.Fprintf(&b, "\x1b[%d;1H\x1b[2K", y)
		x := 1
		for _, c := range r {
			if x > u.W {
				break
			}
			if c.text != "" {
				fmt.Fprintf(&b, "\x1b[%d;%dH%s", y, x, c.text)
			}
			x += c.w
		}
	}
	switch {
	case u.W < tuiMinW || u.H < tuiMinH:
		b.WriteString("\x1b[2J")
		draw(1, row{u.text("", fmt.Sprintf(" tshare needs a window of at least %d×%d (this one is %d×%d)", tuiMinW, tuiMinH, u.W, u.H))})
	case u.mode == "overlay":
		b.WriteString("\x1b[2J")
		room := max(1, u.H-3)
		for i := 0; i < room && u.overlayTop+i < len(u.overlay); i++ {
			draw(i+2, row{u.textW("", "  "+u.overlay[u.overlayTop+i], u.W)})
		}
		foot := "  any key or click to close"
		if len(u.overlay) > room {
			foot = fmt.Sprintf("  ↓ ↑ space scroll (%d–%d of %d) · any other key closes",
				u.overlayTop+1, min(u.overlayTop+room, len(u.overlay)), len(u.overlay))
		}
		draw(u.H, row{u.textW("2", foot, u.W)})
	default:
		y := 1
		for _, r := range u.head {
			draw(y, r)
			y++
		}
		bodyH := u.bodyH()
		for i := 0; i < bodyH; i++ {
			if u.scroll+i < len(u.body) {
				draw(y, u.body[u.scroll+i])
			} else {
				draw(y, row{})
			}
			y++
		}
		for _, r := range u.foot {
			draw(y, r)
			y++
		}
	}
	io.WriteString(u.out, b.String())
}

// ---------------------------------------------------------------------------
// input

var mouseRe = regexp.MustCompile(`^\x1b\[<(\d+);(\d+);(\d+)([Mm])$`)

// parseMouse reads an SGR mouse report: button, 1-based column and row, and
// whether it is a press (as opposed to a release).
func parseMouse(k string) (btn, x, y int, press, ok bool) {
	m := mouseRe.FindStringSubmatch(k)
	if m == nil {
		return 0, 0, 0, false, false
	}
	btn, _ = strconv.Atoi(m[1])
	x, _ = strconv.Atoi(m[2])
	y, _ = strconv.Atoi(m[3])
	return btn, x, y, m[4] == "M", true
}

func (u *tui) key(k string) {
	switch { // a paste (or a file dropped on the window) arrives bracketed
	case k == "\x1b[200~":
		u.pasting, u.pasteBuf = true, ""
		return
	case k == "\x1b[201~":
		u.pasting = false
		u.paste(u.pasteBuf)
		return
	case u.pasting:
		u.pasteBuf += k
		return
	}
	btn, x, y, press, isMouse := parseMouse(k)
	switch u.mode {
	case "overlay": // scrolls if it's taller than the window; anything else closes it
		room := max(1, u.H-3)
		tall := len(u.overlay) > room
		switch {
		case !tall:
			if !isMouse || press {
				u.mode, u.overlay, u.overlayTop = "", nil, 0
			}
		case k == "\x1b[B" || k == "j" || isMouse && btn == 65:
			u.overlayTop = min(u.overlayTop+1, max(0, len(u.overlay)-room))
		case k == "\x1b[A" || k == "k" || isMouse && btn == 64:
			u.overlayTop = max(0, u.overlayTop-1)
		case k == "\x1b[6~" || k == " ":
			u.overlayTop = min(u.overlayTop+room, max(0, len(u.overlay)-room))
		case k == "\x1b[5~":
			u.overlayTop = max(0, u.overlayTop-room)
		case !isMouse || press:
			u.mode, u.overlay, u.overlayTop = "", nil, 0
		}
		return
	case "confirm":
		if isMouse {
			return
		}
		yes := u.yes
		u.mode, u.yes = "", nil
		if k == "y" || k == "Y" {
			yes()
		} else {
			u.status = "cancelled"
		}
		return
	case "edit", "filter":
		if !isMouse {
			u.textKey(k)
		}
		return
	case "find":
		if !isMouse {
			u.findKey(k)
		}
		return
	case "group":
		if !isMouse {
			u.groupKey(k)
		}
		return
	}
	if isMouse {
		switch {
		case btn == 64:
			u.scroll -= 3
		case btn == 65:
			u.scroll += 3
		case press && btn == 0:
			u.click(x, y)
		}
		return
	}
	if u.comp.on && u.compKey(k) {
		return
	}
	armed, picked := u.armed, u.picked
	u.armed, u.picked = "", ""
	if k == u.again.key {
		u.again.n++
	} else {
		u.again.key, u.again.n = k, 0
	}
	switch k {
	case "\x1b[A": // arrows scroll: there is no cursor to move
		u.scroll--
	case "\x1b[B":
		u.scroll++
	case "\x1b[5~":
		u.scroll -= u.bodyH() - 1
	case "\x1b[6~":
		u.scroll += u.bodyH() - 1
	case "\x1b[H", "\x1b[1~":
		u.scroll = 0
	case "\x1b[F", "\x1b[4~":
		u.scroll = len(u.body)
	case "\x1b[C", "\x1b[D", "\x1b[Z", "\t":
		u.status = "there's no cursor here: everything has its own key, shown beside it · ? lists them"
		if u.step > 0 {
			u.status = "there's no cursor here: space is the next step, ⌫ the one before · ? lists every key"
		}
	case " ": // on the shares screen, the target; in the steps, the next one
		if u.step > 0 {
			u.next()
		} else {
			u.editTarget()
		}
	case "\x7f", "\b":
		u.back()
	case "$":
		u.editCmd()
	case "\r", "\n":
		u.share()
	case "-":
		u.mode, u.editBuf, u.findWas = "find", "", u.step
		u.step, u.scroll = lastStep, 0 // the options are the last step: what fits is listed there
	case "/":
		if u.step != lastStep {
			u.step, u.scroll = lastStep, 0
		}
		u.editFilter()
	case "w": // -w on the command line opens the screen at the steps
		u.toggleSteps()
	case "!":
		u.action = "run"
	case "?":
		u.help()
	case "\x1b":
		u.escape()
	case "\x03", "\x04":
		u.action = "quit"
	default:
		digit := len(k) == 1 && k[0] >= '0' && k[0] <= '9'
		switch o := u.flagKey(k); {
		case u.pressRow(k): // steps 1 and 2: a letter is the row that shows it
		case armed != "" && digit: // after a preset: a value of your own
			if o := u.find(armed); o != nil {
				u.editOpt(o)
				u.editBuf = k
			}
		case digit && u.step > 0:
			u.status = "digits are for the shares (w shows them) · here every row has a letter, and a letter is its flag"
		case picked != "" && (k == "o" || k == "q" || k == "x"): // after a share's digit: --open, --qr, or stop, for it
			u.shareKey(picked, k)
		case k >= "1" && k <= "9":
			u.copyNth(int(k[0] - '1'))
		case k == "0":
			u.copyDash()
		case o != nil:
			u.pressFlag(o, k)
		case len(u.groupOpts(k)) > 0: // r, k: a kind of trust; its flags are one more letter
			u.mode, u.group = "group", k
			u.status = u.groupHint()
		case u.screenKey(k):
		case len(k) == 1 && unicode.IsLetter(rune(k[0])):
			u.status = "-" + k + " isn't a flag · press - and letters of a flag's name to find one"
		}
	}
}

// screenKey is a capital: something on the screen that isn't a flag of the
// share being built. It reports whether k was one.
func (u *tui) screenKey(k string) bool {
	if u.step > 0 && (k == "A" || k == "D" || k == "M" || k == "H") {
		u.status = k + " is a key of the shares screen · w shows it"
		return true
	}
	switch k {
	case "A":
		if loginAgent == nil || runtime.GOOS != "darwin" {
			u.status = "there's no login agent in this build"
			return true
		}
		u.toggleAgent()
	case "D":
		u.toggleDash()
	case "H":
		u.toggleHost()
	case "C":
		u.copyCmd()
	case "M":
		u.copyMesh()
	case "P":
		u.openComputers()
	default:
		return false
	}
	return true
}

// toggleHost is website mode: a folder served as a site (or run as the app it
// is), or shared as files. It is the same choice as the type of share.
func (u *tui) toggleHost() {
	if !u.isDirTarget() {
		u.status = "website mode is for a folder · space sets the target"
		return
	}
	if u.kind().id == "site" {
		u.setKind("files")
		u.status = "the folder is shared as files"
		return
	}
	u.setKind("site")
	u.status = "website mode: the folder is served as a site, or run as the app it is"
}

func (u *tui) copyCmd() { u.copy(u.commandLine(false), "command") }

// copyMesh copies who sent the newest mesh message; M again moves on to the
// one before it.
func (u *tui) copyMesh() {
	if len(u.mesh) == 0 {
		u.status = "no mesh messages yet · tshare r listen receives them"
		return
	}
	u.copy(u.mesh[u.again.n%len(u.mesh)].From, "address")
	if len(u.mesh) > 1 {
		u.status += "  (M again: the message before it)"
	}
}

// copyDash copies the dashboard's link; 0 again, its password.
func (u *tui) copyDash() {
	switch {
	case !u.dashOn:
		u.status = "the dashboard is off · D starts it"
	case u.again.n%2 == 1 && u.dashPW != "":
		u.copy(u.dashPW, "dashboard password")
	default:
		u.copy(u.dashAt.URL, "dashboard link")
		if u.dashPW != "" {
			u.status += "  (0 again: its password)"
		}
	}
}

// shareKey is the key after a share's digit: o opens it and q shows its QR
// code, as --open and --qr do when it starts; x stops it.
func (u *tui) shareKey(id, k string) {
	for _, r := range u.shares {
		if r.ID != id {
			continue
		}
		switch k {
		case "o":
			u.open(r.URL)
		case "q":
			u.showQR(r)
		case "x":
			u.askStop(r)
		}
		return
	}
	u.status = "that share is gone"
}

// groupOpts is the flags of a kind of trust, by its letter: --k-* for k. A
// letter that is a flag itself (s) has none here.
func (u *tui) groupOpts(letter string) []*option {
	if len(letter) != 1 || u.flagKey(letter) != nil {
		return nil
	}
	var out []*option
	for _, o := range u.visibleOpts("") {
		if g, _ := groupOf(o); g == letter {
			out = append(out, o)
		}
	}
	return out
}

func (u *tui) groupHint() string {
	g, typed := u.group[:1], u.group[1:]
	var parts []string
	for _, o := range groupMatches(u.groupOpts(g), typed) {
		parts = append(parts, strings.TrimPrefix(u.keyOf[o].keys, g)+" "+o.flag())
	}
	return g + " ·  " + strings.Join(parts, "  ·  ") + "  ·  esc"
}

// groupKey is a key after a kind's letter: the flag whose name it starts.
func (u *tui) groupKey(k string) {
	g := u.group[:1]
	if len(k) != 1 || !unicode.IsLetter(rune(k[0])) {
		u.mode, u.group, u.status = "", "", ""
		return
	}
	u.group += k
	switch m := groupMatches(u.groupOpts(g), u.group[1:]); len(m) {
	case 0:
		u.status = fmt.Sprintf("no --%s- flag starts with %s", g, u.group[1:])
		u.mode, u.group = "", ""
	case 1:
		u.mode, u.group = "", ""
		u.pressFlag(m[0], "")
	default:
		u.status = u.groupHint()
	}
}

// flagKey is the option a one-letter key stands for: its one-letter flag.
func (u *tui) flagKey(k string) *option {
	if len(k) != 1 {
		return nil
	}
	for _, o := range u.visibleOpts("") {
		if o.shortFlag() == k {
			return o
		}
	}
	return nil
}

// pressFlag is an option's key: a switch flips, a value with common values
// steps through them, any other value is typed.
func (u *tui) pressFlag(o *option, k string) {
	if (k == "s" || k == "q") && !u.hinted[k] { // what these keys used to do
		u.hinted[k] = true
		was := map[string]string{"s": "share; ⏎ does that now", "q": "quit; esc does that now"}[k]
		u.status = fmt.Sprintf("%s is %s here, as on the command line (it used to %s) · press %s again for %s",
			k, o.flag(), was, k, o.flag())
		return
	}
	u.reveal("o:" + o.primary)
	switch {
	case o.isBool:
		u.toggleOpt(o)
	case optPresets[o.primary] != nil:
		u.stepPreset(o)
	default:
		u.editOpt(o)
	}
}

// reveal scrolls the body so a widget that is on the screen is in view: the
// row of the option just pressed, the share just started.
func (u *tui) reveal(id string) {
	u.layout()
	if i := u.index(id); i >= 0 {
		if w := u.widgets[i]; w.region == 1 && (w.line < u.scroll || w.line >= u.scroll+u.bodyH()) {
			u.scroll = max(0, w.line-1)
		}
	}
}

// copyNth copies a link of the nth share; pressing the same digit again
// moves on to its next link (LAN, download, join, host).
func (u *tui) copyNth(n int) {
	if n >= len(u.shares) {
		u.status = fmt.Sprintf("there's no share %d", n+1)
		return
	}
	r := u.shares[n]
	links, i := shareLinks(r), 0
	if u.lastCopy.id == r.ID {
		i = (u.lastCopy.i + 1) % len(links)
	}
	u.lastCopy.id, u.lastCopy.i, u.picked = r.ID, i, r.ID
	u.reveal(fmt.Sprintf("s:%s:%d", r.ID, i))
	u.copy(links[i].URL, links[i].Label)
	if len(links) > 1 {
		u.status += fmt.Sprintf(" · %d again: %s", n+1, links[(i+1)%len(links)].Label)
	}
	u.status += " · o open · q qr · x stop"
}

// escape leaves the screen, asking first if there's a share half built.
func (u *tui) escape() {
	switch {
	case u.filter != "":
		u.filter = ""
	case u.commandLine(false) != u.started:
		u.mode, u.prompt = "confirm", "Quit without sharing what you've built? Your running shares keep going. (y/n)"
		u.yes = func() { u.action = "quit" }
	default:
		u.action = "quit"
	}
}

// findKey is typing in the finder: letters narrow the options, and the
// moment they fit only one, it's taken.
func (u *tui) findKey(k string) {
	done := func() { u.mode, u.step = "", u.findWas }
	opts := u.visibleOpts("")
	switch k {
	case "\r", "\n":
		m := finder(opts, u.editBuf)
		done()
		if len(m) > 0 && u.editBuf != "" {
			u.pressFlag(m[0], "")
		}
		return
	case "\x1b", "\x03":
		done()
		return
	case "\x7f", "\b":
		if u.editBuf == "" {
			done()
			return
		}
		u.editBuf = u.editBuf[:len(u.editBuf)-1]
		return
	}
	if len(k) != 1 || !(k[0] == '-' || k[0] >= '0' && k[0] <= '9' || unicode.IsLetter(rune(k[0]))) {
		return
	}
	m := finder(opts, u.editBuf+k)
	switch {
	case len(m) == 0:
		u.status = "nothing fits -" + u.editBuf + k
	case len(m) == 1:
		done()
		u.status = ""
		u.pressFlag(m[0], "")
	default:
		u.editBuf += k
		u.status = ""
	}
}

// click runs the widget under a screen position, if there is one.
func (u *tui) click(x, y int) {
	region, line := 2, y-1-(u.H-len(u.foot))
	switch bodyTop := len(u.head) + 1; {
	case y <= len(u.head):
		region, line = 0, y-1
	case y < bodyTop+u.bodyH():
		region, line = 1, u.scroll+y-bodyTop
	}
	for _, w := range u.widgets {
		if w.region == region && w.line == line && x >= w.x && x < w.x+w.w {
			if w.act != nil {
				w.act()
			}
			return
		}
	}
}

func (u *tui) textKey(k string) {
	switch k {
	case "\r", "\n":
		switch {
		case u.mode == "filter":
			u.filter = u.editBuf
		case u.editID == "target":
			u.setSubject(u.editBuf)
			if next := u.thenNext && !u.missing(); next { // space asked for it: on to the next step
				u.goStep(min(u.step+1, lastStep))
			}
			u.thenNext = false
		case u.editID == "cmd":
			if err := u.applyCommand(u.editBuf); err != nil {
				u.status = "✗ " + oneLine(err)
				return // keep typing
			}
			u.status = "✓ the boxes now match that command"
		case u.editID == "password" && u.editBuf == "":
			u.mode = ""
			if o := u.find("password"); o != nil && o.on { // it was set, and has been emptied
				o.on, o.value, u.genPW = false, "", ""
				u.status = o.flag() + " off"
				return
			}
			u.generatePassword()
			return
		default:
			if o := u.find(u.editID); o != nil {
				o.value, o.on = u.editBuf, u.editBuf != ""
			}
		}
		u.mode = ""
	case "\x1b", "\x03":
		if u.mode == "filter" {
			u.filter = ""
		}
		if u.thenNext {
			u.status = "nothing given yet · space again goes on without it"
		}
		u.mode, u.thenNext = "", false
	case "\x7f", "\b":
		if _, size := utf8.DecodeLastRuneInString(u.editBuf); size > 0 {
			u.editBuf = u.editBuf[:len(u.editBuf)-size]
		}
	case "\x15": // Ctrl-U
		u.editBuf = ""
	case "\t":
		if want := u.kind().want; u.mode == "edit" && u.editID == "target" && (want == "path" || want == "dir") {
			var options []string
			u.editBuf, options = completePath(u.editBuf)
			if len(options) > 1 {
				u.status = strings.Join(options, "  ")
			}
		}
	default:
		if r, _ := utf8.DecodeRuneInString(k); k != "" && unicode.IsPrint(r) && k[0] != 0x1b {
			u.editBuf += k
		}
	}
	if u.mode == "filter" {
		u.filter, u.scroll = u.editBuf, 0
	}
}

// paste takes pasted text: into the field being typed, or — a path dropped on
// the window — as the target.
func (u *tui) paste(text string) {
	text = strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ").Replace(text)), " ")
	if u.mode == "edit" || u.mode == "filter" {
		u.editBuf += text
		if u.mode == "filter" {
			u.filter = u.editBuf
		}
		return
	}
	if u.mode == "" && strings.HasPrefix(text, "tshare ") {
		if err := u.applyCommand(text); err != nil {
			u.status = "✗ " + oneLine(err)
		} else {
			u.status = "✓ the boxes now match the pasted command"
		}
		return
	}
	if u.mode == "" && text != "" {
		if fi, err := os.Stat(expandHome(cleanPath(text))); err == nil {
			if k := u.kind(); !(k.want == "path" || k.want == "dir" && fi.IsDir()) {
				u.setKind("files") // a file dropped onto a room or a call: it is a share of that file now
			}
		}
		u.setSubject(text)
		u.status = "target set to " + u.subject()
	}
}

// setSubject takes what was typed or dropped for the type of share: a path as
// a shell would read it, anything else as it stands.
func (u *tui) setSubject(text string) {
	k := u.kind()
	text = strings.TrimSpace(text)
	switch {
	case k.want == "path" || k.want == "dir":
		text = expandHome(cleanPath(text))
	case k.id == "server" && text != "" && !strings.Contains(text, "://"):
		text = "http://" + text // localhost:8000 is a server's URL too
	}
	u.aim(text)
}

// cleanPath undoes what a terminal does to a path dropped on it: quotes
// around it, or a backslash before each space.
func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	if n := len(p); n >= 2 && (p[0] == '\'' && p[n-1] == '\'' || p[0] == '"' && p[n-1] == '"') {
		return p[1 : n-1]
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '\\' && i+1 < len(p) {
			i++
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// actions

func (u *tui) editTarget() { u.mode, u.editID, u.editBuf = "edit", "target", u.subject() }

func (u *tui) editFilter() { u.mode, u.editBuf = "filter", u.filter }

func (u *tui) editCmd() { u.mode, u.editID, u.editBuf = "edit", "cmd", u.commandLine(true) }

// applyCommand makes the boxes match a typed or pasted command line. A masked
// password (••••••) keeps the value it stands for.
func (u *tui) applyCommand(line string) error {
	words, err := shellWords(line)
	if err != nil {
		return err
	}
	if len(words) > 0 && words[0] == "tshare" {
		words = words[1:]
	}
	b, err := parseBuilder(words)
	if err != nil {
		return err
	}
	for _, o := range b.opts {
		if old := u.find(o.primary); o.secret && o.value == "••••••" && old != nil {
			o.value = old.value
		}
	}
	gen := u.genPW
	u.useBuilder(b)
	if o := u.find("password"); o != nil && o.on && o.value == gen {
		u.genPW = gen
	}
	return nil
}

// completePath is tab in the target: the path's last part completed as far
// as the folder's entries agree, and the choices when they don't.
func completePath(p string) (string, []string) {
	if p == "~" {
		p = "~/"
	}
	dir, base := filepath.Split(expandHome(p))
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return p, nil
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if !strings.HasPrefix(n, base) || strings.HasPrefix(n, ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, n)); err == nil && fi.IsDir() {
			n += "/"
		}
		names = append(names, n)
	}
	if len(names) == 0 {
		return p, nil
	}
	common := names[0]
	for _, n := range names[1:] {
		for !strings.HasPrefix(n, common) {
			common = common[:len(common)-1]
		}
	}
	return p[:len(p)-len(base)] + common, names
}

func (u *tui) editOpt(o *option) {
	u.mode, u.editID, u.editBuf = "edit", o.primary, o.value
	if u.editBuf == "" && o.def != "" && o.def != "0" && !o.secret {
		u.editBuf = o.def
	}
}

// toggleOpt is a click on an option: a switch flips; a valued option turns
// off, or asks for its value.
func (u *tui) toggleOpt(o *option) {
	switch t := typeOfFlag(o); {
	case t != nil && o.on: // a flag that is a type of share: there is one at a time
		u.setKind("files")
		u.status = o.flag() + " off"
	case t != nil:
		u.setKind(t.id)
		u.status = o.flag() + " on · " + o.short
	case o.isBool:
		o.on = !o.on
		u.status = o.flag() + map[bool]string{true: " on · " + o.short, false: " off"}[o.on]
		// how far the link reaches is one of three: the tailnet, or this network only
		if other := u.find(map[string]string{"tailnet": "local", "local": "tailnet"}[o.primary]); o.on && other != nil {
			other.on = false
		}
	case o.on:
		o.on, u.status = false, o.flag()+" off"
	default:
		u.editOpt(o)
	}
}

// stepPreset is pressing a value flag's key again: its next common value,
// and after the last, off. Digits typed right after it start a value of
// their own instead.
func (u *tui) stepPreset(o *option) {
	presets := optPresets[o.primary]
	next := presets[0]
	if o.on {
		for i, p := range presets {
			if p == o.value {
				next = ""
				if i+1 < len(presets) {
					next = presets[i+1]
				}
			}
		}
	}
	o.value, o.on, u.armed = next, next != "", o.primary
	if next == "" {
		u.status, u.armed = o.flag()+" off", ""
		return
	}
	u.status = fmt.Sprintf("%s %s · %s again for %s · or type a value", o.flag(), next,
		u.keyOf[o].keys, u.after(presets, next))
}

func (u *tui) after(presets []string, v string) string {
	for i, p := range presets {
		if p == v && i+1 < len(presets) {
			return presets[i+1]
		}
	}
	return "off"
}

// generatePassword mints one, and remembers it so the share's link is
// copied together with it.
func (u *tui) generatePassword() {
	if o := u.find("password"); o != nil {
		u.genPW = genPassword()
		o.on, o.value = true, u.genPW
		u.status = "✓ made up a password — it's copied with the link when the share starts"
	}
}

// genPassword is easy to read out and type: four groups of four from letters
// and digits that can't be mistaken for each other. About 93 bits.
func genPassword() string {
	const abc = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var out []byte
	buf := make([]byte, 64)
	for len(out) < 16 {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		for _, c := range buf {
			if int(c) < 256/len(abc)*len(abc) && len(out) < 16 { // no modulo bias
				out = append(out, abc[int(c)%len(abc)])
			}
		}
	}
	return string(out[:4]) + "-" + string(out[4:8]) + "-" + string(out[8:12]) + "-" + string(out[12:])
}

// copy puts text on the clipboard: the system's, or — over SSH, where that
// would be the remote machine's — the terminal's own, via OSC 52.
func (u *tui) copy(text, what string) {
	if !u.osc52 && u.copyFn(text) {
		u.status = "✓ copied the " + what + " · " + text
		return
	}
	fmt.Fprintf(u.out, "\x1b]52;c;%s\x07", base64.StdEncoding.EncodeToString([]byte(text)))
	u.status = "✓ sent the " + what + " to your terminal's clipboard · " + text
}

func (u *tui) open(link string) {
	u.openFn(link)
	u.status = "opened " + link
}

// async runs work off the UI goroutine and its returned closure back on it.
func (u *tui) async(label string, work func() func()) {
	if u.busy != "" {
		u.status = "one thing at a time — still " + u.busy
		return
	}
	u.busy, u.since = strings.TrimSuffix(label, "…"), time.Now()
	go func() {
		done := work()
		u.post <- func() { u.busy = ""; done() }
	}()
}

func oneLine(err error) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\n", " · ")), " ")
}

func (u *tui) share() {
	if o := u.find("r-trust"); o != nil && o.on && strings.TrimSpace(u.target) == "" && !u.needsNoTarget() {
		u.action = "run" // a swap alone is no share: it shows its QR code in this terminal
		return
	}
	if strings.TrimSpace(u.subject()) == "" && !u.needsNoTarget() {
		u.editTarget()
		u.status = "what to share? a file, folder or URL — or tick a mode that needs none, like -u or --room"
		if k := u.kind(); u.step > 0 || k.id != "files" {
			u.status = k.name + " needs " + k.ask + " first"
		}
		return
	}
	argv, pw := u.argv(), ""
	if o := u.find("password"); o != nil && o.on && u.genPW != "" && o.value == u.genPW {
		pw = u.genPW
	}
	u.async(u.waitsFor(), func() func() {
		rec, err := u.launchFn(argv)
		return func() {
			if err != nil {
				u.status = "✗ " + oneLine(err)
				if strings.Contains(err.Error(), "foreground") {
					u.status += "  — press ! to run it in this terminal instead"
				}
				return
			}
			if u.step > 0 { // the steps are done: here it is, among the shares
				u.step, u.stepWas, u.scroll = 0, 1, 0
			}
			u.reload()
			u.reveal("s:" + rec.ID + ":0")
			if pw != "" {
				u.copy(rec.URL+"\npassword: "+pw, "link and password")
			} else {
				u.copy(rec.URL, "link")
			}
			u.status = "✓ sharing " + dashName(rec) + " — " + strings.TrimPrefix(u.status, "✓ ")
			u.started = u.commandLine(false) // nothing half built any more
		}
	})
}

func (u *tui) askStop(r stateRec) {
	u.mode, u.prompt = "confirm", "Stop sharing “"+dashName(r)+"”? Its link stops working.   y / n"
	u.yes = func() {
		u.async("stopping "+dashName(r)+"…", func() func() {
			err := stopShare(r.ID)
			return func() {
				u.reload()
				if err != nil {
					u.status = "✗ " + oneLine(err)
				} else {
					u.status = "✓ stopped " + dashName(r)
				}
			}
		})
	}
}

func (u *tui) toggleDash() {
	on := !u.dashOn
	label := "stopping the dashboard…"
	if on {
		label = "starting the dashboard…"
	}
	u.async(label, func() func() {
		err := u.dashFn(on)
		return func() {
			u.reload()
			switch {
			case err != nil:
				u.status = "✗ " + oneLine(err)
			case on:
				u.status = "✓ dashboard at " + u.dashAt.URL + " · password " + u.dashPW + " · 0 copies the link, 0 again the password"
			default:
				u.status = "✓ dashboard stopped"
			}
		}
	})
}

func (u *tui) toggleAgent() {
	on := !loginAgent.Installed()
	u.async("updating the login agent…", func() func() {
		err := u.agentFn(on)
		return func() {
			switch {
			case err != nil:
				u.status = "✗ " + oneLine(err)
			case on:
				u.status = "✓ shares started with “survive reboots” now come back after a restart"
			default:
				u.status = "✓ login agent removed — shares no longer come back after a restart"
			}
		}
	})
}

func firstLink(links ...string) string {
	for _, l := range links {
		if l != "" {
			return l
		}
	}
	return ""
}

func (u *tui) showQR(r stateRec) {
	link := firstLink(r.Trust, r.Mesh, r.URL) // what is shown in person comes first
	out, err := exec.Command("qrencode", "-t", "UTF8", "-m", "1", link).Output()
	if err != nil {
		u.status = "a QR code needs qrencode — brew install qrencode"
		return
	}
	u.overlay = append([]string{dashName(r), link, ""}, strings.Split(strings.TrimRight(string(out), "\n"), "\n")...)
	u.mode = "overlay"
}

func (u *tui) help() {
	u.mode = "overlay"
	u.overlay = []string{
		"tshare — any share in three steps, and nothing needs a cursor", "",
		"STEPS    tshare -w, or w, builds a share in three steps:",
		"           1 the platform: where the link works, and who gets in",
		"           2 the type of share: what is behind the link",
		"           3 the options: every other flag",
		"         The bar on top shows which one this is, and what each holds.",
		"         space  the next step             ⌫  the step before",
		"         a letter  the row that shows it, in steps 1 and 2: it ticks the",
		"                row, or picks the type. A type asks for what it is of (a",
		"                file, a URL, a command); its letter again changes that.",
		"         ⏎  share it in the background    !  run it in this terminal",
		"FLAGS    a letter is its flag: p is -p, e is -e, n is -n. (A row of step 1",
		"         or 2 comes first there: d is download in step 2, -d in step 3.)",
		"         Any other flag is - and letters starting its words: -pe is",
		"         --persist, -cb --copyparty-bin. It's taken once they fit only one;",
		"         ⏎ takes the top of the list. A value's key again steps its common",
		"         values (e e is --expires 1d); digits right after type your own.",
		"         A typed value's key edits it; emptied (^U), the flag is off.",
		"TRUST    r starts the Reticulum flags and k the passkey ones: k t is",
		"         --k-trust, k l --k-lock, r n --r-notify, r t --r-trust.",
		"SHARES   w shows the shares there are, and goes back to the steps. There:",
		"         1-9  copy that share's link, again for its next one (LAN,",
		"              download, join); then o opens it, q is its QR code, x stops it",
		"         space  type a target, for a quick share    H  website mode",
		"         D  the dashboard on or off · 0 copies its link, again its password",
		"         A  restore shares after a reboot (the login agent) on or off",
		"         M  copy who sent the newest mesh message, again for the one before",
		"COMPUTERS  P  what each of your computers does, and add one: it syncs, or",
		"         keeps your iPhone's own apps signed and up to date",
		"SCREEN   $  edit the command, or paste a whole one    C  copy the command",
		"         /  filter the options    ?  this    esc  quit",
		"         ↑ ↓ PgUp PgDn Home End  scroll: nothing is ever selected",
		"MOUSE    click any row, box, chip, button, link or step; click an emoji to",
		"         copy that link; drop a file on the window to share it", "",
	}
	type entry struct{ keys, flag string }
	var list []entry
	for _, o := range u.visibleOpts("") {
		list = append(list, entry{u.keyOf[o].keys, o.flag()})
	}
	colW := 30
	cols := max(1, (u.W-4)/colW)
	per := (len(list) + cols - 1) / cols
	for r := 0; r < per; r++ {
		line := ""
		for c := 0; c < cols; c++ {
			if i := c*per + r; i < len(list) {
				line += fitW(fmt.Sprintf("%-9s %s", list[i].keys, list[i].flag), colW-1) + " "
				line += strings.Repeat(" ", max(0, colW*(c+1)-displayWidth(line)))
			}
		}
		u.overlay = append(u.overlay, line)
	}
}

// ---------------------------------------------------------------------------
// the loop

func stty(args ...string) (string, error) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func termSize() (rows, cols int) {
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if e != 0 || ws.Row == 0 || ws.Col == 0 {
		return 24, 80
	}
	return int(ws.Row), int(ws.Col)
}

// Terminal modes the screen needs, and their exact undo: the alternate
// screen, a hidden cursor, no line wrap (a too-long cell is clipped, never
// spilled onto the next row), mouse clicks in SGR form, and bracketed paste.
const (
	termEnter = "\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?1000h\x1b[?1006h\x1b[?2004h"
	termLeave = "\x1b[?2004l\x1b[?1006l\x1b[?1000l\x1b[?7h\x1b[?25h\x1b[?1049l"
)

// run owns the terminal until the user quits, and always puts it back.
func (u *tui) run() (action string, err error) {
	saved, err := stty("-g")
	if err != nil {
		return "", fmt.Errorf("can't read terminal settings: %w", err)
	}
	if _, err := stty("raw", "-echo"); err != nil {
		return "", fmt.Errorf("can't switch the terminal to raw mode: %w", err)
	}
	io.WriteString(u.out, termEnter)
	defer func() {
		io.WriteString(u.out, termLeave)
		stty(saved)
	}()

	keys := make(chan string, 16)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil {
				close(keys)
				return
			}
			keys <- string(buf[:n])
		}
	}()
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGWINCH, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	tick, ticks := time.NewTicker(time.Second), 0
	defer tick.Stop()

	u.reload()
	u.render()
	for u.action == "" {
		select {
		case sig := <-sigs:
			if sig != syscall.SIGWINCH {
				u.action = "quit"
			}
		case chunk, ok := <-keys:
			if !ok {
				u.action = "quit"
				break
			}
			for _, k := range splitKeys(chunk) {
				if u.key(k); u.action != "" {
					break
				}
			}
		case done := <-u.post:
			done()
		case <-tick.C:
			if ticks++; ticks%2 == 0 {
				u.reload()
			}
			u.compTick()
		}
		u.render()
	}
	return u.action, nil
}

// splitKeys breaks one read into keys: CSI/SS3 escape sequences (arrows,
// mouse reports, paste brackets) stay whole.
func splitKeys(s string) []string {
	var keys []string
	for len(s) > 0 {
		if s[0] == 0x1b && len(s) > 1 && (s[1] == '[' || s[1] == 'O') {
			i := 2
			for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			if i < len(s) {
				i++
			}
			keys = append(keys, s[:i])
			s = s[i:]
			continue
		}
		_, size := utf8.DecodeRuneInString(s)
		keys = append(keys, s[:size])
		s = s[size:]
	}
	return keys
}

// ---------------------------------------------------------------------------
// text helpers

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")

func stripANSI(s string) string { return ansiRe.ReplaceAllString(s, "") }

// displayWidth counts terminal columns, treating wide/emoji runes as two.
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r == 0x200d || unicode.Is(unicode.Mn, r) || r == 0xfe0f:
		case r >= 0x1100 && (r <= 0x115f || r >= 0x2e80 && r <= 0xa4cf || r >= 0xac00 && r <= 0xd7a3 ||
			r >= 0xf900 && r <= 0xfaff || r >= 0xfe30 && r <= 0xfe4f || r >= 0xff00 && r <= 0xff60 ||
			r >= 0xffe0 && r <= 0xffe6 || r >= 0x1f300 && r <= 0x1faff || r == 0x26a1):
			n += 2
		default:
			n++
		}
	}
	return n
}

// fitW makes plain text exactly w columns: cut with an ellipsis, or padded.
func fitW(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if displayWidth(s) > w {
		var b strings.Builder
		cols := 0
		for _, r := range s {
			rw := displayWidth(string(r))
			if cols+rw > w-1 {
				break
			}
			b.WriteRune(r)
			cols += rw
		}
		s = b.String() + "…"
	}
	return s + strings.Repeat(" ", max(0, w-displayWidth(s)))
}

// tailW keeps the last w columns of s, marking what was cut with an ellipsis.
func tailW(s string, w int) string {
	if displayWidth(s) <= w {
		return s
	}
	rs := []rune(s)
	cols, i := 1, len(rs) // 1 for the ellipsis
	for i > 0 && cols+displayWidth(string(rs[i-1])) <= w {
		i--
		cols += displayWidth(string(rs[i]))
	}
	return "…" + string(rs[i:])
}

// midTrunc shortens a link in the middle, keeping the host and the end — the
// two parts that tell links apart.
func midTrunc(s string, w int) string {
	rs := []rune(s)
	if len(rs) <= w || w < 8 {
		return s
	}
	head := (w - 1) * 2 / 3
	return string(rs[:head]) + "…" + string(rs[len(rs)-(w-1-head):])
}

// ---------------------------------------------------------------------------
// `tshare -w`: any share in three steps, a screen each — the platform that
// carries the link, the type of share behind it, and its options. Space is
// next, ⌫ is back, and ⏎ shares what the three add up to, from any of them.
//
// Steps 1 and 2 are a handful of rows with a letter each: its flag's where
// that is one letter (t is -t), r or k and a letter for the mesh and the
// passkeys (k t is --k-trust), a letter of its own otherwise. Step 3 is every
// other flag, a line each, with the flag as its key. A letter that is no row
// of the step is its flag, in all three. The bar on top shows the three all
// the time: which one this is,
// and what each holds so far — so the whole share can be read at a glance
// before it exists.

const lastStep = 3

var steps = [lastStep + 1]struct{ name, ask, brief, hint string }{
	1: {"PLATFORM", "Where does the link work, and who gets in?", "Where, and for whom?", "a letter ticks its row"},
	2: {"TYPE OF SHARE", "What is behind the link?", "What is behind it?", "a letter picks one"},
	3: {"OPTIONS", "Anything else?", "Anything else?", ""},
}

// stepRow is one choice of step 1 or 2: a line with a key of its own.
type stepRow struct {
	id    string // its widget: "o:<flag>" when it is a flag, as in step 3
	group string // the heading it comes under
	key   string // its letter, or the keys of its flag
	chip  bool   // one of the rarer types: listed small, and picked as its flag is anywhere
	name  string
	icon  string
	about string
	value string // what it is set to
	spell string // how the command line says it
	radio bool   // one of several, not a switch
	on    bool
	press func()
}

// platformFlags are the rows of step 1 that are a flag each: the mesh and the
// passkeys, which go with any way the link travels.
var platformFlags = []struct{ group, flag, name, icon string }{
	{"RETICULUM", "r-send", "send the link", "📡"},
	{"RETICULUM", "r-notify", "send alerts", "📡"},
	{"RETICULUM", "r-trust", "swap addresses", "🤝"},
	{"PASSKEYS", "k-lock", "lock it", "🔑"},
	{"PASSKEYS", "k-only", "only these", "🔑"},
	{"PASSKEYS", "k-trust", "trust a device", "🔑"},
}

// stepOwned: the option is a row of step 1 or 2, so step 3 — every other flag
// — leaves it out.
func stepOwned(o *option) bool {
	for _, n := range []string{"tailnet", "local", "lan"} {
		if hasName(o.names, n) {
			return true
		}
	}
	for _, f := range platformFlags {
		if hasName(o.names, f.flag) {
			return true
		}
	}
	return typeOfFlag(o) != nil
}

// spellOf is the shortest way the command line says an option: -t, --hub [dir].
func spellOf(o *option) string {
	s := o.flag()
	if f := o.shortFlag(); f != "" {
		s = "-" + f
	}
	if o.hint != "" {
		s += " " + o.hint
	}
	return s
}

func radioBox(on bool) string {
	if on {
		return "(•)"
	}
	return "( )"
}

// icon is an emoji in a cell of its own, so one a terminal draws wider or
// narrower than expected can't shift what follows it.
func (u *tui) icon(e string) cell { return cell{text: e, w: 3} }

func (u *tui) isOn(name string) bool {
	o := u.find(name)
	return o != nil && o.on
}

// ---------------------------------------------------------------------------
// the rows of steps 1 and 2

// platformRows is step 1: how far the link reaches (one of three, and the
// LAN beside it), then the mesh and the passkeys.
func (u *tui) platformRows() []stepRow {
	tailnet, local, lan := u.find("tailnet"), u.find("local"), u.find("lan")
	reach := func(said string, t, l bool) func() {
		return func() {
			if tailnet != nil {
				tailnet.on = t
			}
			if local != nil {
				local.on = l
			}
			u.status = said
		}
	}
	rows := []stepRow{{id: "p:internet", key: "i", name: "internet", icon: "🌍", about: "anyone with the link, over Funnel",
		spell: "the default", radio: true, on: !u.isOn("tailnet") && !u.isOn("local"),
		press: reach("internet · anyone with the link, over Tailscale Funnel", false, false)}}
	if tailnet != nil {
		rows = append(rows, stepRow{id: "o:tailnet", key: "t", name: "tailnet", icon: "🔒", about: tailnet.short, spell: spellOf(tailnet),
			radio: true, on: tailnet.on && !u.isOn("local"), press: reach("--tailnet on · "+tailnet.short, true, false)})
	}
	if local != nil {
		rows = append(rows, stepRow{id: "o:local", key: "l", name: "LAN only", icon: "🏠", about: local.short, spell: spellOf(local),
			radio: true, on: local.on, press: reach("--local on · "+local.short, false, true)})
	}
	if lan != nil {
		rows = append(rows, stepRow{id: "o:lan", key: "a", name: "LAN as well", icon: "🏠", about: lan.short, spell: spellOf(lan),
			on: u.lanToo() || u.isOn("local"), press: func() {
				switch off := u.find("no-lan"); {
				case u.isOn("local"):
					u.status = "LAN only is the LAN already"
				case off != nil && off.on: // --no-lan was ticked among the options: this row undoes it
					off.on, lan.on, u.status = false, true, "--lan on · "+lan.short
				default:
					u.toggleOpt(lan)
				}
			}})
	}
	for i := range rows {
		rows[i].group = "REACH"
	}
	for _, f := range platformFlags {
		if o := u.find(f.flag); o != nil {
			r := stepRow{id: "o:" + o.primary, key: u.keyOf[o].keys, group: f.group, name: f.name, icon: f.icon, about: o.short,
				spell: spellOf(o), on: o.on, press: func() { u.pressFlag(o, "") }}
			if o.on && !o.isBool {
				r.value = u.shown(o)
			}
			rows = append(rows, r)
		}
	}
	return rows
}

// lanToo: the share also answers straight over this network.
func (u *tui) lanToo() bool { return u.isOn("lan") && !u.isOn("no-lan") }

// kindRows is step 2: every type of share, the one picked ticked. The first
// ten have a letter; the rest are picked by the keys of their flag.
func (u *tui) kindRows() []stepRow {
	cur := u.kind()
	var rows []stepRow
	for i := range shareTypes {
		t := &shareTypes[i]
		r := stepRow{id: "k:" + t.id, key: t.key, chip: t.key == "", name: t.name, icon: t.icon, about: t.about, spell: t.spell,
			radio: true, on: t == cur, press: func() { u.pickKind(t) }}
		if t.flag != "" {
			o := u.find(t.flag)
			if o == nil {
				continue
			}
			if r.chip {
				r.key = u.keyOf[o].keys
			}
			if r.about == "" {
				r.about = o.short
			}
			if r.spell == "" {
				r.spell = spellOf(o)
			}
		}
		if r.on {
			r.value = shortPath(u.subject())
		}
		rows = append(rows, r)
	}
	return rows
}

// pickKind is a type's key: it makes the share that type, and asks for what
// the type is of when it can't do without. Pressed again, it changes that.
func (u *tui) pickKind(t *shareType) {
	if u.kind() == t {
		if t.want == "" {
			u.status = t.name + " · it needs nothing more"
			return
		}
		u.editTarget()
		return
	}
	u.setKind(t.id)
	about := t.about
	if o := u.find(t.flag); about == "" && t.flag != "" && o != nil {
		about = o.short
	}
	u.status = t.name + " · " + about
	if t.need && u.subject() == "" {
		u.editTarget()
	}
}

// pressRow is a letter in step 1 or 2: the row that shows it. It says whether
// the step has such a row — a letter that is none is its flag, as anywhere.
// (The mesh and the passkeys are two letters, r or k first: those keys are the
// flags' own. So are the keys of the rarer types.)
func (u *tui) pressRow(k string) bool {
	if u.step != 1 && u.step != 2 || len(k) != 1 || k[0] < 'a' || k[0] > 'z' {
		return false
	}
	rows := u.platformRows()
	if u.step == 2 {
		rows = u.kindRows()
	}
	for _, r := range rows {
		if r.key == k && !r.chip {
			r.press()
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// moving between the steps

func (u *tui) goStep(n int) { u.step, u.scroll, u.status, u.thenNext, u.asked = n, 0, "", false, false }

// toggleSteps is w: the three steps of a new share, or the shares there are.
func (u *tui) toggleSteps() {
	if u.step > 0 {
		u.stepWas, u.step, u.scroll = u.step, 0, 0
		u.status = "your shares · w goes back to the three steps"
		return
	}
	u.step, u.scroll = max(1, u.stepWas), 0
	u.status = "any share in three steps · space is the next one · ⏎ shares · w your shares"
}

// next is space. Before leaving step 2 it asks, once, for what the type of
// share can't do without; after the last step there is only sharing left.
func (u *tui) next() {
	switch k := u.kind(); {
	case u.step == 2 && u.missing() && !u.asked:
		u.editTarget()
		u.thenNext, u.asked = true, true
	case u.step < lastStep:
		u.goStep(u.step + 1)
	case u.missing():
		u.status = "the last step, but " + k.name + " needs " + k.ask + " · ⌫ goes back to it"
	default:
		u.status = "the last step · ⏎ shares it · ! runs it here · C copies the command"
	}
}

func (u *tui) back() {
	switch {
	case u.step > 1:
		u.goStep(u.step - 1)
	case u.step == 1:
		u.status = "this is the first step · space is next · w shows your shares"
	}
}

// missing: the type of share is of something it hasn't been given yet.
func (u *tui) missing() bool {
	return strings.TrimSpace(u.subject()) == "" && !u.needsNoTarget() && !u.isOn("r-trust")
}

// ---------------------------------------------------------------------------
// the bar on top: the three steps, and what each holds so far

func (u *tui) buildStepper() []row {
	return u.stepBar(" tshare ", "⏎ share ", !u.missing(), u.step, lastStep, func(n int) string { return steps[n].name }, u.stepSummary, u.goStep)
}

// stepBar draws steps side by side, each with what it holds under its name.
// The lead and the end give way in a narrow window; goTo is nil where a step
// can't be picked.
func (u *tui) stepBar(lead, end string, ready bool, at, last int, name func(int) string, summary func(int) []cell, goTo func(int)) []row {
	segW := (u.W - displayWidth(lead) - displayWidth(end)) / last
	if segW < 21 { // a narrow window: the steps matter more than the name
		lead, end = " ", ""
		segW = (u.W - 1) / last
	}
	top, sub := row{u.text("1;36", lead)}, row{cell{w: displayWidth(lead)}}
	for n := 1; n <= last; n++ {
		mark, style, line, lineStyle := "○", "2", "─", "2"
		switch {
		case n == at:
			mark, style, line, lineStyle = "▶", "1;36", "━", "36"
		case n < at:
			mark, style, line, lineStyle = "✓", "32", "━", "32"
		}
		label := fmt.Sprintf("%s %d %s", mark, n, name(n))
		lw := min(displayWidth(label), max(1, segW-1))
		if goTo != nil {
			top = append(top, u.widget(fmt.Sprintf("step:%d", n), style, label, lw, func() { goTo(n) }))
		} else {
			top = append(top, u.textW(style, label, lw))
		}
		switch fw := segW - lw; {
		case fw > 2:
			top = append(top, u.text(lineStyle, " "+strings.Repeat(line, fw-2)+" "))
		case fw > 0:
			top = append(top, cell{w: fw})
		}
		sub = append(sub, cell{w: 2})
		sub = append(sub, u.clip(summary(n), max(0, segW-3))...)
		sub = append(sub, cell{w: 1})
	}
	if end != "" {
		style := "2"
		if ready {
			style = "1;32"
		}
		top = append(top, u.text(style, end))
	}
	return []row{top, sub}
}

// clip makes cells exactly w columns: a text that doesn't fit is cut, an icon
// that doesn't is left out, and what is left over is filled.
func (u *tui) clip(cells []cell, w int) []cell {
	var out []cell
	used := 0
	for _, c := range cells {
		switch room := w - used; {
		case c.w <= room:
			out = append(out, c)
			used += c.w
		case c.id == "" && room > 1 && displayWidth(stripANSI(c.text)) == c.w: // a text: its start, and an ellipsis
			out = append(out, cell{text: strings.Replace(c.text, stripANSI(c.text), fitW(stripANSI(c.text), room), 1), w: room})
			used = w
		}
	}
	return append(out, cell{w: w - used})
}

// stepSummary is what a step holds so far, under its name: a few words, and
// an icon for each thing added to it.
func (u *tui) stepSummary(n int) []cell {
	style := ""
	if n == u.step {
		style = "1"
	}
	switch n {
	case 1:
		icon, text := "🌍", "internet"
		switch {
		case u.isOn("local"):
			icon, text = "🏠", "LAN only"
		case u.isOn("tailnet"):
			icon, text = "🔒", "tailnet"
		}
		cells := []cell{u.icon(icon), u.text(style, text+" ")}
		for _, extra := range []struct {
			icon string
			on   bool
		}{
			{"🏠", u.lanToo() && !u.isOn("local")},
			{"📡", u.isOn("r-send") || u.isOn("r-notify")},
			{"🤝", u.isOn("r-trust")},
			{"🔑", u.isOn("k-lock") || u.isOn("k-only") || u.isOn("k-trust")},
		} {
			if extra.on {
				cells = append(cells, u.icon(extra.icon))
			}
		}
		return cells
	case 2:
		k := u.kind()
		icon, text := k.icon, k.name
		switch s := u.subject(); {
		case s != "" && (k.want == "path" || k.want == "dir"):
			text = filepath.Base(s)
		case s != "":
			text = s
		case u.missing():
			text, style = k.name+": which?", "1;33"
		case k.id == "files" && u.isOn("k-trust"): // nothing is shared: the trust is all there is
			icon, text = "🔑", "trust link only"
		case k.id == "files":
			icon, text = "🤝", "swap only"
		}
		return []cell{u.icon(icon), u.text(style, text)}
	}
	if text := u.optionsSummary(); text != "" {
		return []cell{u.text(style, text)}
	}
	return []cell{u.text("2", "none set")}
}

// optionsSummary is the flags of step 3 that are set, as the command says them.
func (u *tui) optionsSummary() string {
	var parts []string
	for _, o := range u.visibleOpts("") {
		if stepOwned(o) || o.on == o.defOn {
			continue
		}
		s := o.flag()
		if f := o.shortFlag(); f != "" {
			s = "-" + f
		}
		switch {
		case o.isBool && !o.on:
			s += "=false"
		case !o.isBool:
			s += " " + u.shown(o)
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// computersRow is the way to the other route, your computers.
func (u *tui) computersRow(text string) row {
	return row{u.text("", " "), u.widget("computers", "", text, min(displayWidth(text), max(1, u.W-4)), u.openComputers), u.keyHint("P")}
}

// plainly says in words what ⏎ does with everything that is set so far: of
// what, for whom and for how long. "" when nothing has been picked yet.
func (u *tui) plainly() (says string, ready bool) {
	k, s := u.kind(), u.subject()
	if u.missing() {
		if u.step == 0 {
			return "", false
		}
		return "nothing to share yet: " + k.name + " needs " + k.ask, false
	}
	name := shortPath(s)
	if displayWidth(name) > 34 && (k.want == "path" || k.want == "dir") {
		name = filepath.Base(s)
	}
	name = fitW(name, min(34, displayWidth(name)))
	var what string
	switch k.id {
	case "files":
		what = "shares " + name
		if s == "" {
			what = "makes a trust link, and shares nothing"
		}
	case "site":
		what = "puts " + name + " online as a website"
	case "server":
		what = "opens the server at " + name
	case "app":
		what = "starts " + name + " and opens it"
	case "download":
		what = "fetches " + name + ", then shares it"
	case "inbox":
		what = "makes a link others upload to"
	case "hub":
		what = "makes a two-way remote for your phone"
	case "room", "call":
		what = "opens a video " + k.name
	case "ollama":
		what = "opens the Ollama on this machine"
	case "syncthing":
		what = "makes an invite to your Syncthing"
	default:
		what = "opens the " + k.name
	}
	who, and := "anyone with the link", " and "
	switch {
	case u.isOn("local"):
		who, and = "this network only", ", with "
	case u.isOn("tailnet") && u.lanToo():
		who, and = "your tailnet and this network", ", with "
	case u.isOn("tailnet"):
		who, and = "your tailnet", ", with "
	}
	switch {
	case u.isOn("k-lock") || u.isOn("k-only"):
		who += and + "a trusted passkey"
	case u.isOn("password"):
		who += and + "the password"
	}
	long := "15 days"
	switch e := u.find("expires"); {
	case e != nil && e.on && e.value == "never", e != nil && !e.on && (k.id == "site" || k.id == "hub"):
		long = ""
	case e != nil && e.on:
		long = e.value
	}
	says = what + " · for " + who
	if long != "" {
		says += " · for " + long
	} else {
		says += " · until you stop it"
	}
	if u.isOn("persist") {
		says += ", also after a reboot"
	}
	return says, true
}

// waitsFor is what the start of a share goes through, for whoever waits.
func (u *tui) waitsFor() string {
	switch u.kind().id {
	case "download":
		return "fetching it, then making the link"
	case "app", "room", "kuma", "site", "game":
		return "starting it, then making the link"
	}
	return "making the link"
}

// ---------------------------------------------------------------------------
// a step's screen

func (u *tui) buildStep() []row {
	rows := []row{u.stepTitle()}
	switch u.step {
	case 1:
		rows = append(rows, u.drawRows(u.platformRows())...)
		rows = append(rows, u.reachPicture()...)
		rows = append(rows, u.computersRow("▸ not a share? your computers: sync, copies, iPhone apps"))
	case 2:
		var lettered, rarer []stepRow
		for _, r := range u.kindRows() {
			if r.chip {
				rarer = append(rarer, r)
			} else {
				lettered = append(lettered, r)
			}
		}
		rows = append(rows, u.drawRows(lettered)...)
		if len(rarer) > 0 { // the rarer types: no letter of their own, the keys of their flag
			chips := [][]cell{{u.text("2", "also")}}
			for _, r := range rarer {
				label := radioBox(r.on) + " " + r.name
				chips = append(chips, []cell{u.widget(r.id, onStyle(r.on), label, displayWidth(label), r.press), u.text("33", " "+r.key)})
			}
			flowed := u.flow(chips, 1)
			for _, r := range flowed[1:] { // what didn't fit goes under the first of them, not under "also"
				if rowWidth(r)+6 <= u.W {
					r[0] = u.text("", "       ")
				}
			}
			rows = append(rows, flowed...)
		}
		rows = append(rows, u.subjectRow())
	default:
		rows = append(rows, u.optionRows()...)
	}
	return rows
}

// stepTitle is what the step asks, how its keys work, and where space goes.
func (u *tui) stepTitle() row {
	W, st := u.W, steps[u.step]
	var right []cell
	if u.step == lastStep {
		label := "/ filter"
		if u.filter != "" {
			label = "/ " + u.filter
		}
		right = append(right, u.widget("filter", "33", label, min(max(8, displayWidth(label)), max(8, W/4)), u.editFilter), cell{w: 2})
	}
	if u.step > 1 {
		right = append(right, u.widget("back", "2", "⌫ back", 6, u.back), cell{w: 1})
	}
	if u.step < lastStep {
		label := fmt.Sprintf("space ▸ %d %s", u.step+1, strings.ToLower(steps[u.step+1].name))
		if u.step > 1 {
			right = append(right, u.text("2", "· "))
		}
		right = append(right, u.widget("next", "1;33", label, displayWidth(label), u.next), cell{w: 1})
	}
	ask := st.ask
	if displayWidth(ask)+2+rowWidth(right) > W {
		ask = st.brief
	}
	left := []cell{u.text("1", " "+ask)}
	hints := []string{st.hint}
	if u.step == lastStep {
		n := len(u.listedOpts())
		hints = []string{fmt.Sprintf("%d more flags · a letter is its flag: p is -p · - finds one", n),
			fmt.Sprintf("%d more flags · a letter is its flag", n), fmt.Sprintf("%d more flags", n)}
		if u.filter != "" {
			hints = []string{fmt.Sprintf("%d fit, of every flag there is", n), fmt.Sprintf("%d fit", n)}
		}
	}
	if h := u.fit(W-rowWidth(left)-rowWidth(right)-4, hints...); h != "" {
		left = append(left, u.text("2", "  "+h))
	}
	return spread(W, left, right)
}

// drawRows lays the rows of step 1 or 2 out: key, box and name, an icon, what
// it is (led by what it's set to), and at the right how the command says it.
func (u *tui) drawRows(list []stepRow) []row {
	keyW, nameW, spellW := 0, 0, 0
	for _, r := range list {
		keyW, nameW, spellW = max(keyW, displayWidth(r.key)+1), max(nameW, displayWidth(r.name)), max(spellW, displayWidth(r.spell))
	}
	if u.W < 76 { // a narrow window: how the command line says it gives way
		spellW = 0
	}
	aboutW := max(0, u.W-(1+keyW+4+nameW+1+3)-spellW-2)
	var rows []row
	group := ""
	for _, r := range list {
		if r.group != group {
			group = r.group
			rows = append(rows, row{u.text("35", " "+group)})
		}
		box, nameStyle, aboutStyle := tickBox(r.on), "", "2"
		if r.radio {
			box = radioBox(r.on)
		}
		if r.on {
			nameStyle, aboutStyle = "1;32", ""
		}
		cells := row{cell{w: 1}, u.textW("33", r.key, keyW),
			u.widget(r.id, nameStyle, box+" "+r.name, 4+nameW, r.press), cell{w: 1}, u.icon(r.icon)}
		if vw := min(displayWidth(r.value), aboutW*2/3); r.value != "" && vw > 0 { // what it's set to comes first
			cells = append(cells, u.textW("1;36", tailW(r.value, vw), vw), u.textW("2", " · "+r.about, aboutW-vw))
		} else {
			cells = append(cells, u.textW(aboutStyle, r.about, aboutW))
		}
		if spellW > 0 {
			cells = append(cells, u.text("2", " "+strings.Repeat(" ", spellW-displayWidth(r.spell))+r.spell))
		}
		rows = append(rows, cells)
	}
	return rows
}

// reachPicture draws what step 1 adds up to: each way the link travels, and
// whoever that lets in. A row ticked above is a line here.
func (u *tui) reachPicture() []row {
	type way struct{ icon, via, who string }
	var ways []way
	val := func(name string) (string, bool) {
		if o := u.find(name); o != nil && o.on {
			return u.shown(o), true
		}
		return "", false
	}
	switch {
	case u.isOn("local"):
		ways = append(ways, way{"🏠", "this network", "anyone on it with the link, over plain http"})
	case u.isOn("tailnet"):
		ways = append(ways, way{"🔒", "tailnet", "your own devices, with the link"})
	default:
		ways = append(ways, way{"🌍", "internet", "anyone with the link"})
	}
	if u.lanToo() && !u.isOn("local") {
		ways = append(ways, way{"🏠", "this network", "anyone on it with the link, directly"})
	}
	if v, ok := val("r-send"); ok {
		ways = append(ways, way{"📡", "mesh", "the link goes to " + v})
	}
	if v, ok := val("r-notify"); ok {
		ways = append(ways, way{"📡", "mesh", "its alerts go to " + v})
	}
	if v, ok := val("r-trust"); ok {
		ways = append(ways, way{"🤝", "in person", "whoever scans your QR code is trusted (" + v + ")"})
	}
	if v, ok := val("k-only"); ok {
		ways = append(ways, way{"🔑", "passkeys", "only " + v + " get in"})
	} else if u.isOn("k-lock") {
		ways = append(ways, way{"🔑", "passkeys", "only trusted devices get in"})
	}
	if v, ok := val("k-trust"); ok {
		ways = append(ways, way{"🔑", "trust link", "whatever opens it becomes a trusted device (" + v + ")"})
	}
	if u.isOn("password") {
		ways = append(ways, way{"🔒", "password", "everyone is asked for it"})
	}
	viaW := 0
	for _, w := range ways {
		viaW = max(viaW, displayWidth(w.via))
	}
	var rows []row
	for i, w := range ways {
		lead := "      ┣━ "
		switch {
		case len(ways) == 1:
			lead = " you ━━━ "
		case i == 0:
			lead = " you ━┳━ "
		case i == len(ways)-1:
			lead = "      ┗━ "
		}
		line := " " + strings.Repeat("━", viaW-displayWidth(w.via)+2) + " "
		used := displayWidth(lead) + 3 + displayWidth(w.via) + displayWidth(line)
		rows = append(rows, row{u.text("36", lead), u.icon(w.icon), u.text("1", w.via), u.text("36", line),
			u.textW("", w.who, max(0, u.W-used-1))})
	}
	return rows
}

// subjectRow is the last line of step 2: what the share is of, and what that
// turned out to be — or that it is still missing.
func (u *tui) subjectRow() row { return u.clip(u.subjectCells(), u.W) }

func (u *tui) subjectCells() []cell {
	k, s := u.kind(), u.subject()
	key := "its key"
	for _, r := range u.kindRows() {
		if r.on && r.key != "" {
			key = r.key
		}
	}
	switch {
	case s == "" && u.missing():
		return []cell{u.text("1;33", " ⚠ "+k.name+" needs "+k.ask), u.text("2", " · space or "+key+" types it")}
	case s == "" && k.id == "files": // --k-trust or --r-trust on their own
		return []cell{u.text("32", " ✓ only the trust of step 1, and nothing shared"), u.text("2", " · "+key+" adds a file or folder")}
	case s == "" && k.want == "":
		return []cell{u.text("32", " ✓ "+k.name+" needs nothing more")}
	case s == "":
		return []cell{u.text("32", " ✓ "+k.name), u.text("2", " · "+k.ask+" · "+key+" sets one")}
	}
	facts, ok := subjectFacts(k, s, u.stack)
	style, mark := "32", " ✓ "
	if !ok {
		style, mark = "1;33", " ⚠ "
	}
	tail := " · " + facts + " · " + key + " changes it"
	nameW := max(8, u.W-displayWidth(mark)-3-displayWidth(tail)-1)
	name := tailW(shortPath(s), nameW)
	return []cell{u.text(style, mark), u.icon(k.icon), u.text("1", name), u.textW("2", tail, max(0, u.W-displayWidth(mark)-3-displayWidth(name)))}
}

// subjectFacts says what a share is of turned out to be: a file and its size,
// a folder and what is in it. ok is false when it isn't there.
func subjectFacts(k *shareType, s, stack string) (facts string, ok bool) {
	switch k.want {
	case "url":
		return "a URL", true
	case "cmd":
		return "tshare starts it, and publishes the port it listens on", true
	case "name":
		return "the room's name", true
	}
	fi, err := os.Stat(s)
	switch {
	case err != nil && !k.need:
		return "it will be made", true
	case err != nil:
		return "nothing is there by that name", false
	case !fi.IsDir():
		return "a file · " + humanSize(fi.Size()), true
	}
	facts = "a folder"
	if d, err := os.Open(s); err == nil {
		names, _ := d.Readdirnames(1000) // enough to say; a huge folder isn't read to the end on every frame
		d.Close()
		switch n := len(names); {
		case n >= 1000:
			facts += " · 1000+ things in it"
		case n == 1:
			facts += " · 1 thing in it"
		default:
			facts += fmt.Sprintf(" · %d things in it", n)
		}
	}
	if stack != "" {
		facts += " · " + stack
	}
	return facts, true
}

// shortPath is a path with the home folder as ~, as a shell prompt shows it.
func shortPath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "/" && (p == home || strings.HasPrefix(p, home+"/")) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

// listedOpts is step 3: every option that isn't a row of step 1 or 2. A
// filter looks through all of them, so nothing is beyond its reach.
func (u *tui) listedOpts() []*option {
	opts := u.visibleOpts(u.filter)
	if u.filter != "" {
		return opts
	}
	var out []*option
	for _, o := range opts {
		if !stepOwned(o) {
			out = append(out, o)
		}
	}
	return out
}

// optionRows is the list of step 3: a line an option, under its section of
// --help. While the finder is open it is what the letters fit, best first.
func (u *tui) optionRows() []row {
	W := u.W
	var rows []row
	opts, sections := u.listedOpts(), true
	if u.mode == "find" {
		opts, sections = finder(u.visibleOpts(""), u.editBuf), false
		if len(opts) == 0 {
			rows = append(rows, row{u.text("2", " nothing fits -"+u.editBuf)})
		}
	} else if len(opts) == 0 {
		rows = append(rows, row{u.text("2", " nothing fits /"+u.filter)})
	}
	keyW, nameW := u.optCols()
	section := ""
	for i, o := range opts {
		if sections && o.section != section {
			section = o.section
			rows = append(rows, row{u.text("35", " "+section)})
		}
		keys, kstyle := u.keyOf[o].keys, "33"
		if u.mode == "find" && i == 0 {
			keys, kstyle = "⏎", "1;33"
		}
		rows = append(rows, row{u.text("", " "), u.textW(kstyle, keys, keyW),
			u.widget("o:"+o.primary, onStyle(o.on), u.optName(o), nameW, func() { u.toggleOpt(o) }),
			u.textW("2", " "+o.short, max(0, W-nameW-keyW-1))})
	}
	return rows
}

// ---------------------------------------------------------------------------
// no terminal: the three steps as text

// printChecklist lists the three steps — every row of each on a line of its
// own: the key to press for it, what it is, how the command says it — and the
// command they add up to.
func (b *builder) printChecklist(out io.Writer) {
	u := newTUI(b, true)
	width := func(s string) int { return utf8.RuneCountInString(s) }
	fmt.Fprintln(out, "tshare -w — any share in three steps: platform, type of share, options (in a terminal: space is next)")
	stepRows := func(n int, list []stepRow) {
		fmt.Fprintf(out, "%d %s — %s\n", n, steps[n].name, steps[n].ask)
		keyW, nameW, spellW := 0, 0, 0
		for _, r := range list {
			keyW, nameW, spellW = max(keyW, width(r.key)), max(nameW, width(r.name)), max(spellW, width(r.spell))
		}
		for _, r := range list {
			box := map[bool]string{true: "[x]", false: "[ ]"}[r.on]
			if r.radio {
				box = map[bool]string{true: "(x)", false: "( )"}[r.on]
			}
			fmt.Fprintf(out, " %-*s %s %-*s %-*s %s\n", keyW, r.key, box, nameW, r.name, spellW, r.spell, r.about)
		}
	}
	stepRows(1, u.platformRows())
	stepRows(2, u.kindRows())
	shown := u.listedOpts()
	name := func(o *option) string {
		if o.hint != "" {
			return o.label() + " " + o.hint
		}
		return o.label()
	}
	keyW, nameW := 0, 0
	for _, o := range shown {
		keyW, nameW = max(keyW, width(u.keyOf[o].keys)), max(nameW, width(name(o)))
	}
	fmt.Fprintf(out, "3 %s — %d more flags: the key to press, the flag, what it does (more: tshare help)\n", steps[3].name, len(shown))
	for _, sec := range b.sections {
		head := false
		for _, o := range shown {
			if o.section != sec {
				continue
			}
			if !head {
				head = true
				fmt.Fprintln(out, sec)
			}
			box := "[ ]"
			if o.on {
				box = "[x]"
			}
			fmt.Fprintf(out, " %-*s %s %-*s %s\n", keyW, u.keyOf[o].keys, box, nameW, name(o), o.short)
		}
	}
	fmt.Fprintf(out, "$ %s\n", b.commandLine(true))
}

// ---------------------------------------------------------------------------
// The computers screen of the terminal UI: the other route of `tshare -w`, by
// P. It shows what each of your computers does for the others (computers.go),
// and what keeps one from it. `a` adds a computer in three steps, like a share:
// what it is for, the one command to run there, and then what is happening on
// it, live, until it does what it was added for.
//
// Nothing here waits in silence: whatever is being waited for is a line of its
// own, with how long it has been, and what is done by hand is written down
// underneath as it goes.

type compScreen struct {
	on      bool
	list    []computer
	news    []newsLine
	read    time.Time // when they were last asked
	reading bool

	step    int // 0: the list; 1-3: adding one
	folders []joinFolder
	picked  map[string]bool // by path
	why     error           // why none can be added now
	rec     stateRec        // the invite
	since   time.Time       // …and since when it is there
	joined  joinedRec
	over    bool // it ended, and nobody had taken it

	log []logLine // what was done from here
}

type logLine struct {
	at   time.Time
	text string
}

// compSeams are what the screen asks and does, for a test to stand in for.
type compSeams struct {
	look   func() ([]computer, []newsLine)
	offer  func() ([]joinFolder, error)
	invite func(paths []string) (stateRec, error)
	joined func(share string) (joinedRec, bool)
	alive  func(share string) bool
	end    func(share string) error
}

func realSeams() compSeams {
	return compSeams{
		look: func() ([]computer, []newsLine) { return computers(), computerNews() },
		offer: func() ([]joinFolder, error) {
			if computerJoin == nil {
				return nil, fmt.Errorf("this tshare was built without Syncthing, which adding a computer goes by")
			}
			if err := computerJoin.Ready(); err != nil {
				return nil, err
			}
			return computerJoin.Folders()
		},
		invite: joinShare, joined: whoJoined,
		alive: func(id string) bool { return fileExists(stateFile(id)) },
		end:   stopShare,
	}
}

var addSteps = [4]string{1: "WHAT IT IS FOR", 2: "ONE COMMAND THERE", 3: "IT JOINS"}

func (u *tui) openComputers() {
	u.comp.on, u.scroll, u.status = true, 0, ""
	u.compLook()
}

func (u *tui) closeComputers() {
	u.comp.on, u.scroll, u.status = false, 0, ""
	if u.comp.step == 3 || u.comp.step == 1 {
		u.comp.step = 0
	}
}

// compLook asks what every computer does, on the side: Syncthing may take a
// moment to answer.
func (u *tui) compLook() {
	if u.comp.reading {
		return
	}
	u.comp.reading = true
	go func() {
		list, news := u.seams.look()
		u.post <- func() {
			u.comp.reading, u.comp.read, u.comp.list, u.comp.news = false, time.Now(), list, news
		}
	}()
}

// compTick is what the screen does by itself, every second or so.
func (u *tui) compTick() {
	c := &u.comp
	if c.step == 2 && c.rec.ID != "" {
		if j, ok := u.seams.joined(c.rec.ID); ok {
			c.joined, c.step, u.scroll = j, 3, 0
			u.status = "✓ " + j.Name + " has joined"
			c.read = time.Time{}
		} else if !c.over && !u.seams.alive(c.rec.ID) {
			c.over = true
		}
	}
	if c.on && time.Since(c.read) > 4*time.Second {
		u.compLook()
	}
}

func (u *tui) compSay(f string, a ...any) {
	line := logLine{time.Now(), fmt.Sprintf(f, a...)}
	u.comp.log = append(u.comp.log, line)
	if n := len(u.comp.log); n > 30 {
		u.comp.log = u.comp.log[n-30:]
	}
}

// ---------------------------------------------------------------------------
// its keys

// compKey is a key on the computers screen; false for one it leaves to the rest.
func (u *tui) compKey(k string) bool {
	c := &u.comp
	if act := u.compAct(k); act != nil {
		act()
		return true
	}
	switch k {
	case "P":
		u.closeComputers()
	case "w":
		u.closeComputers()
		u.step = 0
	case "\x7f", "\b":
		switch {
		case c.step == 0:
			u.closeComputers()
		case c.step == 2 && !c.over:
			c.step, u.status = 0, "the command stays good: a shows it again"
		default:
			c.step = 0
		}
		u.scroll = 0
	case "C":
		u.copy(u.compCommand(), "command")
	case "?":
		u.compHelp()
	case "\x1b":
		if u.busy != "" {
			u.mode, u.prompt = "confirm", "Still "+u.busy+": quitting now breaks it off. Quit? (y/n)"
			u.yes = func() { u.action = "quit" }
			return true
		}
		return false
	case "\x1b[A", "\x1b[B", "\x1b[5~", "\x1b[6~", "\x1b[H", "\x1b[1~", "\x1b[F", "\x1b[4~", "\x03", "\x04":
		return false
	default:
		u.status = "that key does nothing here · " + strings.TrimSpace(u.compLegend())
	}
	return true
}

// compAct is what a key does in the step the screen is at, nil for nothing.
func (u *tui) compAct(k string) func() {
	c := &u.comp
	switch c.step {
	case 0:
		switch {
		case k == "a":
			return u.compAdd
		case k == "u" && u.canUpdate():
			return u.compUpdate
		}
	case 1:
		for _, r := range u.compRows() {
			if r.key == k {
				return r.press
			}
		}
		if k == " " || k == "\r" {
			return u.compInvite
		}
	case 2:
		switch {
		case k == "c" && !c.over:
			return func() { u.copy(joinCommand(c.rec), "command") }
		case k == "x" && !c.over:
			return u.compEnd
		case k == "a" && c.over:
			return func() { c.rec, c.over = stateRec{}, false; u.compAdd() }
		case k == " " || k == "\r":
			return func() { u.status = "it goes on by itself, as soon as the other computer has run the command" }
		}
	case 3:
		if k == " " || k == "\r" {
			return func() { c.step, c.rec, u.scroll, u.status = 0, stateRec{}, 0, "" }
		}
	}
	return nil
}

func (u *tui) canUpdate() bool { return updateNow != nil && updateNow.Any() }

// compAdd is a: a computer is added, from the first step or where it was left.
func (u *tui) compAdd() {
	c := &u.comp
	if c.rec.ID != "" && !c.over && u.seams.alive(c.rec.ID) {
		c.step, u.scroll, u.status = 2, 0, ""
		return
	}
	u.async("asking Syncthing what a computer can be given", func() func() {
		folders, err := u.seams.offer()
		return func() {
			c.step, c.why, c.folders, c.picked, u.scroll, u.status = 1, err, folders, map[string]bool{}, 0, ""
			for _, f := range folders {
				if f.Special != nil && (len(c.news) > 0 || len(folders) == 1) {
					c.picked[f.Path] = true
				}
			}
		}
	})
}

func (u *tui) compPaths() (paths []string) {
	for _, f := range u.comp.folders {
		if u.comp.picked[f.Path] {
			paths = append(paths, f.Path)
		}
	}
	return paths
}

// compInvite is space after the first step: it makes the command.
func (u *tui) compInvite() {
	c, paths := &u.comp, u.compPaths()
	switch {
	case c.why != nil:
		u.status = "✗ " + oneLine(c.why)
		return
	case len(paths) == 0:
		u.status = "tick at least one: that is what the other computer will do"
		return
	}
	u.async("making the command: an invite that is good once", func() func() {
		rec, err := u.seams.invite(paths)
		return func() {
			if err != nil {
				u.status = "✗ " + oneLine(err)
				return
			}
			c.step, c.rec, c.since, c.over, u.scroll = 2, rec, time.Now(), false, 0
			u.copy(joinCommand(rec), "command")
		}
	})
}

func (u *tui) compEnd() {
	c := &u.comp
	id := c.rec.ID
	u.async("ending the invite", func() func() {
		err := u.seams.end(id)
		return func() {
			if err != nil {
				u.status = "✗ " + oneLine(err)
				return
			}
			c.step, c.rec, u.scroll, u.status = 0, stateRec{}, 0, "✓ the command doesn't work any more"
		}
	})
}

// compUpdate is u: what the computers do by themselves in time, now.
func (u *tui) compUpdate() {
	if u.busy == "" {
		u.comp.log = nil
	}
	u.async(updateNow.Doing, func() func() {
		err := updateNow.Do(func(f string, a ...any) {
			u.post <- func() { u.compSay(f, a...) }
		})
		return func() {
			if err != nil {
				u.compSay("✗ %s", oneLine(err))
				u.status = "✗ " + oneLine(err)
			} else {
				u.status = "✓ done: " + updateNow.Label
			}
			u.compLook()
		}
	})
}

// ---------------------------------------------------------------------------
// drawing it

func (u *tui) compHead() []row {
	c := &u.comp
	if c.step == 0 {
		back := []cell{u.widget("c:back", "2", "⌫ back", 6, func() { u.compKey("\x7f") }), u.text("", " ")}
		return []row{spread(u.W, []cell{u.text("1;36", " tshare "), u.text("1", " YOUR COMPUTERS")}, back)}
	}
	lead := " add a computer "
	if u.W < 90 {
		lead = " add "
	}
	return u.stepBar(lead, "", false, c.step, 3, func(n int) string { return addSteps[n] }, func(n int) []cell {
		style := "2"
		if n <= c.step {
			style = ""
		}
		text := ""
		switch n {
		case 1:
			var names []string
			for _, f := range c.folders {
				if c.picked[f.Path] {
					names = append(names, compName(f))
				}
			}
			text = cmp.Or(strings.Join(names, ", "), "nothing picked")
		case 2:
			switch {
			case c.step > 2:
				text = "it was run"
			case c.over:
				text = "it has run out"
			case c.step == 2:
				text = "waiting for it"
			}
		case 3:
			text = c.joined.Name
		}
		return []cell{u.text(style, text)}
	}, nil)
}

func compName(f joinFolder) string {
	if f.Special != nil {
		return "iPhone apps"
	}
	return f.Label
}

func (u *tui) compBody() []row {
	switch u.comp.step {
	case 1:
		return u.compChoose()
	case 2:
		return u.compWait()
	case 3:
		return u.compJoins()
	}
	return u.compList()
}

// para is a text over as many rows as it takes, after a lead on the first.
func (u *tui) para(lead []cell, style, text string) (rows []row) {
	indent := rowWidth(lead)
	for i, l := range wrapText(text, max(20, u.W-indent-1)) {
		if i > 0 {
			lead = []cell{{w: indent}}
		}
		rows = append(rows, append(slices.Clone(row(lead)), u.text(style, l)))
	}
	return rows
}

// wrapText breaks a text into lines of at most w columns, between words.
func wrapText(s string, w int) (out []string) {
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && displayWidth(line)+1+displayWidth(word) > w {
			out, line = append(out, line), ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(out, line)
}

var markStyle = map[string]string{"✓": "32", "⚠": "1;33", "✗": "1;31", "⏳": "33"}

func (u *tui) compList() (rows []row) {
	c := &u.comp
	right := "asked " + ago(c.read)
	if c.read.IsZero() {
		right = "⏳ asking them…"
	}
	rows = append(rows, spread(u.W, []cell{u.text("1", " What each does for the others, and what is left to do")}, []cell{u.text("2", right+" ")}))
	if len(c.news) > 0 {
		rows = append(rows, row{u.text("35", " IPHONE APPS")})
		for _, n := range c.news {
			rows = append(rows, u.para([]cell{u.text(markStyle[n.Mark], " "+n.Mark+" ")}, "", n.Text)...)
		}
	}
	if len(c.list) > 0 {
		rows = append(rows, row{u.text("35", fmt.Sprintf(" COMPUTERS %d", len(c.list)))})
	}
	nameW, whenW := 0, 0
	for _, x := range c.list {
		nameW, whenW = max(nameW, min(20, displayWidth(x.Name))), max(whenW, displayWidth(x.when()))
	}
	for _, x := range c.list {
		dot, style := "○", "2"
		if x.Here {
			dot, style = "●", "32"
		}
		lead := []cell{u.text(style, " "+dot+" "), u.textW("1", x.Name, nameW), u.textW("2", "  "+x.when(), whenW+3)}
		parts := x.Parts
		if len(parts) == 0 {
			parts = []computerPart{{Icon: "·", Does: "nothing for the others yet"}}
		}
		for _, p := range parts {
			if p.Does != "" {
				rows = append(rows, u.para(append(lead, u.icon(p.Icon)), "", p.Does)...)
				lead = []cell{{w: rowWidth(lead)}}
			}
			if p.Todo != "" {
				rows = append(rows, u.para(append(lead, u.text("1;33", "⚠  ")), "1;33", p.Todo)...)
				lead = []cell{{w: rowWidth(lead)}}
			}
		}
	}
	if len(c.list) == 1 {
		rows = append(rows, row{u.text("2", "   no other computer yet")})
	}
	rows = append(rows, row{u.text("35", " DO")})
	do := func(id, key, name, about string, act func()) {
		rows = append(rows, row{u.text("33", " "+key+"  "), u.widget(id, "1", name, displayWidth(name), act), u.textW("2", "  "+about, max(0, u.W-6-displayWidth(name)))})
	}
	add, about := "add a computer", "run one command there, and it does what you pick"
	if c.rec.ID != "" && !c.over {
		add, about = "the computer being added", "its command is waiting to be run"
	}
	do("c:add", "a", add, about, u.compAdd)
	if u.canUpdate() {
		do("c:update", "u", updateNow.Label, "build, sign and install, and watch it happen", u.compUpdate)
	}
	return append(rows, u.compLog()...)
}

func (u *tui) compLog() (rows []row) {
	c := &u.comp
	if len(c.log) == 0 {
		return nil
	}
	head := " WHAT WAS DONE"
	if u.busy != "" {
		head = " HAPPENING NOW"
	}
	rows = append(rows, row{u.text("35", head)})
	for i, l := range c.log {
		mark, text := "·", l.text
		for m := range markStyle {
			if rest, ok := strings.CutPrefix(text, m+" "); ok {
				mark, text = m, rest
			}
		}
		if i == len(c.log)-1 && u.busy != "" && mark == "·" {
			mark, text = "⏳", text+" "+seconds(time.Since(l.at))
		}
		rows = append(rows, u.para([]cell{u.text("2", " "+l.at.Format("15:04:05")+" "), u.icon(mark)}, markStyle[mark], text)...)
	}
	return rows
}

// compRows is the first step: what a computer can be given, a letter each.
func (u *tui) compRows() (rows []stepRow) {
	c := &u.comp
	taken := map[string]bool{"w": true}
	letter := func(name string) string {
		for _, r := range strings.ToLower(name) + "abcdefghijklmnopqrstuvxyz123456789" {
			if k := string(r); (r >= 'a' && r <= 'z' || r >= '1' && r <= '9') && !taken[k] {
				taken[k] = true
				return k
			}
		}
		return ""
	}
	for _, f := range c.folders {
		r := stepRow{id: "c:pick:" + f.Path, on: c.picked[f.Path], press: func() {
			c.picked[f.Path] = !c.picked[f.Path]
			u.status = compName(f) + map[bool]string{true: " · it will be on that computer", false: " · not on that computer"}[c.picked[f.Path]]
		}}
		if f.Special != nil {
			r.group, r.name, r.icon, r.about = "YOUR IPHONE", compName(f), "📱", f.Special.Offer
		} else {
			r.group, r.name, r.icon, r.about = "SYNCTHING FOLDERS", fitW(f.Label, min(24, displayWidth(f.Label))), "📁", "keep "+shortPath(f.Path)+" the same on both"
		}
		r.key = letter(r.name)
		rows = append(rows, r)
	}
	return rows
}

func (u *tui) compChoose() []row {
	c := &u.comp
	next := u.widget("c:next", "1;33", "space ▸ 2 make the command", 26, u.compInvite)
	rows := []row{spread(u.W, []cell{u.text("1", " What is it for?"), u.text("2", u.fit(u.W-46, "  a letter ticks its row"))}, []cell{next, {w: 1}})}
	if c.why != nil {
		return append(rows, u.para([]cell{u.text("1;33", " ⚠ ")}, "", capital(oneLine(c.why)))...)
	}
	rows = append(rows, u.drawRows(u.compRows())...)
	needs := "Syncthing, running"
	for _, f := range c.folders {
		if f.Special != nil && c.picked[f.Path] {
			needs += "; " + f.Special.Needs
		}
	}
	return append(rows, u.para([]cell{u.text("35", " THERE IT TAKES ")}, "", needs)...)
}

// compDoes is what the command does there, step by step.
func (u *tui) compDoes() (does []string) {
	c := &u.comp
	var names []string
	for _, f := range c.folders {
		if c.picked[f.Path] {
			names = append(names, compName(f))
			if f.Special != nil {
				does = append(does, "puts tshare there, if there is none yet")
			}
		}
	}
	return append(does, "connects Syncthing there with the one here: nothing to accept on either", "starts to sync "+someOf(names, 3))
}

func (u *tui) compWait() []row {
	c := &u.comp
	if c.over {
		rows := []row{{u.text("1;33", " ⚠ "), u.text("1", "That command has run out, and nobody used it.")}}
		return append(rows, row{u.text("33", " a "), u.widget("c:again", "1", "make a new one", 14, func() { u.compAct("a")() })})
	}
	rows := []row{spread(u.W, []cell{u.text("1", " Run this on the other computer"), u.text("2", u.fit(u.W-52, ", with Syncthing running there"))},
		[]cell{u.widget("c:copy", "1;33", "copy it", 7, func() { u.compAct("c")() }), u.keyHint("c"), {w: 1}})}
	cmd := joinCommand(c.rec)
	for len(cmd) > 0 { // whole, however long it is: it may have to be read off the screen
		n := min(len(cmd), max(20, u.W-6))
		rows = append(rows, row{u.text("", "   "), u.text("1;32", cmd[:n])})
		cmd = cmd[n:]
	}
	left := max(0, joinFor-time.Since(c.since))
	rows = append(rows, u.para([]cell{u.text("33", " ⏳ ")}, "33", fmt.Sprintf("waiting for that computer… %s · good once, for %s more", seconds(time.Since(c.since)), humanDur(left)))...)
	rows = append(rows, row{u.text("35", " WHAT IT DOES THERE")})
	for i, d := range u.compDoes() {
		rows = append(rows, u.para([]cell{u.text("2", fmt.Sprintf(" %d ", i+1))}, "", d)...)
	}
	rows = append(rows, row{u.text("35", " MEANWHILE")})
	rows = append(rows, row{u.text("33", " ⌫ "), u.widget("c:back", "", "leave this screen: the command stays good", 41, func() { u.compKey("\x7f") })})
	return append(rows, row{u.text("33", " x "), u.widget("c:end", "", "end it: the command stops working", 33, u.compEnd)})
}

func (u *tui) compJoins() []row {
	c := &u.comp
	var it *computer
	for i, x := range c.list {
		if x.id == c.joined.ID || x.id == "" && !x.Self && x.names[plainComputer(c.joined.Name)] {
			it = &c.list[i]
		}
	}
	rows := []row{spread(u.W, []cell{u.text("1", " What is happening on "+c.joined.Name)},
		[]cell{u.widget("c:done", "1;33", "space ▸ all computers", 21, func() { u.compAct(" ")() }), {w: 1}})}
	line := func(mark, text string) {
		rows = append(rows, u.para([]cell{u.text(cmp.Or(markStyle[mark], "2"), " "), u.icon(mark)}, map[string]string{"⚠": "1;33"}[mark], text)...)
	}
	waited := " " + seconds(time.Since(c.joined.At))
	line("✓", "it ran the command, and the two Syncthings know each other")
	switch {
	case it != nil && it.Here:
		line("✓", "it is in touch with this computer")
	default:
		line("⏳", "the two are finding each other: up to a minute or so…"+waited)
	}
	for _, f := range c.folders {
		if !c.picked[f.Path] {
			continue
		}
		if f.Special == nil {
			line("🔄", f.Label+" syncs")
			continue
		}
		i := -1
		if it != nil {
			i = slices.IndexFunc(it.Parts, func(p computerPart) bool { return p.Icon == "📱" })
		}
		switch {
		case i < 0:
			line("⏳", "iPhone apps: waiting for it to say what it can do…"+waited)
		case it.Parts[i].Todo != "":
			line("⚠", "iPhone apps: still to do there: "+it.Parts[i].Todo)
		default:
			line("✓", "iPhone apps: "+it.Parts[i].Does)
		}
	}
	return rows
}

// compCommand is the same as a command line, for the row at the bottom.
func (u *tui) compCommand() string {
	if u.comp.step == 0 || len(u.compPaths()) == 0 {
		if u.comp.step > 0 {
			return "tshare computers add"
		}
		return "tshare computers"
	}
	cmd := "tshare computers add"
	for _, f := range u.comp.folders {
		switch {
		case !u.comp.picked[f.Path]:
		case f.Special != nil:
			cmd += " --iphone"
		default:
			cmd += " " + pathWord(f.Path)
		}
	}
	return cmd
}

// pathWord is a path as one word of a command line.
func pathWord(p string) string {
	if short := shortPath(p); !strings.ContainsAny(short[1:], " \t'\"$`\\!*?[]{}()<>|&;#~") {
		return short
	}
	return shQuote(p)
}

func (u *tui) compLegend() string {
	c := &u.comp
	switch {
	case c.step == 1:
		return u.fit(u.W, " a letter ticks its row · space makes the command · ⌫ back · ? help · esc quit", " space makes the command · ⌫ back · esc quit")
	case c.step == 2 && c.over:
		return " a make a new one · ⌫ back · esc quit"
	case c.step == 2:
		return u.fit(u.W, " c copy the command · ⌫ leave it waiting · x end it · ? help · esc quit", " c copy · ⌫ leave it waiting · x end it · esc quit")
	case c.step == 3:
		return " space all computers · ? help · esc quit"
	case u.canUpdate():
		return u.fit(u.W, " a add a computer · u update the iPhone's apps now · ⌫ back · w your shares · esc quit", " a add a computer · u update now · ⌫ back · esc quit")
	}
	return " a add a computer · ⌫ back · w your shares · ? help · esc quit"
}

func (u *tui) compHelp() {
	u.mode = "overlay"
	u.overlay = []string{
		"your computers — what each does for the others", "",
		"●  in touch now    ○  not heard of just now",
		"🔄 syncs folders with this one, through Syncthing",
		"🪞 keeps copies of your shares, for when this one is off (tshare peer)",
		"📱 keeps your iPhone's own apps signed and up to date (tshare ios)",
		"⚠  what keeps it from that, and what to do about it", "",
		"ADDING ONE    a, then three steps:",
		"  1 tick what it is for   2 run one command there   3 watch it join",
		"  The command is good once, for an hour. There is nothing to accept on",
		"  either computer, and nothing that is there already is changed.", "",
		"IPHONE APPS   An app you build yourself stops opening after 7 days with a",
		"  free Apple ID. The computers see to it before that, in turns: the one",
		"  with the source first, another when that one is off or can't.", "",
		"u  do it now    C  copy the command    ⌫  back    w  your shares    esc  quit",
	}
}

// ago is how long since, for something recent.
func ago(t time.Time) string {
	if d := time.Since(t); d >= time.Minute {
		return humanDur(d) + " ago"
	} else if d >= 2*time.Second {
		return seconds(d) + " ago"
	}
	return "just now"
}

// seconds is how long something has taken so far: 8s, 1m20s.
func seconds(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}
