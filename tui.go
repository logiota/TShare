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
// is next. That is steps.go.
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
	step     int  // 0: the shares; 1-3: the steps of a new one (steps.go)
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

	comp  compScreen // the computers screen (tui_computers.go)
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
