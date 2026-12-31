//go:build unix && !notui

package main

// The computers screen of the terminal UI: the other route of `tshare -w`, by
// P. It shows what each of your computers does for the others (computers.go),
// and what keeps one from it. `a` adds a computer in three steps, like a share:
// what it is for, the one command to run there, and then what is happening on
// it, live, until it does what it was added for.
//
// Nothing here waits in silence: whatever is being waited for is a line of its
// own, with how long it has been, and what is done by hand is written down
// underneath as it goes.

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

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
