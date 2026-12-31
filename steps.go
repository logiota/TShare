//go:build unix && !notui

package main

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

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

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

// computersRow is the way to the other route (tui_computers.go).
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
