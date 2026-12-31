//go:build unix && !notui

package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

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
