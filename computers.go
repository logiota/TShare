//go:build unix

package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// tshare computers: your computers, and what each does for the others
//
// Three modules make one computer do something for another: Syncthing
// (syncthing.go), copies of shares (peer.go) and iPhone apps (iphone.go). Each
// knows the others in its own way; here they are one list, by computer. The
// terminal UI shows it too (tui_computers.go), and that is where one is added
// most easily: pick what it is for, and run one command there.
//
// Adding goes by a Syncthing invite, so a computer that is added syncs like any
// other. What a module needs on all of them is a folder of its own that
// Syncthing keeps the same everywhere (specialFolder): the invite offers it like
// any folder, and tshare on the other side puts it where the module looks.

// computerRow is what one module knows of one computer.
type computerRow struct {
	ID    string   // its Syncthing device ID, where that is known: it says for certain which one this is
	Names []string // what it goes by
	Named bool     // …the first of them being what a person called it
	Self  bool
	Seen  time.Time // zero when nobody can say
	Here  bool      // it is in touch right now
	Part  computerPart
}

// computerPart is one thing a computer does.
type computerPart struct {
	Icon string `json:"icon"`
	Does string `json:"does"`
	Todo string `json:"todo,omitempty"` // what keeps it from doing so
}

type computer struct {
	Name  string         `json:"name"`
	Self  bool           `json:"this_one,omitempty"`
	Seen  time.Time      `json:"seen,omitempty"`
	Here  bool           `json:"in_touch"`
	Parts []computerPart `json:"parts"`

	id    string
	names map[string]bool
}

var (
	computerSources []func() []computerRow
	computerNames   []func() string // what else this one is known by
	computerID      func() string   // its Syncthing device ID, "" when that can't be told

	// newsSources are the lines above the list: what the computers do together
	newsSources []func() []newsLine
	// updateNow does by hand what the computers do by themselves in time
	updateNow *computerWork
	// computerJoin is how one is added; the Syncthing module sets it
	computerJoin *joinHooks
)

type newsLine struct {
	Mark string // ✓ ⚠ ·
	Text string
}

type computerWork struct {
	Label string // "update the iPhone's apps now"
	Doing string // "updating the iPhone's apps"
	Any   func() bool
	Do    func(say func(string, ...any)) error
}

type joinHooks struct {
	Ready   func() error // why none can be added now
	Folders func() ([]joinFolder, error)
}

// joinFolder is something a computer that is added can be given.
type joinFolder struct {
	Label, Path string
	Special     *specialFolder // a module's own, nil for a folder of yours
}

// specialFolder is one that a module keeps the same on every computer.
type specialFolder struct {
	Prefix string                         // its ID in Syncthing starts with this: how tshare there knows it
	Label  string                         // its name in Syncthing
	Offer  string                         // what a computer that gets it will do
	Needs  string                         // what that takes there
	Dir    func() string                  // where it is
	Make   func()                         // make it, and this computer one that uses it
	Joined func(say func(string, ...any)) // this computer has just been given it
}

var specialFolders []specialFolder

func specialByID(id string) *specialFolder {
	for i, sf := range specialFolders {
		if strings.HasPrefix(id, sf.Prefix) {
			return &specialFolders[i]
		}
	}
	return nil
}

// computerName is what this computer calls itself.
func computerName() string {
	name, _ := os.Hostname()
	return cmp.Or(strings.TrimSuffix(name, ".local"), "this computer")
}

func computerAliases() (out []string) {
	for _, f := range computerNames {
		if n := f(); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// someOf is a list in a few words: Notes, Pictures and 3 more.
func someOf(names []string, n int) string {
	if len(names) <= n+1 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
}

func plainComputer(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if short, _, ok := strings.Cut(name, "."); ok && !strings.Contains(short, " ") {
		name = short // studio.local, studio.tail1234.ts.net
	}
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '_' || r == '\'' || r == '’' {
			return -1
		}
		return r
	}, name)
}

// computers is every computer there is, this one first.
func computers() []computer {
	all := []*computer{{Name: computerName(), Self: true, Here: true, names: map[string]bool{plainComputer(computerName()): true}}}
	var rows []computerRow
	for _, src := range computerSources {
		rows = append(rows, src()...)
	}
	// those with an ID first: a name alone then finds the right one
	slices.SortStableFunc(rows, func(a, b computerRow) int {
		has := func(r computerRow) int {
			if r.ID != "" {
				return 0
			}
			return 1
		}
		return cmp.Compare(has(a), has(b))
	})
	for _, r := range rows {
		var at *computer
		for _, c := range all {
			known := r.ID != "" && c.id != ""
			switch {
			case r.Self != c.Self && (r.Self || known && r.ID != c.id):
			case r.Self && c.Self, known && r.ID == c.id:
				at = c
			case !known && !c.Self && at == nil && slices.ContainsFunc(r.Names, func(n string) bool { return c.names[plainComputer(n)] }):
				at = c
			}
		}
		if at == nil {
			at = &computer{Name: "?", names: map[string]bool{}}
			if len(r.Names) > 0 {
				at.Name = r.Names[0]
			}
			all = append(all, at)
		}
		at.id = cmp.Or(at.id, r.ID)
		if r.Named && len(r.Names) > 0 && r.Names[0] != "" {
			at.Name = r.Names[0]
		}
		for _, n := range r.Names {
			at.names[plainComputer(n)] = true
		}
		if r.Seen.After(at.Seen) {
			at.Seen = r.Seen
		}
		at.Here = at.Here || r.Here
		if r.Part.Does != "" || r.Part.Todo != "" {
			at.Parts = append(at.Parts, r.Part)
		}
	}
	out := make([]computer, len(all))
	for i, c := range all {
		out[i] = *c
	}
	slices.SortStableFunc(out[1:], func(a, b computer) int {
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

func computerNews() (out []newsLine) {
	for _, src := range newsSources {
		out = append(out, src()...)
	}
	return out
}

// when says when a computer was last heard of.
func (c computer) when() string {
	switch d := time.Since(c.Seen); {
	case c.Self:
		return "this one"
	case c.Here:
		return "in touch"
	case c.Seen.IsZero() || c.Seen.Year() < 2000:
		return "not heard of yet"
	case d < time.Minute:
		return "seen just now"
	default:
		return "last seen " + humanDur(d) + " ago"
	}
}

// ---------------------------------------------------------------------------
// adding one

const joinFor = time.Hour // how long the command is good

// joinShare starts the invite behind the one command. It is good once.
func joinShare(folders []string) (stateRec, error) {
	for _, sf := range specialFolders {
		if slices.Contains(folders, sf.Dir()) {
			sf.Make()
		}
	}
	return launchShare(append([]string{"syncthing", "-n", "1", "-e", joinFor.String(), "--no-copy"}, folders...))
}

// joinCommand is what to run on the computer that is added.
func joinCommand(rec stateRec) string {
	return "curl -fsS " + strings.TrimRight(rec.URL, "/") + "/join.sh | sh"
}

// joinedRec is who took an invite last: the share's process leaves it, whoever
// waits for the computer reads it.
type joinedRec struct {
	Share string    `json:"share"`
	Name  string    `json:"name"`
	ID    string    `json:"id"`
	At    time.Time `json:"at"`
}

func joinedFile() string { return filepath.Join(filepath.Dir(stateDir()), "joined.json") }

func whoJoined(share string) (joinedRec, bool) {
	var j joinedRec
	b, err := os.ReadFile(joinedFile())
	return j, err == nil && json.Unmarshal(b, &j) == nil && j.Share == share
}

// ---------------------------------------------------------------------------
// the command

func init() { register(cmdComputers, "computers", "computer") }

func cmdComputers(args []string) {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	var err error
	switch sub {
	case "", "ls", "status":
		computersShow()
	case "--json":
		b, _ := json.MarshalIndent(computers(), "", "  ")
		fmt.Println(string(b))
	case "add":
		err = computersAdd(args)
	default:
		err = fmt.Errorf("there is no `tshare computers %s` (tshare help computers)", sub)
	}
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

func computersShow() {
	fmt.Println()
	if news := computerNews(); len(news) > 0 {
		for _, n := range news {
			fmt.Printf("  %s %s\n", n.Mark, n.Text)
		}
		fmt.Println()
	}
	list := computers()
	for _, c := range list {
		mark := "○"
		if c.Here {
			mark = "●"
		}
		fmt.Printf("  %s %s · %s\n", mark, c.Name, c.when())
		if len(c.Parts) == 0 {
			fmt.Println("      nothing for the others yet")
		}
		for _, p := range c.Parts {
			if p.Does != "" {
				fmt.Printf("      %s %s\n", p.Icon, p.Does)
			}
			if p.Todo != "" {
				fmt.Printf("      ⚠ %s\n", p.Todo)
			}
		}
	}
	if len(list) == 1 {
		fmt.Println("\n  no other computer yet")
	}
	fmt.Println("\n  add one: tshare computers add · all of this on a screen of its own: tshare -w, then P")
}

func computersAdd(args []string) error {
	if computerJoin == nil {
		return errors.New("this tshare was built without Syncthing (-tags nosyncthing), which adding a computer goes by")
	}
	if err := computerJoin.Ready(); err != nil {
		return err
	}
	var paths []string
	special := func(sf specialFolder) { paths = append(paths, sf.Dir()) }
	for _, a := range args {
		switch {
		case a == "--iphone":
			i := slices.IndexFunc(specialFolders, func(sf specialFolder) bool { return sf.Prefix == "tshare-ios-" })
			if i < 0 {
				return errors.New("this tshare was built without iPhone apps (-tags noios)")
			}
			special(specialFolders[i])
		case strings.HasPrefix(a, "-"):
			return errors.New("tshare computers add [--iphone] [folder…]")
		default:
			paths = append(paths, a)
		}
	}
	if len(paths) == 0 {
		var could []string
		for _, sf := range specialFolders {
			could = append(could, "\n  tshare computers add --iphone     it helps to "+sf.Offer)
		}
		return errors.New("what is it for?" + strings.Join(could, "") + "\n  tshare computers add ~/Notes      it syncs this folder")
	}
	fmt.Println("\n  1 making an invite…")
	rec, err := joinShare(paths)
	if err != nil {
		return err
	}
	fmt.Printf("  2 on the other computer, with Syncthing running there, run:\n\n      %s\n\n", joinCommand(rec))
	fmt.Printf("    Good once, for %s. Whoever runs it gets what you chose, so give it to nobody else.\n", humanDur(joinFor))
	if fi, err := os.Stdout.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	fmt.Print("  3 waiting for it… (Ctrl-C is fine: the command stays good) ")
	for {
		time.Sleep(500 * time.Millisecond)
		if j, ok := whoJoined(rec.ID); ok {
			fmt.Printf("\n  ✓ %s has joined. How it is getting on: tshare computers\n\n", j.Name)
			return nil
		}
		if _, err := os.Stat(stateFile(rec.ID)); err != nil {
			fmt.Println("\n  the invite has ended, and nobody took it")
			return nil
		}
	}
}
