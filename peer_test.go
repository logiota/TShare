//go:build unix && !nopeer

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Each option goes along with a copy, stays behind, or keeps a share from being
// copied. A new one has to be put in one of the lists: left out, a copy could
// show visitors more than the share does.
func TestEveryFlagIsCopiedOrNot(t *testing.T) {
	fl := flag.NewFlagSet("", flag.ContinueOnError)
	registerFlags(fl, defaultConfig())
	known := map[string]bool{}
	fl.VisitAll(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "__") {
			return
		}
		known[f.Name] = true
		n := 0
		for _, in := range []bool{copyCarries[f.Name], copyOwn[f.Name], copyNever[f.Name] != ""} {
			if in {
				n++
			}
		}
		if n != 1 {
			t.Errorf("--%s is in %d of copyCarries, copyOwn and copyNever, want one", f.Name, n)
		}
	})
	for _, m := range []map[string]bool{copyCarries, copyOwn} {
		for name := range m {
			if !known[name] {
				t.Errorf("there is no --%s", name)
			}
		}
	}
	for name := range copyNever {
		if !known[name] {
			t.Errorf("there is no --%s", name)
		}
	}
}

func TestWhatIsCopied(t *testing.T) {
	home := t.TempDir()
	home, _ = filepath.EvalSymlinks(home)
	t.Setenv("HOME", home)
	dir := filepath.Join(home, "app")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(home, "a.txt"), []byte("a"), 0o644)
	spec := func(change func(*share, *config)) copySpec {
		c := defaultConfig()
		s := &share{cfg: c, id: "abc123", mode: "file", token: "tok", baseURL: "https://one.example/tok", password: "pw",
			roots: []rootEnt{{Name: "a.txt", Abs: filepath.Join(home, "a.txt")}}}
		change(s, c)
		return s.copySpec()
	}
	sp := spec(func(s *share, c *config) {
		c.RequireID, c.StripExif, c.Port, c.Persist, c.HTTPSPort = true, true, 9, true, 8443
	})
	sort.Strings(sp.Flags)
	if want := []string{"--https-port=8443", "--require-identity=true", "--strip-exif=true"}; sp.Why != "" || !reflect.DeepEqual(sp.Flags, want) || sp.Password != "pw" || sp.Roots[0].Base != "a.txt" {
		t.Errorf("a file: %+v", sp)
	}
	sp = spec(func(s *share, c *config) {
		s.mode, c.RunDir, c.RunCmd, c.wantPort = "server", dir, []string{"node", dir + "/server.js", "--data=" + dir, dir}, 3000
	})
	if sp.Why != "" || sp.Port != 3000 || !reflect.DeepEqual(sp.App, []string{"node", "\x00/server.js", "--data=" + dir, "\x00"}) || sp.Roots[0].Abs != dir {
		t.Errorf("an app: %+v", sp)
	}
	for name, change := range map[string]func(*share, *config){
		"one download":             func(s *share, c *config) { s.maxDL.Store(1) },
		"a byte limit":             func(s *share, c *config) { s.maxBytes = 1 },
		"an inbox":                 func(s *share, c *config) { s.mode, s.upDir = "inbox", dir },
		"a passkey":                func(s *share, c *config) { c.KLock = true },
		"somebody else's server":   func(s *share, c *config) { s.mode, c.Server = "server", true },
		"a room":                   func(s *share, c *config) { s.mode, c.Room = "room", true },
		"the LAN only":             func(s *share, c *config) { c.Local = true },
		"a transcoded video":       func(s *share, c *config) { c.Transcode = true },
		"an app in all of home":    func(s *share, c *config) { s.mode, c.RunDir, c.RunCmd = "server", home, []string{"npm", "start"} },
		"a folder above home":      func(s *share, c *config) { s.mode, s.roots = "dir", []rootEnt{{Abs: filepath.Dir(home), IsDir: true}} },
		"a kind nobody thought of": func(s *share, c *config) { s.mode = "hologram" },
	} {
		if sp := spec(change); sp.Why == "" || len(sp.Roots)+len(sp.App) > 0 {
			t.Errorf("%s can't be in two places: %+v", name, sp)
		}
	}
}

func treeOf(t *testing.T, app bool, dir string) ([]string, *copyTree) {
	t.Helper()
	tr, err := walkCopy([]copyRoot{{filepath.Base(dir), dir}}, app)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range tr.Files {
		names = append(names, strings.TrimPrefix(f.P, "0/"+filepath.Base(dir)))
	}
	sort.Strings(names)
	return names, tr
}

func TestWhichFilesAreCopied(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	put := func(name, body string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	}
	put("a.txt", "a")
	put("sub/b.txt", "b")
	put(".env", "SECRET")
	put(".git/config", "x")
	put("data/.keep", "")
	os.Symlink("../a.txt", filepath.Join(dir, "sub", "in"))
	os.Symlink("/etc/passwd", filepath.Join(dir, "out"))
	os.Symlink("../../secret", filepath.Join(dir, "sub", "up"))
	names, _ := treeOf(t, false, dir)
	if got := strings.Join(names, " "); got != " /a.txt /data /sub /sub/b.txt" {
		t.Errorf("of a folder, what its visitors can get: %q", got)
	}
	names, _ = treeOf(t, true, dir)
	if got := strings.Join(names, " "); got != " /.env /a.txt /data /data/.keep /sub /sub/b.txt /sub/in" {
		t.Errorf("of an app, all of it but its history and links that lead out: %q", got)
	}
}

func TestCheckTree(t *testing.T) {
	ok := []copyFile{{P: "0/d", D: true}, {P: "0/d/a", S: 1}, {P: "0/d/l", L: "a"}, {P: "0/d/s", D: true}, {P: "0/d/s/l", L: "../a"}}
	if err := checkTree(ok); err != nil {
		t.Error(err)
	}
	for name, bad := range map[string][]copyFile{
		"up":                {{P: "../x"}},
		"absolute":          {{P: "/etc/x"}},
		"up inside":         {{P: "0/d/../../../x"}},
		"no root":           {{P: "x"}},
		"twice":             {{P: "0/d", D: true}, {P: "0/d", D: true}},
		"a link out":        {{P: "0/d/l", L: "../../x"}},
		"an absolute link":  {{P: "0/d/l", L: "/etc"}},
		"a crooked link":    {{P: "0/d/l", L: "s/../../../x"}},
		"through a link":    {{P: "0/d/l", L: "s"}, {P: "0/d/l/x"}},
		"through a file":    {{P: "0/d/f", S: 1}, {P: "0/d/f/x"}},
		"a root's own link": {{P: "0/d", L: "e"}},
	} {
		if checkTree(bad) == nil {
			t.Errorf("%s should be refused", name)
		}
	}
	for _, sp := range []copySpec{{ID: "../../x", Roots: []copyRoot{{Base: "a"}}}, {ID: "abc123", Roots: []copyRoot{{Base: ".."}}},
		{ID: "abc123", Roots: []copyRoot{{Base: "a/b"}}}, {ID: "abc123", Index: "../x", Roots: []copyRoot{{Base: "a"}}}, {ID: "abc123"}} {
		if sp.sound() {
			t.Errorf("%+v should be refused", sp)
		}
	}
	if got := ownFlags([]string{"--site=true", "--copyparty-args=-v /:/:rw", "-p=x", "--no-notify=true", "--d-start=rm -rf ~", "--", "x"}); strings.Join(got, " ") != "--no-notify=true --site=true" {
		t.Errorf("options another machine sends: %q", got)
	}
}

// folderSource serves a folder as the first machine does; the hooks play what
// happens to it meanwhile.
type folderSource struct {
	roots  []copyRoot
	app    bool
	onTree func(n int)
	onFile func(f copyFile) error
	trees  int
	sent   atomic.Int64
	cut    int64 // each file breaks off after this many bytes
}

func (s *folderSource) tree(context.Context, string) ([]copyFile, error) {
	s.trees++
	if s.onTree != nil {
		s.onTree(s.trees)
	}
	t, err := walkCopy(s.roots, s.app)
	if err != nil {
		return nil, err
	}
	return t.Files, nil
}

func (s *folderSource) file(_ context.Context, _ string, f copyFile, from int64) (io.ReadCloser, error) {
	if s.onFile != nil {
		if err := s.onFile(f); err != nil {
			return nil, err
		}
	}
	p := filepath.Join(filepath.Dir(s.roots[0].Abs), strings.TrimPrefix(f.P, "0/"))
	b, err := os.ReadFile(p)
	if err != nil || int64(len(b)) != f.S {
		return nil, errChanged
	}
	b = b[from:]
	if s.cut > 0 && int64(len(b)) > s.cut {
		s.sent.Add(s.cut)
		return io.NopCloser(io.MultiReader(bytes.NewReader(b[:s.cut]), brokenReader{})), nil
	}
	s.sent.Add(int64(len(b)))
	return io.NopCloser(bytes.NewReader(b)), nil
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("the network went away") }

func TestCopyIsBroughtUpToDate(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	src := filepath.Join(t.TempDir(), "notes")
	put := func(name, body string, age time.Duration) {
		p := filepath.Join(src, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o755)
		at := time.Now().Add(-age)
		os.Chtimes(p, at, at)
	}
	put("one.txt", "one", time.Hour)
	put("sub/two.txt", "two", time.Hour)
	put("big.bin", strings.Repeat("0123456789", 1000), time.Hour)
	d := copyDir(filepath.Join(t.TempDir(), "abc123"))
	sp := copySpec{ID: "abc123", Title: "my notes", Roots: []copyRoot{{Base: "notes"}}}
	from := &folderSource{roots: []copyRoot{{"notes", src}}, app: true}
	sync := func() (string, error) {
		return d.sync(context.Background(), from, sp, func(int64, int64) {})
	}
	same := func(what string) {
		t.Helper()
		want, _ := treeOf(t, true, src)
		got, _ := treeOf(t, true, filepath.Join(string(d), "files", "0", "notes"))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the copy has %q, want %q", what, got, want)
		}
		filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
			if fi.Mode().IsRegular() {
				a, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(src, p)
				if b, _ := os.ReadFile(filepath.Join(string(d), "files", "0", "notes", rel)); !bytes.Equal(a, b) {
					t.Errorf("%s: %s differs", what, rel)
				}
			}
			return nil
		})
	}

	// it breaks off: nothing is half there, and what came is not fetched again
	from.cut = 4000
	if _, err := sync(); err == nil {
		t.Fatal("a connection that breaks should be an error")
	}
	if _, _, ok := d.load(); ok || fileExists(d.at("files")) {
		t.Error("half a copy isn't one")
	}
	from.cut = 0
	from.sent.Store(0)
	if _, err := sync(); err != nil {
		t.Fatal(err)
	}
	same("the first copy")
	if from.sent.Load() > 6006 {
		t.Errorf("%d bytes were sent to finish it: what had come should have been kept", from.sent.Load())
	}

	// nothing new: nothing is sent
	from.sent.Store(0)
	sync()
	if from.sent.Load() != 0 {
		t.Errorf("%d bytes sent for no change", from.sent.Load())
	}
	// changed, new, gone, a file where a folder was
	put("one.txt", "ONE", 0)
	put("three.txt", "3", 0)
	os.RemoveAll(filepath.Join(src, "sub"))
	put("sub", "a file now", 0)
	os.Symlink("one.txt", filepath.Join(src, "link"))
	if _, err := sync(); err != nil {
		t.Fatal(err)
	}
	same("after changes")
	if from.sent.Load() != int64(len("ONE3a file now")) {
		t.Errorf("only what changed is sent: %d bytes", from.sent.Load())
	}

	// written to while it is copied: gone over again until it stood still
	put("db", "v1", time.Minute)
	put("db-wal", "w1", time.Minute)
	from.trees, from.onTree = 0, func(n int) {
		if n == 2 { // what was fetched after the first look is of another moment by now
			put("db", "v2", 0)
			put("db-wal", "w2", 0)
		}
	}
	if note, err := sync(); err != nil || note != "" {
		t.Fatalf("%q %v", note, err)
	}
	same("a database that moved on")
	if from.trees != 3 {
		t.Errorf("looked at %d times, want 3", from.trees)
	}
	from.onTree = nil

	// an app ran here and wrote: that is put by before the next sync
	here := filepath.Join(string(d), "files", "0", "notes")
	if to, err := d.keepChanges("my notes"); to != "" || err != nil {
		t.Errorf("nothing ran here: %q %v", to, err)
	}
	os.WriteFile(d.at("ran"), nil, 0o600)
	os.WriteFile(filepath.Join(here, "db"), []byte("v2 and a note made here"), 0o600)
	os.MkdirAll(filepath.Join(here, "new"), 0o700)
	os.WriteFile(filepath.Join(here, "new", "n.txt"), []byte("new here"), 0o600)
	to, err := d.keepChanges("my notes")
	if err != nil || !strings.Contains(to, "my notes-") {
		t.Fatalf("%q %v", to, err)
	}
	var got []string
	filepath.Walk(to, func(p string, fi os.FileInfo, err error) error {
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(to, p)
			got = append(got, rel+"="+string(b))
		}
		return nil
	})
	if strings.Join(got, " ") != "notes/db=v2 and a note made here notes/new/n.txt=new here" {
		t.Errorf("what was changed here: %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(here, "db")); string(b) != "v2 and a note made here" {
		t.Errorf("until it is synced again the copy is still whole: %q", b)
	}
	if sp, _, ok := d.load(); !ok || sp.Hash != "" {
		t.Errorf("…but out of date: %v %q", ok, sp.Hash)
	}
	if _, err := sync(); err != nil {
		t.Fatal(err)
	}
	same("after the first machine is back")

	// a disk with no room is said so before it is full
	if free, err := diskFree(string(d)); err == nil {
		huge := &listSource{{P: "0/notes", D: true}, {P: "0/notes/x", S: free}}
		if _, err := d.sync(context.Background(), huge, sp, func(int64, int64) {}); err == nil || !strings.Contains(err.Error(), "free here") {
			t.Errorf("no room: %v", err)
		}
	}
}

type listSource []copyFile

func (l *listSource) tree(context.Context, string) ([]copyFile, error) { return *l, nil }
func (l *listSource) file(context.Context, string, copyFile, int64) (io.ReadCloser, error) {
	return nil, errors.New("not to be asked for")
}

func TestPeerCode(t *testing.T) {
	c := peerCode{Addr: "100.64.0.1:23456", Pin: strings.Repeat("a", 64), Secret: "s"}
	if got, err := parsePeerCode(" " + c.String() + "\n"); err != nil || got != c {
		t.Errorf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "x", c.String()[:40], "!!!"} {
		if _, err := parsePeerCode(bad); err == nil {
			t.Errorf("%q isn't a code", bad)
		}
	}
	if got := linkAt("https://one.ts.net:8443/tok/a%20b.txt", "two.ts.net"); got != "https://two.ts.net:8443/tok/a%20b.txt" {
		t.Error(got)
	}
}

// A peer that was asleep itself must not take the first for gone, and a
// name another machine gives itself is only ever a name.
func TestAwayAndNames(t *testing.T) {
	tk := &peerTaker{lastOK: time.Now().Add(-9 * time.Hour)}
	if tk.away() {
		t.Error("nobody was asked yet")
	}
	if tk.fails = awayTicks; !tk.away() {
		t.Error("asked in vain often enough")
	}
	for in, want := range map[string]string{"my-mac_2": "my-mac_2", "": "peer", "a\x1b[31m b/c": "a31mbc", "../": "peer"} {
		if got := peerName(in); got != want {
			t.Errorf("peerName(%q) = %q, want %q", in, got, want)
		}
	}
	g := &peerGiver{told: map[string]time.Time{"heard": time.Now().Add(-time.Hour), "just": time.Now()}}
	left := g.goodbyes([]peerRec{{Key: "heard", Since: time.Now()}, {Key: "just", Since: time.Now()}, {Key: "off", Since: time.Now()}, {Key: "gone", Since: time.Now().AddDate(0, -2, 0)}})
	if len(left) != 2 || left[0].Key != "just" || left[1].Key != "off" {
		t.Errorf("who still has to hear it: %+v", left)
	}
}

func TestBansOfTheOtherPeer(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	mk := func(s string) ban { p, _ := parseRange(s); return ban{Range: p, Since: time.Now().Round(0), Why: "x"} }
	changeBans(func([]ban) []ban { return []ban{mk("203.0.113.1")} })
	list := func() string {
		var out []string
		for _, b := range loadBans() {
			out = append(out, rangeText(b.Range)+"/"+b.From)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	bansFrom("two", []ban{mk("203.0.113.1"), mk("203.0.113.2"), mk("127.0.0.1")})
	if got := list(); got != "203.0.113.1/ 203.0.113.1/two 203.0.113.2/two" {
		t.Errorf("both machines' bans, and never this machine itself: %s", got)
	}
	if n := len(ownBans()); n != 1 {
		t.Errorf("only the ones made here are told on, or they would never end: %d", n)
	}
	bansFrom("two", nil)
	if got := list(); got != "203.0.113.1/" {
		t.Errorf("lifted there, lifted here: %s", got)
	}
}
