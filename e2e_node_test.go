//go:build unix && e2e && !nonode

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const fakeSecond = "second.fake.ts.net"

// anInstall is an install of its own on a node called host, in a hurry.
func anInstall(t *testing.T, host string) *env {
	e := newEnv(t)
	e.vars = append(e.vars, "FAKE_TS_HOST="+host, "TSHARE_NODE_TICK=300ms")
	t.Cleanup(func() { // before its home goes
		if pid := e.nodePID(); pid > 0 {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return e
}

func (e *env) nodePID() int {
	b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "node", "lock"))
	pid, _ := strconv.Atoi(string(b))
	if pid > 0 && alive(pid) {
		return pid
	}
	return 0
}

// pairNodes makes the second keep copies of the first's shares.
func pairNodes(t *testing.T, first, second *env, args ...string) {
	t.Helper()
	out := first.ok("node", "add")
	i := strings.Index(out, "tshare node join ")
	if i < 0 {
		t.Fatalf("node add should print the command for the other machine:\n%s", out)
	}
	code := strings.Fields(out[i:])[3]
	if out := second.ok(append([]string{"node", "join", code}, args...)...); !strings.Contains(out, "keeps copies of what node shares") {
		t.Fatalf("node join: %s", out)
	}
	if _, errs, code := second.run("node", "join", code); code == 0 || !strings.Contains(errs, "used already") {
		t.Errorf("a code is good once: exit %d %s", code, errs)
	}
}

// copyOf is what the second node has of a share, by its title.
func (e *env) copyOf(title string) copyStatus {
	out, _, _ := e.run("node", "--json")
	var st struct {
		From []struct {
			Copies []copyStatus `json:"copies"`
		} `json:"copies_come_from"`
	}
	json.Unmarshal([]byte(out), &st)
	for _, p := range st.From {
		for _, c := range p.Copies {
			if c.Title == title {
				return c
			}
		}
	}
	return copyStatus{}
}

func (e *env) waitCopy(title, state string) copyStatus {
	e.t.Helper()
	var c copyStatus
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if c = e.copyOf(title); c.State == state {
			return c
		}
	}
	log, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "logs", "node.log"))
	e.t.Fatalf("the copy of %s should be %q: %+v\n%s\n%s", title, state, c, e.ok("node"), log)
	return c
}

// asker asks a node's front the way a visitor on the internet does.
func asker(front *httptest.Server) func(from, path string, pw ...string) (int, string) {
	return func(from, path string, pw ...string) (int, string) {
		req, _ := http.NewRequest("GET", front.URL+path, nil)
		req.Header.Set("Test-From", from)
		if len(pw) > 0 {
			req.SetBasicAuth("", pw[0])
		}
		resp, err := front.Client().Do(req)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
}

func TestE2ESecondNode(t *testing.T) {
	one, two := anInstall(t, fakeHost), anInstall(t, fakeSecond)
	ask := asker(two.front(false))
	there := func(what, want, path string, pw ...string) {
		t.Helper()
		got := ""
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && got != want; time.Sleep(100 * time.Millisecond) {
			got = status(ask("198.51.100.1", path, pw...))
		}
		expect(t, what, got, want)
	}
	// shared before there was a second node…
	one.file("site/index.html", "<!doctype html>HOME")
	one.file("site/about.html", "<!doctype html>ABOUT")
	one.file("site/.env", "SECRET")
	site := one.share("--no-lan", "--site", filepath.Join(one.work, "site"))
	once := one.share("--no-lan", "--once", one.file("once.txt", "just once"))
	pairNodes(t, one, two)
	// …and after
	doc := one.share("--no-lan", "-p", "right", one.file("doc.txt", "v1"))
	expect(t, "where its copy will be", doc.Also, "https://"+fakeSecond+"/"+doc.Token+"/doc.txt")
	if out := one.ok("ls"); !strings.Contains(out, "also at "+doc.Also) {
		t.Errorf("ls should show both links:\n%s", out)
	}
	if once.Also != "" {
		t.Errorf("a one-download link has no double: %s", once.Also)
	}

	expect(t, "the copy's link", two.waitCopy("doc.txt", "up").Link, doc.Also)
	two.waitCopy("site", "up")
	if c := two.waitCopy("once.txt", "no"); !strings.Contains(c.Note, "so many downloads") {
		t.Errorf("why it isn't copied: %+v", c)
	}
	for _, e := range []*env{one, two} {
		if _, errs, code := e.run("node", "copy", once.ID); code == 0 || !strings.Contains(errs, "so many downloads") {
			t.Errorf("asking for one that can't be copied: exit %d %s", code, errs)
		}
	}
	docPath := "/" + doc.Token + "/doc.txt?raw=1"
	there("the copy, with the password", "200 v1", docPath, "right")
	if code, _ := ask("198.51.100.1", docPath); code != 401 {
		t.Errorf("the copy without the password: %d", code)
	}
	there("a page of the site", "200 <!doctype html>ABOUT", "/"+site.Token+"/about")
	if hidden, _ := filepath.Glob(filepath.Join(two.home, ".tshare", "node", "copies", "*", "*", "files", "*", "*", ".env")); len(hidden) > 0 {
		t.Errorf("what visitors can't get isn't copied: %v", hidden)
	}
	if out := two.ok("ls"); !strings.Contains(out, "a copy from node") {
		t.Errorf("ls on the second node should say what it is:\n%s", out)
	}

	// what changes there changes here
	one.file("doc.txt", "version two")
	there("the file, changed", "200 version two", docPath, "right")
	one.file("site/new.html", "<!doctype html>NEW")
	os.Remove(filepath.Join(one.work, "site", "about.html"))
	there("a new page", "200 <!doctype html>NEW", "/"+site.Token+"/new")
	if code, _ := ask("198.51.100.1", "/"+site.Token+"/about.html"); code != 404 {
		t.Errorf("a page that is gone: %d", code)
	}
	one.ok("set", doc.ID, "-p", "other")
	there("a new password", "200 version two", docPath, "other")

	// one list of banned visitors
	one.ok("ban", "203.0.113.9")
	eventually(t, "a ban to count on the second node", 10*time.Second, func() bool { code, _ := ask("203.0.113.9", "/"+site.Token+"/"); return code == 0 })
	for i := 0; i < 6; i++ {
		ask("203.0.113.10", docPath, fmt.Sprint("guess", i))
	}
	eventually(t, "a guesser at the second to be banned on the first", 10*time.Second, func() bool {
		return strings.Contains(one.ok("ban"), "203.0.113.10 ") && strings.Contains(one.ok("ban"), "(banned on second)")
	})
	one.ok("unban", "203.0.113.9")
	eventually(t, "a ban lifted on the first to be lifted on the second", 10*time.Second, func() bool { code, _ := ask("203.0.113.9", "/"+site.Token+"/"); return code == 200 })

	// stopped here by hand, a copy stays off until it is wanted again
	id := ""
	for _, r := range two.records() {
		if r.Token == site.Token {
			id = r.ID
		}
	}
	if out := two.ok("rm", id); !strings.Contains(out, "stays off here") {
		t.Errorf("rm of a copy: %s", out)
	}
	time.Sleep(time.Second)
	if code, _ := ask("198.51.100.1", "/"+site.Token+"/"); code != 0 {
		t.Errorf("a copy that was stopped by hand came back: %d", code)
	}
	two.ok("node", "copy", site.ID)
	there("wanted again", "200 <!doctype html>HOME", "/"+site.Token+"/")
	one.ok("node", "skip", "site")
	eventually(t, "one left out by the first to go", 10*time.Second, func() bool { code, _ := ask("198.51.100.1", "/"+site.Token+"/"); return code == 0 })

	// stopped there, it stops here, and its files go
	one.ok("rm", doc.ID)
	eventually(t, "the copy to stop with its share", 10*time.Second, func() bool { code, _ := ask("198.51.100.1", docPath, "other"); return code == 0 || code == 404 }) // (the last one: Tailscale answers again)
	copies := func() []string {
		l, _ := filepath.Glob(filepath.Join(two.home, ".tshare", "node", "copies", "*", "*", "spec.json"))
		return l
	}
	eventually(t, "its files to go", 5*time.Second, func() bool { return len(copies()) == 0 })

	// the end of it, said on the first
	last := one.share("--no-lan", one.file("last.txt", "last"))
	there("one more", "200 last", "/"+last.Token+"/last.txt?raw=1")
	pid := two.nodePID()
	one.ok("node", "remove")
	eventually(t, "the second to notice", 10*time.Second, func() bool {
		code, _ := ask("198.51.100.1", "/"+last.Token+"/last.txt")
		return code == 0 || code == 404
	})
	eventually(t, "both to have nothing left to do", 10*time.Second, func() bool { return !alive(pid) && one.nodePID() == 0 })
	if out := two.ok("node"); !strings.Contains(out, "no second node") || len(copies()) > 0 {
		t.Errorf("nothing is left of it: %s %v", out, copies())
	}
	one.ok("rm", "--all")
	expect(t, "mounts on the first", strings.TrimSpace(one.recorded("mounts")), "")
	expect(t, "mounts on the second", strings.TrimSpace(two.recorded("mounts")), "")
}

func (e *env) records() (out []stateRec) {
	json.Unmarshal([]byte(e.ok("ls", "--json")), &out)
	return out
}

// The first node goes dark: its files are still served by the second, which
// starts its app too — and hands it back when the first returns, with what was
// written meanwhile put by. A clean shutdown isn't a wish to end the shares.
func TestE2ESecondNodeTakesOver(t *testing.T) {
	one, two := anInstall(t, fakeHost), anInstall(t, fakeSecond)
	ask := asker(two.front(false))
	one.file("app/who.txt", "written on the first")
	one.file("app/.settings", "needed, though hidden")
	app := one.share("run", "--no-lan", "-b", "--persist", "--dir", filepath.Join(one.work, "app"), "--", "webapp")
	doc := one.share("--no-lan", "--persist", one.file("doc.txt", "a file"))
	pairNodes(t, one, two)
	two.waitCopy("doc.txt", "up")
	title := app.Title
	if c := two.waitCopy(title, "no"); !strings.Contains(c.Note, "tshare node copy "+app.ID) {
		t.Errorf("an app is copied when somebody says so: %+v", c)
	}
	if _, errs, code := two.run("node", "copy", app.ID); code == 0 || !strings.Contains(errs, "run this there") {
		t.Errorf("an app's folder is the first node's to give: exit %d %s", code, errs)
	}
	one.ok("node", "copy", app.ID)
	eventually(t, "the second to say it won't run another machine's commands", 10*time.Second, func() bool {
		return strings.Contains(two.copyOf(title).Note, "tshare node apps on")
	})
	two.ok("node", "apps", "on")
	two.waitCopy(title, "ready")
	appPath := "/" + app.Token + "/x"
	if code, _ := ask("198.51.100.1", appPath); code != 0 {
		t.Errorf("two copies of an app must not run at once: %d", code)
	}

	// everything on the first goes the way a shutdown takes it: asked to stop
	down := func(sig syscall.Signal) {
		t.Helper()
		pids := []int{one.nodePID()}
		for _, r := range one.records() {
			pids = append(pids, r.PID)
		}
		for i := len(pids) - 1; i >= 0; i-- { // the shares first: the worst order
			syscall.Kill(pids[i], sig)
		}
		eventually(t, "the first node to go dark", 10*time.Second, func() bool { return noneAlive(pids) })
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		down(sig)
		if c := two.waitCopy(title, "up"); c.Note != "in place of node" {
			t.Errorf("%v: %+v", sig, c)
		}
		if code, body := ask("198.51.100.1", appPath); status(code, body) != "200 hello from webapp /x" {
			t.Errorf("%v: the app, from the second node: %d %q", sig, code, body)
		}
		if code, body := ask("198.51.100.1", "/"+doc.Token+"/doc.txt?raw=1"); status(code, body) != "200 a file" {
			t.Errorf("%v: a file: %d %q", sig, code, body)
		}
		files, _ := filepath.Glob(filepath.Join(two.home, ".tshare", "node", "copies", "*", app.ID, "files", "0", "app", "*"))
		dir := ""
		for _, f := range files {
			dir = filepath.Dir(f)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, ".settings")); string(b) != "needed, though hidden" {
			t.Errorf("an app gets all of its folder: %v", files)
		}
		os.WriteFile(filepath.Join(dir, "who.txt"), []byte("written on the second, "+sig.String()), 0o600)

		// the second restarts too, with nobody to ask: it still knows what to serve
		if sig == syscall.SIGKILL {
			pid := two.nodePID()
			syscall.Kill(pid, syscall.SIGKILL)
			for _, r := range two.records() {
				syscall.Kill(r.PID, syscall.SIGKILL)
			}
			eventually(t, "the second to be down as well", 5*time.Second, func() bool { return !alive(pid) })
			two.ok("resume")
			eventually(t, "the copies to be up again without the first", 15*time.Second, func() bool {
				a, _ := ask("198.51.100.1", "/"+doc.Token+"/doc.txt")
				b, _ := ask("198.51.100.1", appPath)
				return a == 200 && b == 200
			})
		}

		served := two.records()
		one.ok("resume")
		two.waitCopy(title, "ready")
		for _, r := range served {
			if r.Token == doc.Token && !alive(r.PID) {
				t.Errorf("%v: the file's copy had no reason to stop when the first came back", sig)
			}
		}
		if code, _ := ask("198.51.100.1", appPath); code != 0 {
			t.Errorf("%v: the app should be the first node's again: %d", sig, code)
		}
		eventually(t, "the copy to be the first's again", 10*time.Second, func() bool {
			b, _ := os.ReadFile(filepath.Join(dir, "who.txt"))
			return string(b) == "written on the first"
		})
		saved, _ := filepath.Glob(filepath.Join(two.home, ".tshare", "node", "changed", "*", "app", "who.txt"))
		found := false
		for _, f := range saved {
			b, _ := os.ReadFile(f)
			found = found || string(b) == "written on the second, "+sig.String()
		}
		if !found {
			t.Errorf("%v: what was written on the second node is lost: %v", sig, saved)
		}
		if out := two.ok("node"); strings.Count(out, "was changed here while the other node was away") != len(saved) {
			t.Errorf("…and somebody should be told:\n%s", out)
		}
	}

	// panic on the first is a wish to end them
	one.ok("panic")
	eventually(t, "a panic on the first to reach the second", 10*time.Second, func() bool {
		code, _ := ask("198.51.100.1", "/"+doc.Token+"/doc.txt")
		return (code == 0 || code == 404) && len(two.records()) == 0
	})
}

// Nobody gets anything from a node without its key, and a node that isn't the
// one that was paired gets nothing asked of it.
func TestE2ENodeKeepsStrangersOut(t *testing.T) {
	one, two := anInstall(t, fakeHost), anInstall(t, fakeSecond)
	doc := one.share("--no-lan", one.file("doc.txt", "a file"))
	pairNodes(t, one, two)
	two.waitCopy("doc.txt", "up")
	var conf nodeConf
	b, _ := os.ReadFile(filepath.Join(two.home, ".tshare", "node", "node.json"))
	json.Unmarshal(b, &conf)
	p := conf.Takes[0]
	if strings.Contains(one.nodeFile("node.json"), p.Key) {
		t.Error("the first keeps only the key's hash")
	}
	for _, path := range []string{"/state", "/files?id=" + doc.ID, "/file?id=" + doc.ID + "&p=0/doc.txt"} {
		for _, key := range []string{"", "Bearer ", "Bearer x", "Bearer " + hashKey(p.Key)} {
			req, _ := http.NewRequest("POST", "https://"+p.Addr+path, strings.NewReader("{}"))
			req.Header.Set("Authorization", key)
			resp, err := nodeClient(p.Pin).Do(req)
			if err != nil || resp.StatusCode != 401 {
				t.Errorf("%s with key %q: %v %v", path, key, resp, err)
			}
		}
	}
	if _, err := nodeClient(strings.Repeat("0", 64)).Get("https://" + p.Addr + "/state"); err == nil || !strings.Contains(err.Error(), "not the node") {
		t.Errorf("another certificate: %v", err)
	}
	resp, err := nodeClient(p.Pin).Post("https://"+p.Addr+"/join", "", strings.NewReader(`{"secret":"guess","id":"x","host":"h"}`))
	if err != nil || resp.StatusCode != 403 {
		t.Errorf("joining with a guess: %v %v", resp, err)
	}
	// only what is shared can be had, and only by its name on the list
	r := &nodeRemote{peer: p, client: nodeClient(p.Pin)}
	for _, q := range []string{"/files?id=../x", "/file?id=" + doc.ID + "&p=../../etc/passwd", "/file?id=" + doc.ID + "&p=/etc/passwd"} {
		if resp, err := r.do(context.Background(), "GET", q, nil, 0); err == nil {
			t.Errorf("%s: %s", q, resp.Status)
		}
	}
	for _, f := range []string{"node.json", "offers/" + doc.ID + ".json"} {
		if fi, err := os.Stat(filepath.Join(one.home, ".tshare", "node", f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s should be the owner's only: %v %v", f, fi, err)
		}
	}
}

func (e *env) nodeFile(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "node", name))
	return string(b)
}

// What goes wrong around a pairing: it ends while the second node is off, the
// process there is started by a share in the background, and somebody panics.
func TestE2ESecondNodeEndsWell(t *testing.T) {
	one, two := anInstall(t, fakeHost), anInstall(t, fakeSecond)
	ask := asker(two.front(false))
	up := func(r stateRec, name string) func() bool {
		return func() bool { code, _ := ask("198.51.100.1", "/"+r.Token+"/"+name); return code == 200 }
	}
	killNode := func(e *env) {
		t.Helper()
		pid := e.nodePID()
		syscall.Kill(pid, syscall.SIGKILL)
		eventually(t, "a node's process to be gone", 5*time.Second, func() bool { return !alive(pid) })
	}
	a := one.share("--no-lan", one.file("a.txt", "a"))
	pairNodes(t, one, two)
	eventually(t, "a copy", 15*time.Second, up(a, "a.txt"))
	eventually(t, "ls to show the second link of a share from before the pairing", 5*time.Second, func() bool {
		return strings.Contains(one.ok("ls"), "also at https://"+fakeSecond+"/"+a.Token+"/a.txt")
	})
	if out := one.ok("doctor"); !strings.Contains(out, "✓ second node: copies go to second") {
		t.Errorf("doctor on the first:\n%s", out)
	}

	// started again by a share that was itself started in the background
	killNode(two)
	two.share("--no-lan", "-b", two.file("own.txt", "its own"))
	b := one.share("--no-lan", one.file("b.txt", "b"))
	eventually(t, "copies from a node started that way", 15*time.Second, up(b, "b.txt"))
	if n := len(two.records()); n != 3 {
		t.Errorf("the second has %d shares, want its own and two copies", n)
	}

	// a panic there takes the copies too, and they stay away
	two.ok("panic")
	time.Sleep(1500 * time.Millisecond)
	if r := two.records(); len(r) > 0 {
		t.Errorf("shares after a panic: %+v", r)
	}
	if out := two.ok("node"); !strings.Contains(out, "tshare node resume") {
		t.Errorf("…and how to have them again:\n%s", out)
	}
	two.ok("node", "resume")
	eventually(t, "the copies again", 15*time.Second, up(a, "a.txt"))

	// the pairing ends while the second is off: it is told when it is back
	killNode(two)
	one.ok("node", "remove", "second")
	time.Sleep(2 * time.Second)
	if one.nodePID() == 0 || !up(a, "a.txt")() {
		t.Errorf("until then the first waits (%d), and the copies go on", one.nodePID())
	}
	two.ok("node")
	eventually(t, "the copies to end", 15*time.Second, func() bool { return !up(a, "a.txt")() && len(two.records()) == 0 })
	eventually(t, "the first to have nothing left to say", 10*time.Second, func() bool { return one.nodePID() == 0 })

	// paired again, and ended by the second: the first hears it at once
	pairNodes(t, one, two)
	eventually(t, "a copy again", 15*time.Second, up(a, "a.txt"))
	if out := two.ok("node", "remove"); strings.Contains(out, "tell it there") {
		t.Errorf("the first was there to be told:\n%s", out)
	}
	if out := one.ok("node"); !strings.Contains(out, "no second node") {
		t.Errorf("the first should know:\n%s", out)
	}
	eventually(t, "nothing to be left", 10*time.Second, func() bool {
		l, _ := filepath.Glob(filepath.Join(two.home, ".tshare", "node", "copies", "*"))
		return len(l) == 0 && len(two.records()) == 0 && two.nodePID() == 0 && one.nodePID() == 0
	})
	if strings.Contains(two.nodeFile("node.json"), a.Token) {
		t.Error("what was said about single shares goes with the pairing")
	}
}
