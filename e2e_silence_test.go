//go:build unix && e2e

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// guardLine waits until wrong addresses go to a guard, and returns its mount.
func (e *env) guardLine() string {
	e.t.Helper()
	line := ""
	eventually(e.t, "the root to be guarded", 10*time.Second, func() bool {
		line = ""
		var g guardRec
		b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "guard", "443.json"))
		if json.Unmarshal(b, &g) != nil || g.Port == 0 || g.ID == "" {
			return false
		}
		for _, l := range strings.Split(e.recorded("mounts"), "\n") {
			if strings.HasSuffix(l, fmt.Sprintf(" 443 / http://127.0.0.1:%d", g.Port)) {
				line = l
			}
		}
		return line != ""
	})
	return line
}

// doctorSays is doctor's line about wrong addresses, asked for here: the whole
// of doctor looks the node up in public DNS, and tests stay off the network.
func (e *env) doctorSays() (bool, string) {
	e.t.Setenv("HOME", e.home)
	e.t.Setenv("FAKE_DIR", e.fakes)
	e.t.Setenv("TAILSCALE", filepath.Join(e.fakes, "tailscale"))
	return guardLine(&config{HTTPSPort: 443})
}

// shareMounts is the mounts without the guard's.
func (e *env) shareMounts() string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(e.recorded("mounts")), "\n") {
		if !strings.Contains(l, " 443 / ") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// front is Tailscale as a visitor meets it: TLS, and each request to whatever
// is mounted there, by the longest path that fits. A 404 of its own otherwise.
func (e *env) front(h2 bool) *httptest.Server {
	return likeTailscale(e.t, h2, func(r *http.Request) (*url.URL, string) {
		best, target := "", ""
		for _, l := range strings.Split(e.recorded("mounts"), "\n") {
			f := strings.Fields(l)
			if len(f) != 4 {
				continue
			}
			m := strings.TrimSuffix(f[2], "/")
			if (r.URL.Path == m || strings.HasPrefix(r.URL.Path, m+"/")) && (target == "" || len(m) > len(best)) {
				best, target = m, f[3]
			}
		}
		if target == "" {
			return nil, ""
		}
		u, _ := url.Parse(target)
		return u, best
	})
}

func TestE2EStrangersAndGuessers(t *testing.T) {
	e := newEnv(t)
	front := e.front(false)
	ask := func(from, path string, hdr ...string) (int, string) {
		req, _ := http.NewRequest("GET", front.URL+path, nil)
		req.Header.Set("Test-From", from)
		for i := 0; i+1 < len(hdr); i += 2 {
			if hdr[i] == "@basic" {
				req.SetBasicAuth("", hdr[i+1])
			} else {
				req.Header.Set(hdr[i], hdr[i+1])
			}
		}
		resp, err := front.Client().Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	silent := func(what, from, path string) {
		t.Helper()
		if got, closed := rawAsk(t, front.Listener.Addr().String(), true, "GET", path, from, 5*time.Second); got != "" || !closed {
			t.Errorf("%s: %q came back (closed: %v), want nothing at all", what, got, closed)
		}
	}

	a := e.share("--no-lan", e.file("a.txt", "in a"))
	first := e.guardLine()
	if !strings.HasPrefix(first, "funnel ") {
		t.Errorf("beside a public link the guard is public too, or Funnel would go off: %q", first)
	}
	b := e.share("--no-lan", "-p", "right", e.file("b.txt", "in b"))
	link := func(r stateRec) string { return "/" + r.Token + "/" + r.Title + "?raw=1" }
	if code, body := ask("203.0.113.1", link(a)); status(code, body) != "200 in a" {
		t.Errorf("the link: %d %q", code, body)
	}
	silent("a wrong address", "203.0.113.2", "/nope")
	silent("nearly a share's", "203.0.113.2", "/"+a.Token[:len(a.Token)-1]+"/a.txt")
	silent("the root", "203.0.113.2", "/")

	// killed outright, whoever keeps the guard is followed by the next share, at the same address
	var g guardRec
	raw, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "guard", "443.json"))
	json.Unmarshal(raw, &g)
	expect(t, "the first share keeps the guard", g.ID, a.ID)
	syscall.Kill(a.PID, syscall.SIGKILL)
	eventually(t, "the other share to take the guard over", 5*time.Second, func() bool {
		raw, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "guard", "443.json"))
		json.Unmarshal(raw, &g)
		return g.ID == b.ID
	})
	expect(t, "the guard's mount, unchanged", e.guardLine(), first)
	silent("a wrong address, with the next guard", "203.0.113.2", "/nope")
	e.ok("rm", a.ID)
	expect(t, "the guard's mount after rm of the dead share", e.guardLine(), first)

	// five wrong passwords: no answer from then on, here or at another share
	c := e.share("--no-lan", e.file("c.txt", "in c"))
	for i := 0; i < 5; i++ {
		if code, _ := ask("203.0.113.7", link(b), "@basic", fmt.Sprint("wrong", i)); code != 401 {
			t.Errorf("wrong password %d: %d", i+1, code)
		}
	}
	time.Sleep(1100 * time.Millisecond) // a ban counts everywhere within a second
	for what, path := range map[string]string{"where they guessed": link(b), "another share": link(c), "a wrong address": "/x"} {
		silent("banned, "+what, "203.0.113.7", path)
	}
	if code, _ := ask("203.0.113.7", link(b), "@basic", "right"); code != 0 {
		t.Errorf("banned, with the right password: %d", code)
	}
	if code, body := ask("203.0.113.8", link(b), "@basic", "right"); status(code, body) != "200 in b" {
		t.Errorf("anybody else: %d %q", code, body)
	}
	if out := e.ok("ban"); !strings.Contains(out, "203.0.113.7 ") || !strings.Contains(out, "5 wrong passwords") || strings.Contains(out, "wrong4") {
		t.Errorf("tshare ban lists who and why, and never what they typed:\n%s", out)
	}
	if out := e.ok("unban", "203.0.113.7"); !strings.Contains(out, "let in again") {
		t.Errorf("unban: %s", out)
	}
	eventually(t, "a lifted ban to count", 3*time.Second, func() bool { code, _ := ask("203.0.113.7", link(c)); return code == 200 })

	// a scanner at addresses that aren't there; and a visitor of c, whose page
	// asks for things beside its own path, which the guard hears about
	for i := 0; i < 6; i++ {
		silent("a scanner", "198.51.100.5", fmt.Sprintf("/admin%d", i))
		silent("a visitor's stray requests", "203.0.113.7", fmt.Sprintf("/asset%d.css", i))
	}
	if out := e.ok("ban"); !strings.Contains(out, "198.51.100.5 ") || !strings.Contains(out, "addresses that aren't there") || strings.Contains(out, "203.0.113.7") {
		t.Errorf("the scanner is banned, the visitor who holds a link isn't:\n%s", out)
	}

	// a range by hand
	e.ok("ban", "192.0.2.0/24", "-e", "1h")
	time.Sleep(1100 * time.Millisecond)
	silent("a banned range", "192.0.2.200", link(c))
	if _, errs, code := e.run("unban", "192.0.2.200"); code == 0 && errs == "" {
		if out, _, code := e.run("unban", "192.0.2.200"); code != 1 || !strings.Contains(out, "tshare unban 192.0.2.0/24") {
			t.Errorf("one address of a banned range: exit %d %q", code, out)
		}
	}
	if _, errs, code := e.run("ban", "203.0.113.1", "0.0.0.0/0"); code == 0 || !strings.Contains(errs, "nothing banned") || strings.Contains(e.ok("ban"), "203.0.113.1 ") {
		t.Errorf("one bad range among good ones bans nobody: exit %d %s", code, errs)
	}

	if ok, line := e.doctorSays(); !ok || line != "get no answer (share "+g.ID+" sees to it)" {
		t.Errorf("doctor should say so: %v %q", ok, line)
	}

	// the root changes hands: a --root share takes it, and the guard comes back
	e.file("site/index.html", "<!doctype html>ROOT")
	root := e.share("--root", filepath.Join(e.work, "site"))
	if code, body := ask("203.0.113.9", "/"); status(code, body) != "200 <!doctype html>ROOT" {
		t.Errorf("a --root share while the guard is there: %d %q", code, body)
	}
	silent("a scanner at a public site", "203.0.113.9", "/wp-login.php")
	time.Sleep(guardTick + 500*time.Millisecond) // the guard has looked, and left it alone
	if code, _ := ask("203.0.113.9", "/"); code != 200 {
		t.Errorf("the guard took the root from a share: %d", code)
	}
	e.ok("rm", root.ID)
	expect(t, "the guard after the --root share", e.guardLine(), first)
	// killed, the guard has the root before anybody clears up: rm leaves it there
	root = e.share("--root", filepath.Join(e.work, "site"))
	syscall.Kill(root.PID, syscall.SIGKILL)
	expect(t, "the guard after a --root share that was killed", e.guardLine(), first)
	e.ok("rm", root.ID)
	expect(t, "the guard after its rm", e.guardLine(), first)
	silent("a wrong address, after all that", "203.0.113.2", "/nope")

	// all gone together: nothing is left mounted, whoever goes last
	d := e.share("--no-lan", e.file("d.txt", "in d"))
	e.ok("rm", b.ID, c.ID, d.ID)
	expect(t, "mounts after the last share", strings.TrimSpace(e.recorded("mounts")), "")
}

// The guard keeps away from a root that is the owner's own, and leaves none
// behind when its share is killed and cleared away.
func TestE2EGuardLeavesOthersAlone(t *testing.T) {
	e := newEnv(t)
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	theirs := "serve 443 / " + other.URL
	mounts := filepath.Join(e.fakes, "mounts")
	os.WriteFile(mounts, []byte(theirs+"\n"), 0o600)
	r := e.share("--no-lan", "-t", e.file("a.txt", "a"))
	time.Sleep(time.Second)
	if m := e.recorded("mounts"); !strings.Contains(m, theirs+"\n") || strings.Count(m, " 443 / ") != 1 {
		t.Errorf("the owner's root should stay: %q", m)
	}
	if ok, line := e.doctorSays(); ok || !strings.HasPrefix(line, "go to "+other.URL) {
		t.Errorf("doctor should say where they go: %v %q", ok, line)
	}
	e.ok("rm", r.ID)
	expect(t, "the owner's root after the share", strings.TrimSpace(e.recorded("mounts")), theirs)

	os.WriteFile(mounts, nil, 0o600)
	r = e.share("--no-lan", "-t", e.file("a.txt", "a"))
	if l := e.guardLine(); !strings.HasPrefix(l, "serve ") {
		t.Errorf("beside a tailnet-only link the guard is tailnet-only too: %q", l)
	}
	syscall.Kill(r.PID, syscall.SIGKILL)
	eventually(t, "the share to die", 5*time.Second, func() bool { return !alive(r.PID) })
	if out := e.ok("cleanup"); !strings.Contains(out, "dead mount https://"+fakeHost+"/ ") {
		t.Errorf("cleanup should know the guard's mount for tshare's own:\n%s", out)
	}
	expect(t, "mounts after cleanup", strings.TrimSpace(e.recorded("mounts")), "")
	r = e.share("--no-lan", e.file("a.txt", "a"))
	e.guardLine()
	syscall.Kill(r.PID, syscall.SIGKILL)
	eventually(t, "the share to die", 5*time.Second, func() bool { return !alive(r.PID) })
	e.ok("rm", r.ID)
	expect(t, "mounts after rm of a killed share", strings.TrimSpace(e.recorded("mounts")), "")
	e.share("--no-lan", e.file("a.txt", "a"))
	e.share("--no-lan", e.file("b.txt", "b"))
	e.guardLine()
	e.ok("panic")
	expect(t, "mounts after panic", strings.TrimSpace(e.recorded("mounts")), "")
}
