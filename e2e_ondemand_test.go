//go:build unix && e2e

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func portOpen(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// On demand (-d): the app behind a link runs only while somebody is there.
func TestE2EOnDemand(t *testing.T) {
	e := newEnv(t)
	quick := e.vars
	e.vars = append(quick[:len(quick):len(quick)], "FAKE_APP_SLOW=1200ms") // long enough for a loading page
	demand := func(id string) stateRec { rec, _ := e.state(id); return rec }

	// the first setup starts the app, to check it and to time it
	r := e.share("run", "-l", "-d", "3s", "--", "webapp")
	link := strings.TrimSuffix(r.URL, "/")
	rec := demand(r.ID)
	if rec.Demand != "awake" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) || rec.StartMS <= 0 {
		t.Fatalf("the first setup should start the app and time it: %+v", rec)
	}
	first := rec.Procs[0].Pid
	times, err := os.ReadFile(filepath.Join(e.home, ".tshare", "startup.json"))
	if err != nil || !strings.Contains(string(times), `"name": "webapp"`) || !strings.Contains(string(times), `"starts": 1`) {
		t.Errorf("its startup time should be filed: %s %v", times, err)
	}

	// left alone, it is stopped: no process, and the record says asleep
	eventually(t, "the app to be put to sleep", 15*time.Second, func() bool {
		rec = demand(r.ID)
		return rec.Demand == "asleep" && len(rec.Procs) == 0 && !alive(first)
	})
	if ls := e.ok("ls"); !strings.Contains(ls, " asleep ") || !strings.Contains(ls, "💤 asleep") {
		t.Errorf("ls should say it is asleep:\n%s", ls)
	}

	// a browser gets the loading page, with a bar as long as the first start
	code, page, hdr := fetch("GET", link+"/x", "", "Accept", "text/html", "Sec-Fetch-Dest", "document")
	if code != 503 || hdr.Get("Retry-After") == "" || !strings.Contains(page, "Waking webapp…") ||
		!strings.Contains(page, `role="progressbar"`) || !strings.Contains(page, fmt.Sprintf("var E=%d,", rec.StartMS)) {
		t.Errorf("a browser should get the loading page (start %dms): %d\n%.300s", rec.StartMS, code, page)
	}
	// and its question is answered once the app is up
	if code, told := httpGet(link+"/x", wakeHeader, "1"); code != 200 || !strings.Contains(told, `"state":"awake"`) {
		t.Errorf("the page's question: %d %s", code, told)
	}
	code, body := httpGet(link+"/x", "Accept", "text/html")
	expect(t, "the app, once it is up", status(code, body), "200 hello from webapp /x")

	// a script is simply held: it sees a slow first reply
	eventually(t, "sleep again", 15*time.Second, func() bool { return demand(r.ID).Demand == "asleep" })
	code, body = httpGet(link + "/api/items")
	expect(t, "a held request", status(code, body), "200 hello from webapp /api/items")
	rec = demand(r.ID)
	if rec.Demand != "awake" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) || rec.Procs[0].Pid == first {
		t.Fatalf("it should be up again, as a new process on the share's record: %+v", rec)
	}
	woken := rec.Procs[0].Pid
	e.ok("rm", r.ID)
	eventually(t, "the app to stop with its share", 10*time.Second, func() bool { return !alive(woken) })

	// timed before: the same app starts asleep, and the first visitor wakes it
	again := e.share("run", "-l", "-d", "--", "webapp")
	rec = demand(again.ID)
	if rec.Demand != "asleep" || len(rec.Procs) != 0 || !strings.Contains(rec.Target, "💤 asleep") {
		t.Fatalf("an app timed before should start asleep: %+v", rec)
	}
	code, body = httpGet(again.URL)
	expect(t, "woken by its first visitor", status(code, body), "200 hello from webapp /")
	e.ok("rm", again.ID)

	// one that starts in under a second has no loading page: the browser waits, and gets the app
	e.vars = quick
	os.Remove(filepath.Join(e.home, ".tshare", "startup.json"))
	fast := e.share("run", "-l", "-d", "1s", "--", "webapp")
	eventually(t, "the quick app to sleep", 15*time.Second, func() bool { return demand(fast.ID).Demand == "asleep" })
	code, body = httpGet(fast.URL, "Accept", "text/html", "Sec-Fetch-Dest", "document")
	expect(t, "a browser waking a quick app", status(code, body), "200 hello from webapp /")
	e.ok("rm", fast.ID)

	// an app that can't start says so at the first setup, as without -d
	_, out, code := e.tryShare(nil, "run", "-l", "-d", "--", "sh", "-c", "echo boom: bad config >&2; exit 3")
	if code == 0 || !strings.Contains(out, "boom: bad config") {
		t.Errorf("a crashing app: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "run", "-l", "-d=soon", "--", "webapp")
	if code == 0 || !strings.Contains(out, "-d takes the time") {
		t.Errorf("a bad idle time: exit %d\n%s", code, out)
	}
}

// A folder's copyparty sleeps too, and so does a server something else runs,
// once tshare is told how to start and stop it.
func TestE2EOnDemandFolderAndService(t *testing.T) {
	e := newEnv(t)
	cp := filepath.Join(e.fakes, "cp-stand-in")
	os.WriteFile(cp, []byte(fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=copyparty exec '%s' \"$@\"\n", e2eSelf)), 0o755)
	dir := filepath.Join(e.work, "Music")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)

	r, out, code := e.tryShare([]string{"FAKE_CP_SLOW=1200ms"}, "-l", "-d", "3s", "--copyparty-bin", cp, dir)
	if code != 0 {
		t.Fatalf("the folder: exit %d\n%s", code, out)
	}
	var rec stateRec
	eventually(t, "the folder's copyparty to be started once, to time it", 10*time.Second, func() bool {
		rec, _ = e.state(r.ID)
		return rec.Demand == "awake" && len(rec.Procs) == 1 && strings.Contains(rec.Target, "copyparty")
	})
	pid := rec.Procs[0].Pid
	eventually(t, "copyparty to be put to sleep", 15*time.Second, func() bool {
		rec, _ = e.state(r.ID)
		return rec.Demand == "asleep" && !alive(pid)
	})
	if code, page := httpGet(r.URL, "Accept", "text/html"); code != 503 || !strings.Contains(page, "Waking Music…") {
		t.Errorf("a browser opening the folder gets the loading page: %d %.200s", code, page)
	}
	var body string
	if code, body = httpGet(r.URL); code != 200 || !strings.HasPrefix(body, "copyparty lists /") {
		t.Errorf("then the folder: %d %q", code, body)
	}
	e.ok("rm", r.ID)

	// -s: a server that these commands start and stop
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	pidFile := filepath.Join(e.fakes, "service.pid")
	start := fmt.Sprintf("PORT=%d webapp >/dev/null 2>&1 & echo $! > %s", port, pidFile)
	stop := fmt.Sprintf("kill $(cat %s)", pidFile)
	upstream := fmt.Sprintf("http://127.0.0.1:%d", port)
	s := e.share("-l", "-s", upstream, "-d", "2s", "--d-start", start, "--d-stop", stop)
	if !portOpen(port) {
		t.Fatal("--d-start should have started the server at the first setup")
	}
	code, body = httpGet(strings.TrimSuffix(s.URL, "/") + "/a")
	expect(t, "the server behind the link", status(code, body), "200 hello from webapp /a")
	eventually(t, "--d-stop to stop it", 15*time.Second, func() bool {
		rec, _ := e.state(s.ID)
		return rec.Demand == "asleep" && !portOpen(port)
	})
	code, body = httpGet(strings.TrimSuffix(s.URL, "/") + "/b")
	expect(t, "started again for the next visitor", status(code, body), "200 hello from webapp /b")
	e.ok("rm", s.ID)
	eventually(t, "the server to stop with its share", 10*time.Second, func() bool { return !portOpen(port) })

	// one command without the other can't work, and neither can they with a file
	_, out, code = e.tryShare(nil, "-l", "-s", upstream, "-d", "--d-start", start)
	if code == 0 || !strings.Contains(out, "needs both") {
		t.Errorf("--d-start without --d-stop: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "-l", "--d-start", start, "--d-stop", stop, e.file("f.txt", "f"))
	if code == 0 || !strings.Contains(out, "-s <url>") {
		t.Errorf("--d-start with a file: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "-l", "-s", upstream, "-d", "never", "--d-start", start, "--d-stop", stop)
	if code == 0 || !strings.Contains(out, "don't go with -d never") {
		t.Errorf("--d-start with -d never: exit %d\n%s", code, out)
	}
	// where nothing sleeps, -d says so and the share is a share
	plain := e.share("-l", "-d", "--no-copyparty", e.file("g.txt", "g"))
	code, body = httpGet(plain.URL)
	expect(t, "a file with -d", status(code, body), "200 g")
	if log := e.shareLog(plain.ID); !strings.Contains(log, "nothing here sleeps") {
		t.Errorf("-d on a file should say nothing sleeps:\n%s", log)
	}
	// and where nobody asked, there is nothing to say: a file is a file, a server somebody else runs is theirs
	quiet := e.share("-l", "--no-copyparty", e.file("h.txt", "h"))
	theirs := e.share("-l", "-s", upstream)
	for _, r := range []stateRec{quiet, theirs} {
		rec, _ := e.state(r.ID)
		if log := e.shareLog(r.ID); rec.Demand != "" || strings.Contains(log, "-d ") || strings.Contains(log, "on demand") {
			t.Errorf("a share with nothing to stop shouldn't speak of on demand (%q):\n%s", rec.Demand, log)
		}
	}
}

// Two links to one app: `run` for the app, and -s to its port for a part of
// it. The second counts as much as the first, wakes the app as the first does,
// and still does after a restart, when nothing has been opened yet.
func TestE2EOnDemandASecondLink(t *testing.T) {
	e := newEnv(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	e.vars = append(e.vars, fmt.Sprintf("PORT=%d", port)) // the app's own choice: tshare isn't told
	app := e.share("run", "-l", "-d", "3s", "--", "webapp")
	state := func() stateRec { rec, _ := e.state(app.ID); return rec }
	if rec := state(); rec.ServerPort != port {
		t.Fatalf("the record should say where the app is: %+v", rec)
	}
	upstream := fmt.Sprintf("http://127.0.0.1:%d/part/", port)
	part := e.share("-l", "-s", upstream)
	link := strings.TrimSuffix(part.URL, "/")
	if log := e.shareLog(part.ID); !strings.Contains(log, "share "+app.ID+" runs that server") {
		t.Errorf("the second share should say whose server it is:\n%s", log)
	}

	httpGet(link) // up, asleep by now or not
	pid := state().Procs[0].Pid
	for i := 0; i < 18; i++ { // four and a half seconds of visits, by the second link only
		if code, body := httpGet(link + "/x"); code != 200 || body != "hello from webapp /part/x" {
			t.Fatalf("visit %d: %d %q", i, code, body)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if rec := state(); rec.Demand != "awake" || len(rec.Procs) != 1 || rec.Procs[0].Pid != pid {
		t.Errorf("the app should have stayed up for them: %+v", rec)
	}
	asleep := func() bool { return state().Demand == "asleep" && !alive(pid) }
	eventually(t, "the app to be put to sleep", 15*time.Second, asleep)
	code, body := httpGet(link + "/y")
	expect(t, "woken by the second link", status(code, body), "200 hello from webapp /part/y")

	// again from the start, asleep, with the second share there before the first
	e.ok("rm", app.ID, part.ID)
	part = e.share("-l", "-s", upstream)
	code, _ = httpGet(part.URL)
	expect(t, "the second link with no app", fmt.Sprint(code), "502")
	app = e.share("run", "-l", "-d", "2s", "--", "webapp")
	if rec := state(); rec.Demand != "asleep" || rec.ServerPort != port {
		t.Fatalf("an app timed before starts asleep, and its port is known: %+v", rec)
	}
	code, body = httpGet(part.URL)
	expect(t, "the first visitor, by the second link", status(code, body), "200 hello from webapp /part/")

	// killed outright, its sockets are left: rm sweeps them up
	eventually(t, "sleep again", 15*time.Second, func() bool { return state().Demand == "asleep" })
	syscall.Kill(state().PID, syscall.SIGKILL)
	eventually(t, "the share to die", 5*time.Second, func() bool { return !alive(state().PID) })
	e.ok("rm", app.ID)
	if left, _ := filepath.Glob(filepath.Join(e.home, ".tshare", "ctl", app.ID+".*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// With no -d at all, what tshare starts is still stopped when nobody uses it:
// after 90 minutes. It starts with its share as it always did — timed before
// or not — and -d never keeps it up for as long as the share. (The stop itself
// is the one -d makes, which the tests above wait for.)
func TestE2EOnDemandIsTheDefault(t *testing.T) {
	e := newEnv(t)
	state := func(id string) stateRec { rec, _ := e.state(id); return rec }

	for round, why := range []string{"never timed", "timed before"} {
		r := e.share("run", "-l", "--", "webapp")
		rec := state(r.ID)
		if rec.Demand != "awake" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) {
			t.Fatalf("%s: an app starts with its share: %+v", why, rec)
		}
		if !strings.Contains(rec.Target, "http://127.0.0.1:") {
			t.Errorf("%s: the record should say where the app is: %q", why, rec.Target)
		}
		code, body := httpGet(strings.TrimSuffix(r.URL, "/") + "/x")
		expect(t, "the app behind the link", status(code, body), "200 hello from webapp /x")
		log := e.shareLog(r.ID)
		for _, want := range []string{"▶ launching webapp", "listening on :"} {
			if !strings.Contains(log, want) {
				t.Errorf("%s: the share should say %q:\n%s", why, want, log)
			}
		}
		for _, not := range []string{"to time it", "asleep until", "⏰ waking"} {
			if strings.Contains(log, not) {
				t.Errorf("%s: nobody asked for -d, so no %q:\n%s", why, not, log)
			}
		}
		pid := rec.Procs[0].Pid
		e.ok("rm", r.ID)
		eventually(t, "the app to stop with its share", 10*time.Second, func() bool { return !alive(pid) })
		if round == 0 {
			if times, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "startup.json")); !strings.Contains(string(times), `"name": "webapp"`) {
				t.Errorf("the start is timed all the same, for the bar a later visitor sees: %s", times)
			}
		}
	}

	// in a terminal, the share's block says when it stops, and how to keep it up
	fg := e.start("run", "-l", "--no-qr", "--no-copy", "--no-notify", "--no-open", "--", "webapp")
	if row := fg.waitFor(t, "on demand "); !strings.Contains(row, "webapp is up") || !strings.Contains(row, "stops after 1h30m idle (-d never: stays up)") {
		t.Errorf("the share's block: %q", row)
	}
	fg.kill()

	// -d never: the app is the share's for as long as it lives, with no door in front
	k := e.share("run", "-l", "-d", "never", "--", "webapp")
	rec := state(k.ID)
	if rec.Demand != "" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) {
		t.Fatalf("-d never: up, and not on demand: %+v", rec)
	}
	code, body := httpGet(k.URL)
	expect(t, "the app with -d never", status(code, body), "200 hello from webapp /")
	if log := e.shareLog(k.ID); strings.Contains(log, "stops after") || strings.Contains(log, "on demand") {
		t.Errorf("-d never shouldn't speak of stopping:\n%s", log)
	}
	e.ok("rm", k.ID)

	// a folder's copyparty: the same
	cp := filepath.Join(e.fakes, "cp-stand-in")
	os.WriteFile(cp, []byte(fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=copyparty exec '%s' \"$@\"\n", e2eSelf)), 0o755)
	dir := filepath.Join(e.work, "Music")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	f := e.share("-l", "--copyparty-bin", cp, dir)
	if code, body := httpGet(f.URL); code != 200 || !strings.HasPrefix(body, "copyparty lists /") { // at once: held if need be
		t.Errorf("the folder: %d %q", code, body)
	}
	eventually(t, "the record to say copyparty is up", 5*time.Second, func() bool { rec = state(f.ID); return rec.Demand == "awake" })
	if len(rec.Procs) != 1 || !strings.Contains(rec.Target, "copyparty") {
		t.Fatalf("a folder's copyparty starts with its share: %+v", rec)
	}
	e.ok("rm", f.ID)
	n := e.share("-l", "-d", "never", "--copyparty-bin", cp, dir)
	eventually(t, "its copyparty to be on the record", 5*time.Second, func() bool { rec = state(n.ID); return len(rec.Procs) == 1 })
	if rec.Demand != "" {
		t.Errorf("a folder with -d never: %+v", rec)
	}
	e.ok("rm", n.ID)
}
