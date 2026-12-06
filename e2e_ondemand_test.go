//go:build unix && e2e

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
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

	r := e.share("-l", "-d", "3s", "--copyparty-bin", cp, dir)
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
	code, body := httpGet(r.URL)
	if code != 200 || !strings.HasPrefix(body, "copyparty lists /") {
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
	_, out, code := e.tryShare(nil, "-l", "-s", upstream, "-d", "--d-start", start)
	if code == 0 || !strings.Contains(out, "needs both") {
		t.Errorf("--d-start without --d-stop: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "-l", "--d-start", start, "--d-stop", stop, e.file("f.txt", "f"))
	if code == 0 || !strings.Contains(out, "-s <url>") {
		t.Errorf("--d-start with a file: exit %d\n%s", code, out)
	}
	// where nothing sleeps, -d says so and the share is a share
	plain := e.share("-l", "-d", "--no-copyparty", e.file("g.txt", "g"))
	code, body = httpGet(plain.URL)
	expect(t, "a file with -d", status(code, body), "200 g")
	if log := e.shareLog(plain.ID); !strings.Contains(log, "nothing here sleeps") {
		t.Errorf("-d on a file should say nothing sleeps:\n%s", log)
	}
}
