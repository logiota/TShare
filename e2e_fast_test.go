//go:build unix && e2e

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// standInCopyparty is a copyparty for a test's shares (--copyparty-bin), and a
// folder to share with it.
func standInCopyparty(e *env) (bin, dir string) {
	bin = filepath.Join(e.fakes, "cp-stand-in")
	os.WriteFile(bin, []byte(fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=copyparty exec '%s' \"$@\"\n", e2eSelf)), 0o755)
	dir = filepath.Join(e.work, "Music")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	return bin, dir
}

// cpStarts is the stand-in copyparties started so far: their pids, and when.
func cpStarts(e *env) (pids []int, at []int64) {
	for _, l := range strings.Split(strings.TrimSpace(e.recorded("cp-started")), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pid, _ := strconv.Atoi(f[0])
			ns, _ := strconv.ParseInt(f[1], 10, 64)
			pids, at = append(pids, pid), append(at, ns)
		}
	}
	return
}

func noneAlive(pids []int) bool {
	for _, pid := range pids {
		if alive(pid) {
			return false
		}
	}
	return true
}

// -z is the folder as one zip, which tshare makes itself: there is nothing
// for copyparty to do, so it isn't started (it used to be, and then answered
// the link with its own listing instead of the zip).
func TestE2EZipNeedsNoFolderEngine(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	r := e.share("-l", "-z", "--copyparty-bin", cp, dir)
	rec, _ := e.state(r.ID)
	if len(rec.Procs) != 0 || strings.Contains(rec.Target, "copyparty") {
		t.Errorf("a zip share should start no server: procs=%v target=%q", rec.Procs, rec.Target)
	}
	if pids, _ := cpStarts(e); len(pids) != 0 {
		t.Errorf("copyparty was started for a zip share: %v", pids)
	}
	if log := e.shareLog(r.ID); strings.Contains(log, "copyparty not found") {
		t.Errorf("copyparty is there, it just isn't needed:\n%s", log)
	}
	code, body := httpGet(r.URL)
	if code != 200 || !strings.HasPrefix(body, "PK") {
		t.Errorf("the link should be the zip: %d %.40q", code, body)
	}
	e.ok("rm", r.ID)
}

// A folder's server is started while Tailscale is asked for the mount, not
// after it: the two waits overlap. And when the mount fails, what was started
// beside it is stopped.
func TestE2EFolderEngineStartsBesideTheMount(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	r, out, code := e.tryShare([]string{"FAKE_TS_SLOW=1500ms"}, "--no-lan", "-d", "never", "--copyparty-bin", cp, dir)
	if code != 0 {
		t.Fatalf("the share should start: exit %d\n%s", code, out)
	}
	pids, started := cpStarts(e)
	var mounted int64
	for _, l := range strings.Split(e.recorded("mount-times"), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "funnel" && f[2] == "on" && mounted == 0 {
			mounted, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if len(started) != 1 || mounted == 0 {
		t.Fatalf("want one copyparty and one mount: started=%v mounted=%d", started, mounted)
	}
	if started[0] >= mounted {
		t.Errorf("copyparty was started %v after the mount was made: it should start beside it",
			time.Duration(started[0]-mounted))
	}
	code, body := httpGet(fmt.Sprintf("http://127.0.0.1:%d/", r.Port))
	if code != 200 || !strings.HasPrefix(body, "copyparty lists /") {
		t.Errorf("the folder, as tailscaled delivers it: %d %q", code, body)
	}
	rec, _ := e.state(r.ID) // served, so it is up and on the record
	if len(rec.Procs) != 1 || rec.Procs[0].Pid != pids[0] || !strings.Contains(rec.Target, "copyparty") {
		t.Errorf("the share's record should hold its copyparty: procs=%v target=%q", rec.Procs, rec.Target)
	}
	e.ok("rm", r.ID)
	eventually(t, "copyparty to stop with its share", 10*time.Second, func() bool { return noneAlive(pids) })
	expect(t, "mounts after rm", strings.TrimSpace(e.recorded("mounts")), "")

	// Tailscale refuses: the share fails, and leaves no server behind
	os.Remove(filepath.Join(e.fakes, "cp-started"))
	if _, out, code := e.tryShare([]string{"FAKE_TS_DOWN=1", "FAKE_TS_SLOW=300ms"}, "--no-lan", "--copyparty-bin", cp, dir); code == 0 {
		t.Errorf("a share that can't be mounted should fail:\n%s", out)
	}
	pids, _ = cpStarts(e)
	if len(pids) == 0 {
		t.Error("copyparty should have been started beside the mount that failed")
	}
	eventually(t, "the copyparty of a share that failed to stop", 10*time.Second, func() bool { return noneAlive(pids) })
	if strings.Contains(e.ok("ls"), "Music") {
		t.Error("a share that failed should leave no record")
	}
}

// A folder's link doesn't wait for its copyparty: a visitor who is quicker
// than that is held until it is up. One that can't start leaves the folder to
// tshare's own pages — unless it was asked for by name: then the share fails.
func TestE2EFolderLinkDoesNotWait(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	for _, idle := range []string{"90m", "never"} {
		begun := time.Now()
		r, out, code := e.tryShare([]string{"FAKE_CP_SLOW=3s"}, "-l", "-e", "1d", "-d", idle, "--copyparty-bin", cp, dir)
		if took := time.Since(begun); code != 0 || took > 2500*time.Millisecond {
			t.Fatalf("-d %s: the link should be out before copyparty is up: exit %d after %v\n%s", idle, code, took, out)
		}
		status, body := httpGet(r.URL)
		if took := time.Since(begun); status != 200 || !strings.HasPrefix(body, "copyparty lists /") || took < 3*time.Second {
			t.Errorf("-d %s: the first visitor should be held, then served by copyparty: %d %q after %v", idle, status, body, took)
		}
		e.ok("rm", r.ID)
	}
	pids, _ := cpStarts(e)
	eventually(t, "both to stop with their shares", 10*time.Second, func() bool { return noneAlive(pids) })

	broken := filepath.Join(e.fakes, "cp-broken")
	os.WriteFile(broken, []byte("#!/bin/sh\necho 'no module named jinja2' >&2; exit 1\n"), 0o755)
	for _, idle := range []string{"", "never"} {
		r := e.share("-l", "--on-demand="+idle, "--copyparty-bin", broken, dir)
		if code, body := httpGet(r.URL); code != 200 || !strings.Contains(body, "a.txt") || strings.HasPrefix(body, "copyparty") {
			t.Errorf("-d %s: tshare's own listing should answer: %d %.200q", idle, code, body)
		}
		rec, _ := e.state(r.ID)
		if log := e.shareLog(r.ID); !strings.Contains(log, "using native folder server") || !strings.Contains(log, "jinja2") || len(rec.Procs) != 0 || rec.Demand != "" {
			t.Errorf("-d %s: it should say so, and keep nothing on the record: procs=%v demand=%q\n%s", idle, rec.Procs, rec.Demand, log)
		}
		e.ok("rm", r.ID)
	}
	if _, out, code := e.tryShare(nil, "-l", "--copyparty", "--copyparty-bin", broken, dir); code == 0 || !strings.Contains(out, "jinja2") {
		t.Errorf("--copyparty that can't start should fail the share: exit %d\n%s", code, out)
	}
}

// A share told to stop while it is still starting stops: it leaves no server,
// no mount and no record. (It used to listen for signals only once it served,
// so a Ctrl-C or `tshare rm` a moment too early left copyparty running.)
func TestE2EStoppedWhileStartingLeavesNothing(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	n := len(e.vars)
	stopEarly := func(what string, env []string, args ...string) {
		t.Helper()
		os.Remove(filepath.Join(e.fakes, "cp-started"))
		e.vars = append(e.vars[:n:n], env...)
		p := e.start(append(args, "--no-qr", "--no-copy", "--no-notify", "--no-open", "--copyparty-bin", cp, dir)...)
		e.vars = e.vars[:n]
		var pids []int
		eventually(t, what+": copyparty to be started", 20*time.Second, func() bool {
			pids, _ = cpStarts(e)
			return len(pids) == 1
		})
		begun := time.Now()
		p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the share didn't stop:\n%s", what, p.output())
		}
		out, up := p.output(), slices.Contains(args, "-l") // no mount to wait for: the link is out, its copyparty on the way
		if code := p.cmd.ProcessState.ExitCode(); !up && code != 128+int(syscall.SIGTERM) || up && code != 0 {
			t.Errorf("%s: exit %d\n%s", what, code, out)
		}
		if strings.Contains(out, "stopped (terminated) before the share was up") == up || strings.Contains(out, "stopping (terminated)") != up ||
			strings.Contains(out, "copyparty failed to start") {
			t.Errorf("%s: it should say it stopped, and nothing about a failure:\n%s", what, out)
		}
		eventually(t, what+": its copyparty to stop", 10*time.Second, func() bool { return noneAlive(pids) })
		if des, _ := os.ReadDir(filepath.Join(e.home, ".tshare", "shares")); len(des) != 0 {
			t.Errorf("%s: a record is left: %v", what, des)
		}
		expect(t, what+": mounts left", strings.TrimSpace(e.recorded("mounts")), "")
		if took := time.Since(begun); took > 12*time.Second {
			t.Errorf("%s: stopping took %v", what, took.Round(time.Millisecond))
		}
	}
	// while Tailscale is still making the mount (its copyparty is up already)
	stopEarly("during the mount", []string{"FAKE_TS_SLOW=2s"}, "--no-lan", "-d", "never")
	// while copyparty is still coming up: no waiting for it to
	stopEarly("during the engine's start", []string{"FAKE_CP_SLOW=60s"}, "-l", "-d", "never")
	stopEarly("during an on-demand engine's first start", []string{"FAKE_CP_SLOW=60s"}, "-l")
}

// rm stops several shares together, names them by what they share, and stops
// nothing when a name is unclear.
func TestE2EStopByNameAndTogether(t *testing.T) {
	e := newEnv(t)
	a := e.share("-l", e.file("report.pdf", "r"))
	b := e.share("-l", e.file("notes.txt", "n"))
	c := e.share("-l", e.file("notes.md", "m"))

	out, errs, code := e.run("rm", "notes")
	if code != 1 || !strings.Contains(errs, "nothing stopped") || !strings.Contains(errs, b.ID) || !strings.Contains(errs, c.ID) || strings.Contains(errs, a.ID) {
		t.Errorf("a name that fits two shares stops neither and lists both: exit %d\n%s%s", code, out, errs)
	}
	if _, errs, code := e.run("rm", "report.pdf", "nope"); code != 1 || !strings.Contains(errs, "nothing stopped") {
		t.Errorf("one bad name among good ones stops nothing: exit %d\n%s", code, errs)
	}
	for _, r := range []stateRec{a, b, c} {
		if !alive(r.PID) {
			t.Fatalf("share %s was stopped by a refused rm", r.ID)
		}
	}
	if _, errs, code := e.run("extend", "2d"); code != 1 || !strings.Contains(errs, "say which") {
		t.Errorf("with three running, extend must be told which: exit %d\n%s", code, errs)
	}
	e.ok("set", "report", "-n", "3", "-p", "pw") // the start of a name
	if code, _ := httpGet(a.URL); code != 401 {
		t.Errorf("set by name should have set the password: %d", code)
	}
	if out := e.ok("set", "report", "--no-password", "-x"); !strings.Contains(out, "password cleared") {
		t.Errorf("set --no-password -x: %q", out)
	}
	if code, _ := httpGet(a.URL); code != 200 {
		t.Errorf("--no-password should open it again: %d", code)
	}

	begun := time.Now()
	out = e.ok("rm", "report.pdf", "notes.txt")
	took := time.Since(begun)
	if !strings.Contains(out, a.ID) || !strings.Contains(out, b.ID) || alive(a.PID) || alive(b.PID) || !alive(c.PID) {
		t.Errorf("rm by two names stops those two:\n%s", out)
	}
	if took > 5*time.Second {
		t.Errorf("stopping two shares took %v", took.Round(time.Millisecond))
	}
	// one share left: it needs no name
	if out := e.ok("extend", "1h"); !strings.Contains(out, c.ID) {
		t.Errorf("extend with one share running: %q", out)
	}
	if out := e.ok("info"); !strings.Contains(out, c.ID) {
		t.Errorf("info with one share running: %q", out)
	}
	if out := e.ok("rm"); !strings.Contains(out, c.ID) || alive(c.PID) {
		t.Errorf("rm with one share running: %q", out)
	}
	if out := e.ok("ls"); !strings.Contains(out, "no shares") {
		t.Errorf("nothing should be left: %q", out)
	}
}

// A share that stops when asked takes its own mount down, and rm doesn't ask
// Tailscale to a second time: it asks once what is still mounted, and takes
// down only what a share couldn't.
func TestE2ERmUnmountsOnlyWhatIsLeft(t *testing.T) {
	e := newEnv(t)
	offs := func() int { return strings.Count(e.recorded("mount-times"), " off\n") }
	mounts := func() string { return strings.TrimSpace(e.recorded("mounts")) }

	one := e.share("--no-lan", e.file("one.txt", "1"))
	if !strings.Contains(mounts(), "/"+one.Token+" ") {
		t.Fatalf("the share should be mounted: %q", mounts())
	}
	e.guardLine()
	e.ok("rm", "one.txt")
	expect(t, "mounts after rm", mounts(), "")
	expect(t, "unmounts asked of Tailscale (its link and the guard by the share, none by rm)", offs(), 2)

	// Two at once let go of their mounts at the same moment. Tailscale, and the
	// stand-in, refuse one that comes in between another's reading and writing:
	// it is asked again. However they fall, none is left.
	a := e.share("--no-lan", e.file("a.txt", "a"))
	b := e.share("--no-lan", e.file("b.txt", "b"))
	if !strings.Contains(mounts(), "/"+a.Token+" ") || !strings.Contains(mounts(), "/"+b.Token+" ") {
		t.Fatalf("both shares should be mounted: %q", mounts())
	}
	e.guardLine()
	e.ok("rm", "a.txt", "b.txt")
	expect(t, "mounts after rm of two", mounts(), "")
	expect(t, "unmounts for two shares stopped together (one each, and the guard)", offs()-2, 3)

	// a share that can't take its mount down: rm sees it is still up, and does
	before := offs()
	stuck, out, code := e.tryShare([]string{"FAKE_TS_NO_OFF=1"}, "--no-lan", e.file("c.txt", "c"))
	if code != 0 {
		t.Fatalf("the share should start: %s", out)
	}
	e.guardLine()
	e.ok("rm", stuck.ID)
	expect(t, "the mount its share left", mounts(), "")
	expect(t, "unmounts asked of Tailscale (its link and the guard, by rm)", offs()-before, 2)

	// and a share killed hard took nothing down
	dead := e.share("--no-lan", e.file("d.txt", "d"))
	syscall.Kill(dead.PID, syscall.SIGKILL)
	eventually(t, "the killed share to die", 5*time.Second, func() bool { return !alive(dead.PID) })
	e.ok("rm", dead.ID)
	expect(t, "the mount of a share that was killed", mounts(), "")
}

// What tshare says without being asked for much: a screen of help, a section,
// a line about a mistake.
func TestE2EHelpAndMistakes(t *testing.T) {
	e := newEnv(t)
	short := e.ok()
	if n := strings.Count(short, "\n"); n > 20 || !strings.Contains(short, "tshare help <topic>") {
		t.Errorf("tshare alone: %d lines\n%s", n, short)
	}
	r := e.share("-l", e.file("hello.txt", "hello"))
	if out := e.ok(); !strings.Contains(out, "1 shared now") || !strings.Contains(out, r.ID) {
		t.Errorf("tshare alone should show what is shared:\n%s", out)
	}
	if out := e.ok("help", "all"); out != usageText {
		t.Error("tshare help all is the whole help")
	}
	if out := e.ok("help", "trust"); !strings.HasPrefix(out, "TRUST\n") || !strings.Contains(out, "FOR EXAMPLE") || strings.Contains(out, "FOLDER ENGINE") {
		t.Errorf("tshare help trust is that section and its examples:\n%.300s", out)
	}
	if out := e.ok("ollama", "--help"); !strings.Contains(out, "--ollama-models") || strings.Contains(out, "--kuma-dir") {
		t.Errorf("tshare ollama --help is about ollama:\n%.300s", out)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--expirse", "2d", "x"}, 2, "there is no option --expirse — did you mean --expires?"},
		{[]string{"-l", "--expires"}, 2, "--expires needs a value"},
		{[]string{"lst"}, 1, `there is no file or folder called "lst" here — did you mean: tshare ls?`},
		{[]string{"-l", "nope.txt"}, 1, `there is no file or folder called "nope.txt" here`},
	} {
		out, errs, code := e.run(c.args...)
		if code != c.code || !strings.Contains(errs, c.want) || strings.Count(out+errs, "\n") > 3 {
			t.Errorf("tshare %s: exit %d, want %d and %q in a line or two:\n%s%s", strings.Join(c.args, " "), code, c.code, c.want, out, errs)
		}
	}
	if out := e.ok("__complete", "rm", ""); !strings.Contains(out, r.ID) || !strings.Contains(out, "hello.txt") {
		t.Errorf("Tab after rm offers the share by id and by name: %q", out)
	}
	if out := e.ok("completion", "zsh"); !strings.Contains(out, "compdef _tshare tshare") {
		t.Errorf("completion zsh: %.200q", out)
	}
}
