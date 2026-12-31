//go:build (darwin || linux) && e2e && !notui

package main

// The terminal UI, run in a real pseudo-terminal: what it draws is replayed
// into the same screen model the unit tests use, and it is driven with the
// bytes a terminal sends for keys and mouse clicks.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

type term struct {
	t      *testing.T
	master *os.File
	cmd    *exec.Cmd
	h, w   int
	mu     sync.Mutex
	raw    bytes.Buffer
	done   chan struct{}
}

func (e *env) startTerm(h, w int, args ...string) *term {
	e.t.Helper()
	master, slaveName, err := openPTY()
	if err != nil {
		e.t.Skipf("no pseudo-terminal here: %v", err)
	}
	slave, err := os.OpenFile(slaveName, os.O_RDWR, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	// the size is set on the slave, once it's open: set on the master first, macOS drops it
	ws := struct{ Row, Col, X, Y uint16 }{uint16(h), uint16(w), 0, 0}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws))); errno != 0 {
		e.t.Fatalf("setting the terminal size: %v", errno)
	}
	tm := &term{t: e.t, master: master, h: h, w: w, done: make(chan struct{}), cmd: exec.Command(e2eBin, args...)}
	tm.cmd.Env, tm.cmd.Dir = e.vars, e.work
	tm.cmd.Stdin, tm.cmd.Stdout, tm.cmd.Stderr = slave, slave, slave
	tm.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := tm.cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	slave.Close()
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := master.Read(buf)
			tm.mu.Lock()
			tm.raw.Write(buf[:n])
			tm.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	go func() { tm.cmd.Wait(); close(tm.done) }()
	e.t.Cleanup(func() {
		select {
		case <-tm.done:
		default:
			tm.cmd.Process.Kill()
			<-tm.done
		}
		master.Close()
		if out := tm.output(); strings.Contains(out, "DATA RACE") || strings.Contains(out, "panic: ") {
			e.t.Errorf("the TUI reported a race or a panic:\n%s", stripANSI(out))
		}
	})
	return tm
}

func (tm *term) output() string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.raw.String()
}

func (tm *term) screen() *screen {
	s := newScreen(tm.h, tm.w)
	s.write(tm.output())
	return s
}

func (tm *term) send(keys string) { tm.master.Write([]byte(keys)) }

// find returns the 1-based column and row where text is drawn.
func (tm *term) find(text string) (x, y int, ok bool) {
	s := tm.screen()
	n := displayWidth(text)
	for y = 1; y <= s.h; y++ {
		for x = 1; x+n-1 <= s.w; x++ {
			if s.at(y, x, n) == text {
				return x, y, true
			}
		}
	}
	return 0, 0, false
}

func (tm *term) wait(what string, cond func(s *screen) bool) {
	tm.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if cond(tm.screen()) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	tm.t.Fatalf("timed out waiting for %s. The screen:\n%s", what, tm.screen().all())
}

func (tm *term) waitText(text string) {
	tm.t.Helper()
	tm.wait(fmt.Sprintf("%q on screen", text), func(s *screen) bool { return strings.Contains(s.all(), text) })
}

// click presses and releases the left button on text, as a terminal reports it.
func (tm *term) click(text string) {
	tm.t.Helper()
	x, y, ok := tm.find(text)
	if !ok {
		tm.t.Fatalf("%q isn't on screen:\n%s", text, tm.screen().all())
	}
	tm.send(fmt.Sprintf("\x1b[<0;%d;%dM\x1b[<0;%d;%dm", x, y, x, y))
}

func TestE2ETUI(t *testing.T) {
	e := newEnv(t)
	f := e.file("hello.txt", "hello")
	clipboard := func() string { return e.recorded("clipboard") }

	tm := e.startTerm(32, 112, "tui", "-l", "--no-notify", f)
	tm.waitText("NEW SHARE")
	tm.waitText("[✓] local network only") // flags given on the command line come ticked
	tm.waitText("$ tshare --local --no-notify /")
	tm.waitText("⏎ Shares hello.txt · for this network only · for 15 days") // what ⏎ would do, in words
	// the rule above that spans the window: 32 rows, the last four the footer
	tm.wait("a 112-column frame", func(s *screen) bool { return displayWidth(s.line(29)) == 112 })

	// a checkbox, by mouse: tick it, see the command change, untick it
	tm.click("[ ] one download")
	tm.waitText("[✓] one download")
	tm.waitText("--once")
	tm.click("[✓] one download")
	tm.waitText("[ ] one download")

	// a value, by its flag: p, type it, ⏎; the screen never shows it
	tm.send("p")
	tm.waitText("--password: ")
	tm.send("pw123\r")
	tm.waitText("--password ••••••")
	if strings.Contains(tm.screen().all(), "pw123") {
		t.Errorf("the password is on screen:\n%s", tm.screen().all())
	}
	// a long flag by the first letters of its words: -noo is --no-open, taken
	// as soon as the letters fit only it
	tm.send("-noo")
	tm.waitText("--no-open on")
	tm.waitText("--no-open --no-notify")
	// there is no cursor to move: tab says so, and what isn't a flag has its
	// own key beside it — C copies the command
	tm.send("\t")
	tm.waitText("there's no cursor here")
	tm.waitText("[C copy cmd]")
	tm.send("C")
	eventually(t, "the command on the clipboard", 5*time.Second, func() bool {
		c := clipboard()
		return strings.HasPrefix(c, "tshare ") && strings.Contains(c, "--password pw123") && strings.Contains(c, "--no-open --no-notify /")
	})

	// ⏎ shares it, in the background; the link is copied and the share listed
	tm.send("\r")
	tm.waitText("[stop]")
	var rec stateRec
	eventually(t, "the share to be recorded", 10*time.Second, func() bool {
		recs, _ := os.ReadDir(e.home + "/.tshare/shares")
		for _, de := range recs {
			if r, ok := e.state(strings.TrimSuffix(de.Name(), ".json")); ok && r.Mode == "file" {
				rec = r
				return true
			}
		}
		return false
	})
	code, body := httpGet(rec.URL, "@basic", "pw123")
	expect(t, "the share the TUI started", status(code, body), "200 hello")
	eventually(t, "the link on the clipboard", 5*time.Second, func() bool { return clipboard() == rec.URL })

	// click an emoji to copy that link: 💾 is the download link
	tm.click("💾")
	eventually(t, "the download link on the clipboard", 5*time.Second, func() bool { return clipboard() == rec.URL+"?dl=1" })
	tm.click("📄")
	eventually(t, "the main link on the clipboard", 5*time.Second, func() bool { return clipboard() == rec.URL })
	// or by its number: 1 is the first share's link, 1 again its next one
	tm.send("1")
	tm.waitText("copied the link")
	tm.send("1")
	eventually(t, "1 1 to copy the next link", 5*time.Second, func() bool { return clipboard() != rec.URL && clipboard() != "" })

	// stop asks first; n keeps it, y stops it — by mouse, then by its keys:
	// the share's digit, then x
	tm.click("[stop]")
	tm.waitText("Stop sharing")
	tm.send("n")
	tm.waitText("cancelled")
	if _, running := e.state(rec.ID); !running {
		t.Fatal("answering n must not stop the share")
	}
	tm.send("1")
	tm.waitText("x stop")
	tm.send("x")
	tm.waitText("Stop sharing")
	tm.send("y")
	tm.waitText("nothing shared yet")
	if _, running := e.state(rec.ID); running {
		t.Error("answering y should stop the share")
	}

	// esc quits (nothing is half built: the share was started) and gives the terminal back
	tm.send("\x1b")
	select {
	case <-tm.done:
	case <-time.After(10 * time.Second):
		t.Fatal("esc didn't quit")
	}
	if out := tm.output(); !strings.Contains(out, "\x1b[?1049l") || !strings.Contains(out, "\x1b[?1000l") || !strings.Contains(out, "\x1b[?25h") {
		t.Error("quitting must leave the alternate screen, turn mouse reporting off and show the cursor again")
	}
	if code := tm.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d", code)
	}
}

func TestE2EWizardAndNoTerminal(t *testing.T) {
	e := newEnv(t)
	f := e.file("hello.txt", "hello")
	// -w is any share in three steps, and space is next. 1: the platform
	tm := e.startTerm(40, 120, "-w", "--no-notify")
	tm.waitText("▶ 1 PLATFORM")
	tm.waitText("Where does the link work, and who gets in?")
	tm.waitText("you ━┳━") // the picture of who gets in, and how
	tm.send("l")           // a row's letter, and its flag's: LAN only
	tm.waitText("(•) LAN only")
	tm.waitText("$ tshare --local --no-notify")
	// 2: the type of share. Files can't do without a file: space asks for it
	tm.send(" ")
	tm.waitText("▶ 2 TYPE OF SHARE")
	tm.waitText("⚠ files needs a file or folder")
	tm.send(" ")
	tm.waitText("files — a file or folder:")
	tm.send(f + "\r")
	// 3: the options — every other flag, by its letters or a filter
	tm.waitText("▶ 3 OPTIONS")
	tm.waitText("📄 hello.txt")
	tm.waitText("WEBSITES & APPS")
	tm.send("/ollama\r")
	tm.waitText("--ollama-max-tokens")
	tm.send("?")
	tm.waitText("any share in three steps, and nothing needs a cursor")
	tm.send("x") // closes the help
	tm.waitText("/ ollama")
	tm.send("\x1b") // clears the filter
	tm.waitText("--root ")
	tm.send("-onc") // letters until one flag fits (-on is --once and --on-demand), as on the shares screen
	tm.waitText("--once on")
	tm.send("\x7f") // ⌫ is the step before; what was built stays
	tm.waitText("▶ 2 TYPE OF SHARE")
	tm.waitText("a file · 5 B")
	// ⏎ shares it from any step, and shows it among the shares
	tm.send("\r")
	tm.waitText("[stop]")
	tm.waitText("SHARES 1")
	var rec stateRec
	eventually(t, "the share to be recorded", 10*time.Second, func() bool {
		recs, _ := os.ReadDir(e.home + "/.tshare/shares")
		for _, de := range recs {
			if r, ok := e.state(strings.TrimSuffix(de.Name(), ".json")); ok && r.Mode == "file" {
				rec = r
				return true
			}
		}
		return false
	})
	code, body := httpGet(rec.URL)
	expect(t, "the share the three steps started", status(code, body), "200 hello")
	if code, _ := httpGet(rec.URL); code == 200 {
		t.Error("--once: the second download should be refused")
	}
	tm.send("\x1b")
	select {
	case <-tm.done:
	case <-time.After(10 * time.Second):
		t.Fatal("esc didn't quit the wizard")
	}
	// with no terminal, both print what they would have shown
	if out := e.ok("--webwiz"); !strings.Contains(out, "--ollama") || !strings.Contains(out, "$ tshare") || strings.Contains(out, "-w,") {
		t.Errorf("--webwiz without a terminal should print the checklist (and not offer itself):\n%.300s", out)
	}
	r := e.share("-l", e.file("a.txt", "a"))
	if out := e.ok("tui"); !strings.Contains(out, r.URL) || !strings.Contains(out, "download") {
		t.Errorf("tui without a terminal should list shares with their links:\n%s", out)
	}
}
