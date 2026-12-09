//go:build unix && !norns && mrns

package main

// microReticulum's own interop programs, pointed at tshare.
//
// microReticulum (github.com/attermann/microReticulum) builds four native
// programs from its test_interop directory. Each plays one scenario against a
// peer on loopback UDP, with its two ports compiled in: a packet each way, a
// Link's whole life, a request and its response, and a Resource. Their usual
// peer is a script on the Python reference; here tshare's node does what each
// of those scripts does, and the program's own verdict (it exits 0) is half of
// the result.
//
// Nothing here downloads or builds them. From a clone of microReticulum:
//
//	make mrns-build MRNS_SRC=/path/to/microReticulum   (its CMake fetches seven libraries)
//	make mrns MRNS_SRC=/path/to/microReticulum
//
// Don't build them with a plain `cmake --build`: see mrnsProgram.
//
// The ports are the programs' own, so the tests run one at a time, and on
// 127.0.0.1 only. Each program runs in a directory of its own, since it keeps
// its identity and its path table in the directory it is started in.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const mrnsApp = "microreticulum_interop"

// mrnsProgram finds one of the four, or skips the test (fails it, where the
// programs were asked for). TSHARE_MRNS is where `make mrns-build` put them:
// a build of its own for each, <dir>/<scenario>/test_interop/<program>.
//
// It refuses a program that would talk to the whole network. microReticulum's
// CMake hands the test's addresses to the program's main.cpp only; its UDP
// interface is a library of its own and keeps its defaults, so a plain `cmake
// --build` gives four programs that all bind 0.0.0.0:4242 and send to the
// broadcast address. `make mrns-build` passes the addresses to everything.
func mrnsProgram(t *testing.T, name string) string {
	t.Helper()
	dir := os.Getenv("TSHARE_MRNS")
	scenario := strings.TrimSuffix(name, "_interop_sender")
	msg := fmt.Sprintf("%s isn't in TSHARE_MRNS=%q: build microReticulum's interop senders with `make mrns-build MRNS_SRC=<its checkout>`", name, dir)
	for _, p := range []string{filepath.Join(dir, scenario, "test_interop", name), filepath.Join(dir, name), filepath.Join(dir, "test_interop", name)} {
		st, err := os.Stat(p)
		if dir == "" || err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("255.255.255.255")) {
			t.Fatalf("%s was built to send to the broadcast address, not to 127.0.0.1: it would announce to the whole network, on port 4242. Build it with `make mrns-build`", p)
		}
		return p
	}
	if os.Getenv("TSHARE_MRNS_REQUIRED") != "" {
		t.Fatal(msg)
	}
	t.Skip(msg)
	return ""
}

// mrnsUp counts up: a byte for every index, as the programs build theirs.
func mrnsUp(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// mrnsRig is tshare's side of one scenario: a node on the port the program
// sends to, one destination under the program's app name, announced every few
// seconds until told to stop — the program may come up after the first one.
type mrnsRig struct {
	t     *testing.T
	node  *rnsNode
	dest  *rnsDest
	quiet chan struct{}
	once  sync.Once
}

func newMrnsRig(t *testing.T, aspect string, ours, theirs int, set func(*rnsDest)) *mrnsRig {
	t.Helper()
	n := newNode(func(f string, a ...any) { t.Logf(f, a...) })
	if _, err := n.addUDP(fmt.Sprintf("127.0.0.1:%d", ours), fmt.Sprintf("127.0.0.1:%d", theirs), nil); err != nil {
		t.Fatalf("UDP port %d, which microReticulum's %s program sends to: %v", ours, aspect, err)
	}
	t.Cleanup(n.close)
	d := &rnsDest{name: mrnsApp + "." + aspect, identity: newIdentity(), proveAll: true}
	set(d)
	n.register(d)
	r := &mrnsRig{t: t, node: n, dest: d, quiet: make(chan struct{})}
	t.Cleanup(r.hush)
	go func() {
		for {
			n.announceAll()
			select {
			case <-r.quiet:
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()
	return r
}

// hush stops the announces: the program has found us.
func (r *mrnsRig) hush() { r.once.Do(func() { close(r.quiet) }) }

// mrnsRun starts the program and returns a channel that gets its verdict:
// nil for exit 0. What it printed goes to the test's log.
func mrnsRun(t *testing.T, program string, limit time.Duration) <-chan error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	cmd := exec.CommandContext(ctx, program)
	cmd.Dir = t.TempDir() // it writes its identity and tables where it stands
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done, exited := make(chan error, 1), make(chan struct{})
	go func() {
		done <- cmd.Wait()
		close(exited)
	}()
	// Whatever the test made of it, the program doesn't outlive it by more than
	// its own patience: it is left to give up by itself, since what it has
	// printed only reaches us when it exits (its output is buffered).
	t.Cleanup(func() {
		<-exited
		cancel()
		t.Logf("%s said:\n%s", filepath.Base(program), out.String())
	})
	return done
}

func mrnsVerdict(t *testing.T, name string, done <-chan error, limit time.Duration) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("%s: %v (0 is its pass)", name, err)
		}
	case <-time.After(limit):
		t.Errorf("%s was still running after %s", name, limit)
	}
}

// A packet each way. The program announces, and sends 256 bytes counting up
// to the destination it hears announced; tshare proves it, and answers with
// 256 bytes counting down to the program's own destination.
func TestMicroReticulumPacket(t *testing.T) {
	program := mrnsProgram(t, "packet_interop_sender")
	got := make(chan []byte, 4)
	r := newMrnsRig(t, "packet", 14252, 14253, func(d *rnsDest) {
		d.onPacket = func(data []byte, _ *rnsPacket, _ *rnsIface) { got <- bytes.Clone(data) }
	})
	theirs := make(chan []byte, 4)
	want := nameHash(r.dest.name)
	r.node.mu.Lock()
	r.node.onAnnounce = append(r.node.onAnnounce, func(a *rnsAnnounce, _ int) {
		if bytes.Equal(a.nameHash, want) {
			theirs <- bytes.Clone(a.dest)
		}
	})
	r.node.mu.Unlock()
	done := mrnsRun(t, program, 40*time.Second)

	var peer []byte
	select {
	case peer = <-theirs:
	case <-time.After(30 * time.Second):
		t.Fatal("the program's announce never arrived")
	}
	select {
	case b := <-got:
		if !bytes.Equal(b, mrnsUp(256)) {
			t.Fatalf("its packet arrived different: %d bytes, %x…", len(b), b[:min(8, len(b))])
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the program's packet never arrived")
	}
	r.hush()
	down := mrnsUp(256)
	for i := range down {
		down[i] = 0xff - down[i]
	}
	rc, err := r.node.sendSingle(peer, down)
	if err != nil {
		t.Fatal(err)
	}
	mrnsVerdict(t, "packet_interop_sender", done, 40*time.Second) // 0: it sent, and got ours whole
	// its destination proves everything it gets; whether the proof is out
	// before the program exits is its business, so this is only noted
	t.Logf("its proof of our packet validated: %v", rc.wait(ctxT(t, 2*time.Second)))
}

// A Link's whole life, twice. The first the program closes itself, a second
// after it is up; the second tshare closes. Both ends must name the same end
// as the one that closed it: the initiator, then the destination.
func TestMicroReticulumLink(t *testing.T) {
	program := mrnsProgram(t, "link_interop_sender")
	type ended struct{ pass, reason int }
	up, closed := make(chan *rnsLink, 4), make(chan ended, 4)
	var mu sync.Mutex
	pass := 0
	r := newMrnsRig(t, "link", 14254, 14255, func(d *rnsDest) {
		d.acceptLinks = true
		d.onLink = func(l *rnsLink) {
			mu.Lock()
			pass++
			mine := pass
			mu.Unlock()
			l.onClosed = func(l *rnsLink) {
				l.mu.Lock()
				reason := l.reason
				l.mu.Unlock()
				closed <- ended{mine, reason}
			}
			up <- l
		}
	})
	done := mrnsRun(t, program, 55*time.Second)

	wait := func(what string) *rnsLink {
		select {
		case l := <-up:
			return l
		case <-time.After(30 * time.Second):
			t.Fatalf("%s never came up", what)
			return nil
		}
	}
	over := func(what string, want int) {
		select {
		case e := <-closed:
			if e.reason != want {
				t.Errorf("%s closed for reason %#x, want %#x", what, e.reason, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s never closed", what)
		}
	}
	wait("the first link")
	r.hush()
	over("the first link, which the program closes", closeInitiator)
	second := wait("the second link")
	time.Sleep(time.Second) // as its usual peer does
	second.teardown()
	over("the second link, which tshare closes", closeDestination)
	mrnsVerdict(t, "link_interop_sender", done, 55*time.Second) // 0: it saw the same two reasons
}

// A request and its response. The program opens a Link and asks /echo for
// 200 bytes back; 0 from it means they came back as they went.
func TestMicroReticulumRequest(t *testing.T) {
	program := mrnsProgram(t, "request_interop_sender")
	asked := make(chan []byte, 4)
	r := newMrnsRig(t, "request", 14256, 14257, func(d *rnsDest) {
		d.acceptLinks = true
		d.handle("/echo", nil, func(_ string, data any, _ []byte, _ *rnsLink) any {
			asked <- bytes.Clone(mpBytes(data))
			return data
		})
	})
	done := mrnsRun(t, program, 40*time.Second)
	select {
	case b := <-asked:
		if !bytes.Equal(b, mrnsUp(200)) {
			t.Errorf("its request arrived different: %d bytes", len(b))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the program's request never arrived")
	}
	r.hush()
	mrnsVerdict(t, "request_interop_sender", done, 40*time.Second)
}

// A Resource. The program opens a Link and sends 1024 bytes as a Resource,
// uncompressed; tshare takes it, checks it and proves it, and 0 from the
// program means the proof was the right one.
func TestMicroReticulumResource(t *testing.T) {
	program := mrnsProgram(t, "resource_interop_sender")
	got := make(chan []byte, 4)
	r := newMrnsRig(t, "resource", 14242, 14243, func(d *rnsDest) {
		d.acceptLinks = true
		d.onLink = func(l *rnsLink) {
			l.acceptRes = func(*resourceAdv) bool { return true }
			l.onRes = func(data, _ []byte, _ *rnsLink) { got <- bytes.Clone(data) }
		}
	})
	done := mrnsRun(t, program, 70*time.Second)
	select {
	case b := <-got:
		if !bytes.Equal(b, mrnsUp(1024)) {
			t.Errorf("its resource arrived different: %d bytes", len(b))
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the program's resource never arrived")
	}
	r.hush()
	mrnsVerdict(t, "resource_interop_sender", done, 70*time.Second)
}
