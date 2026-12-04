//go:build unix && !norns && interop

package main

// tshare against the Python reference implementation of Reticulum and LXMF,
// both ways round, on loopback UDP: packets and proofs, links, requests and
// responses of every size, Resources (compressed ones too), identify,
// teardown, and LXMF messages by every method, with stamps demanded and
// enforced on both sides. Run with `make interop`; it needs a Python with the
// rns and lxmf packages (TSHARE_PYTHON, else python3).

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func interopPython(t *testing.T) string {
	t.Helper()
	py := os.Getenv("TSHARE_PYTHON")
	if py == "" {
		py = "python3"
	}
	if err := exec.Command(py, "-I", "-c", "import RNS, LXMF").Run(); err != nil {
		if os.Getenv("TSHARE_INTEROP_REQUIRED") != "" {
			t.Fatalf("%s can't import RNS and LXMF (pip install rns lxmf, or set TSHARE_PYTHON)", py)
		}
		t.Skipf("%s can't import RNS and LXMF", py)
	}
	return py
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

type pyPeer struct {
	t      *testing.T
	stdin  io.WriteCloser
	mu     sync.Mutex
	events []map[string]any
	cond   *sync.Cond
	stderr bytes.Buffer
}

func startPyPeer(t *testing.T, py string, args ...string) *pyPeer {
	t.Helper()
	cmd := exec.Command(py, append([]string{"-I", "testdata/rns/python_peer.py"}, args...)...)
	p := &pyPeer{t: t}
	p.cond = sync.NewCond(&p.mu)
	out, _ := cmd.StdoutPipe()
	p.stdin, _ = cmd.StdinPipe()
	cmd.Stderr = &p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("python stderr:\n%s", p.stderr.String())
		}
	})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			var e map[string]any
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				continue
			}
			p.mu.Lock()
			p.events = append(p.events, e)
			p.cond.Broadcast()
			p.mu.Unlock()
		}
	}()
	return p
}

// next waits for the next event with this name, consuming it.
func (p *pyPeer) next(name string, timeout time.Duration) map[string]any {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	go func() { time.Sleep(timeout); p.mu.Lock(); p.cond.Broadcast(); p.mu.Unlock() }()
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		for i, e := range p.events {
			if e["event"] == name {
				p.events = append(p.events[:i], p.events[i+1:]...)
				return e
			}
			if e["event"] == "fail" {
				p.t.Fatalf("python failed: %v", e["why"])
			}
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("python never reported %q (events so far: %v)", name, p.events)
		}
		p.cond.Wait()
	}
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func shaHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func interopNode(t *testing.T) (*rnsNode, int, int) {
	gport, pport := freeUDPPort(t), freeUDPPort(t)
	n := newNode(func(f string, a ...any) { t.Logf(f, a...) })
	if _, err := n.addUDP(fmt.Sprintf("127.0.0.1:%d", gport), fmt.Sprintf("127.0.0.1:%d", pport), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.close)
	return n, gport, pport
}

func TestInteropGoToPython(t *testing.T) {
	py := interopPython(t)
	n, gport, pport := interopNode(t)
	goID := newIdentity()
	lx := newLXMF(n, goID, "tshare under test", 4, true, true)
	inbox := make(chan *lxMessage, 8)
	lx.onMessage = func(m *lxMessage, verified bool, method string) {
		if !verified {
			t.Errorf("message from python not verified: %q", m.content)
		}
		inbox <- m
	}
	p := startPyPeer(t, py, "serve", t.TempDir(), fmt.Sprint(pport), fmt.Sprint(gport))
	ready := p.next("ready", 30*time.Second)
	dest, _ := hex.DecodeString(ready["dest"].(string))
	pyLX, _ := hex.DecodeString(ready["lxmf"].(string))

	if _, err := n.findPath(ctxT(t, 20*time.Second), dest); err != nil {
		t.Fatal(err)
	}
	rc, err := n.sendSingle(dest, pattern(200))
	if err != nil {
		t.Fatal(err)
	}
	if e := p.next("packet", 10*time.Second); e["data"] != hex.EncodeToString(pattern(200)) {
		t.Errorf("python got %v", e["data"])
	}
	if !rc.wait(ctxT(t, 10*time.Second)) {
		t.Error("python's proof didn't validate")
	}

	l, err := n.openLink(ctxT(t, 15*time.Second), dest)
	if err != nil {
		t.Fatal(err)
	}
	if e := p.next("link", 10*time.Second); e["link_id"] != hex.EncodeToString(l.id) {
		t.Fatalf("link ids differ: python %v, go %x", e["link_id"], l.id)
	}
	rc, _ = l.sendPacket([]byte("on the link"))
	if e := p.next("link_packet", 10*time.Second); e["data"] != hex.EncodeToString([]byte("on the link")) {
		t.Errorf("python got %v on the link", e["data"])
	}
	if !rc.wait(ctxT(t, 10*time.Second)) {
		t.Error("python didn't prove the link packet")
	}
	for _, size := range []int{5, 5000} {
		resp, err := l.request(ctxT(t, 30*time.Second), "/echo", pattern(size))
		if err != nil || !bytes.Equal(mpBytes(resp), pattern(size)) {
			t.Errorf("/echo %d bytes: %v", size, err)
		}
	}
	resp, err := l.request(ctxT(t, 60*time.Second), "/big", nil)
	if err != nil || shaHex(mpBytes(resp)) != shaHex(pattern(100_000)) {
		t.Errorf("/big: %v (%d bytes)", err, len(mpBytes(resp)))
	}
	data := pattern(50_000)
	if err := l.sendResource(ctxT(t, 60*time.Second), data); err != nil {
		t.Error(err)
	}
	if e := p.next("resource", 30*time.Second); e["ok"] != true || e["sha256"] != shaHex(data) {
		t.Errorf("python's resource: %v", e)
	}
	l.identify(goID)
	if e := p.next("identified", 10*time.Second); e["identity"] != hex.EncodeToString(goID.hash) {
		t.Errorf("python saw identity %v", e["identity"])
	}
	l.teardown()
	if e := p.next("link_closed", 10*time.Second); e["reason"] != float64(closeInitiator) {
		t.Errorf("python saw teardown reason %v", e["reason"])
	}

	// LXMF to python, which demands a stamp of 6 and enforces it. tshare
	// announces before it sends, so python can check who signed.
	lx.announce()
	time.Sleep(time.Second)
	att := pattern(20_000)
	for _, c := range []struct {
		content, method string
		fields          mpMap
		pyMethod        float64
	}{
		{"hello python", "opportunistic", nil, 1},
		{strings.Repeat("d", 265), "direct", nil, 2},
		{"with a file", "direct, as a resource", mpMap{{int64(lxmfFieldFileAttachments), []any{[]any{"f.bin", att}}}}, 2},
	} {
		method, err := lx.send(ctxT(t, 90*time.Second), pyLX, "from go", c.content, c.fields)
		if err != nil || method != c.method {
			t.Fatalf("send %q: %q %v", c.content[:min(len(c.content), 20)], method, err)
		}
		e := p.next("lxmf", 20*time.Second)
		if e["content"] != c.content || e["verified"] != true || e["stamp_valid"] != true || e["method"] != c.pyMethod {
			t.Errorf("python got %v", e)
		}
		if c.fields != nil {
			if a, _ := e["attachments"].([]any); len(a) != 1 || a[0].([]any)[1] != shaHex(att) {
				t.Errorf("attachment: %v", e["attachments"])
			}
		}
	}

	// and from python: we demand a stamp of 4 and enforce it
	lx.announce()
	for _, c := range []struct{ method, text string }{{"opportunistic", "py opportunistic"}, {"direct", "py direct"}, {"direct", "FILE: with a file"}} {
		fmt.Fprintf(p.stdin, "send %x %s %s\n", lx.dest.hash, c.method, c.text)
		select {
		case m := <-inbox:
			if string(m.content) != c.text || !stampValid(stampWorkblock(m.id), m.stamp, 4) {
				t.Errorf("from python: %q (stamp ok: %v)", m.content, stampValid(stampWorkblock(m.id), m.stamp, 4))
			}
			if strings.HasPrefix(c.text, "FILE:") {
				a, _ := m.fields.get(int64(lxmfFieldFileAttachments))
				if l, _ := a.([]any); len(l) != 1 || shaHex(mpBytes(l[0].([]any)[1])) != shaHex(pattern(20_000)) {
					t.Errorf("python's attachment didn't arrive whole")
				}
			}
		case <-time.After(60 * time.Second):
			t.Fatalf("python's %s message never arrived", c.method)
		}
		if e := p.next("sent", 30*time.Second); e["state"] != float64(8) {
			t.Errorf("python's view of its %s message: %v", c.method, e)
		}
	}
}

func TestInteropPythonToGo(t *testing.T) {
	py := interopPython(t)
	n, gport, pport := interopNode(t)
	id := newIdentity()
	d := &rnsDest{name: "tshare_interop.peer", identity: id, proveAll: true, acceptLinks: true}
	got := make(chan []byte, 8)
	resources := make(chan []byte, 8)
	d.onPacket = func(data []byte, _ *rnsPacket, _ *rnsIface) { got <- data }
	d.onLink = func(l *rnsLink) {
		l.acceptRes = func(*resourceAdv) bool { return true }
		l.onRes = func(data, _ []byte, _ *rnsLink) { resources <- data }
	}
	big := pattern(100_000)
	d.handle("/echo", nil, func(_ string, data any, _ []byte, _ *rnsLink) any { return data })
	d.handle("/big", nil, func(string, any, []byte, *rnsLink) any { return big })
	d.handle("/whoami", nil, func(_ string, _ any, _ []byte, l *rnsLink) any {
		if r := l.remote(); r != nil {
			return r.hash
		}
		return nil
	})
	n.register(d)
	lx := newLXMF(n, id, "tshare under test", 4, true, true)
	inbox := make(chan *lxMessage, 8)
	lx.onMessage = func(m *lxMessage, verified bool, _ string) {
		if !verified {
			t.Errorf("unverified: %q", m.content)
		}
		inbox <- m
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			n.announceAll()
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	p := startPyPeer(t, py, "client", t.TempDir(), fmt.Sprint(pport), fmt.Sprint(gport), hex.EncodeToString(d.hash), hex.EncodeToString(lx.dest.hash))
	pyReady := p.next("ready", 30*time.Second)

	if e := p.next("packet_proof", 40*time.Second); e["delivered"] != true {
		t.Error("python didn't accept our proof")
	}
	if b := <-got; !bytes.Equal(b, pattern(200)) {
		t.Errorf("packet: %x", b)
	}
	p.next("link", 20*time.Second)
	for _, ev := range []string{"echo_small", "echo_big", "big_response"} {
		if e := p.next(ev, 90*time.Second); e["ok"] != true {
			t.Errorf("%s: %v", ev, e)
		}
	}
	if e := p.next("resource_sent", 90*time.Second); e["ok"] != true {
		t.Error("python's resource wasn't confirmed")
	}
	if r := <-resources; shaHex(r) != shaHex(pattern(50_000)) {
		t.Error("python's resource arrived different")
	}
	if e := p.next("compressed_resource_sent", 90*time.Second); e["ok"] != true {
		t.Error("python's compressed resource wasn't confirmed")
	}
	if r := <-resources; string(r) != strings.Repeat("compress me ", 4000) {
		t.Error("python's compressed resource arrived different")
	}
	if e := p.next("whoami", 30*time.Second); e["identity"] == nil {
		t.Error("python's identify didn't reach us")
	}
	_ = pyReady
	for _, want := range []string{"opportunistic hello", "direct hello", "direct with a file"} {
		e := p.next("lxmf_sent", 90*time.Second)
		if e["delivered"] != true || e["text"] != want {
			t.Errorf("python's %q: %v", want, e)
		}
		select {
		case m := <-inbox:
			if string(m.content) != want || !stampValid(stampWorkblock(m.id), m.stamp, 4) {
				t.Errorf("got %q", m.content)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%q never arrived", want)
		}
	}
	p.next("done", 30*time.Second)
}
