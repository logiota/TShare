//go:build unix && e2e && !norns

package main

// Two tshare installs (two homes, two identities) on a loopback UDP pair:
// a message, a file, remote control of a share, and a share that messages its
// link and its alerts — the real binary, end to end.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE2EReticulum(t *testing.T) {
	a, b := newEnv(t), newEnv(t)
	port := func() int {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	pa, pb := port(), port()
	ifA := []string{"--rnsd", "no", "--udp", fmt.Sprintf("127.0.0.1:%d>127.0.0.1:%d", pa, pb)}
	ifB := []string{"--rnsd", "no", "--udp", fmt.Sprintf("127.0.0.1:%d>127.0.0.1:%d", pb, pa)}

	// `tshare rns` makes the identity and says the address
	out := b.ok(append([]string{"rns"}, ifB...)...)
	addrB := strings.Fields(strings.SplitN(out, "Your Reticulum address:", 2)[1])[0]
	if _, err := parseAddr(addrB); err != nil {
		t.Fatalf("tshare rns printed %q", out)
	}
	if fi, err := os.Stat(filepath.Join(b.home, ".tshare", "rns", "identity")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the identity file should be owner-only: %v %v", fi.Mode(), err)
	}

	la := a.start(append([]string{"rns", "listen", "--no-notify", "--name", "Alice", "--control", addrB, "--page"}, ifA...)...)
	addrA := la.waitFor(t, "Listening as ")[:32]
	lb := b.start(append([]string{"rns", "listen", "--no-notify", "--name", "Bob"}, ifB...)...)
	lb.waitFor(t, "Listening as ")

	// a message, through B's own listener (no interface flags needed now)
	if out := b.ok("rns", "send", addrA, "hello from Bob"); !strings.Contains(out, "delivered") {
		t.Errorf("send said %q", out)
	}
	la.waitFor(t, "Bob <"+addrB+">: hello from Bob")

	// a file, as an LXMF attachment over a link
	b.ok("rns", "put", addrA, b.file("notes.txt", strings.Repeat("notes ", 2000)))
	la.waitFor(t, "saved ")
	got, err := os.ReadFile(filepath.Join(a.home, ".tshare", "rns", "inbox", "notes.txt"))
	if err != nil || string(got) != strings.Repeat("notes ", 2000) {
		t.Errorf("the file arrived as %d bytes: %v", len(got), err)
	}

	// remote control from the listed address: ls, then stop
	r := a.share("-l", a.file("report.txt", "report"))
	b.ok("rns", "send", addrA, "ls")
	lb.waitFor(t, r.ID+" report.txt")
	b.ok("rns", "send", addrA, "stop "+r.ID)
	lb.waitFor(t, "stopped "+r.ID)
	eventually(t, "the share to stop", 10*time.Second, func() bool { return !strings.Contains(a.ok("ls"), r.ID) })

	// a share that messages its link (and password) and its alerts to B
	r2 := a.share("-l", "-p", "pw", "--r-send", addrB, "--r-notify", addrB, a.file("y.txt", "y"))
	lb.waitFor(t, r2.URL)
	lb.waitFor(t, "password: pw")
	if code, body := httpGet(r2.URL, "@basic", "pw"); code != 200 || body != "y" {
		t.Fatalf("download: %d %q", code, body)
	}
	lb.waitFor(t, "downloaded: y.txt (1)")

	if !strings.Contains(la.output(), "NomadNet page at ") { // what it serves: TestRNSPage
		t.Errorf("--page: no page announced:\n%s", la.output())
	}
	expect(t, "rns stop", strings.TrimSpace(b.ok("rns", "stop")), "stopped the listener")
	a.ok("rns", "stop")
	for _, p := range []*proc{la, lb} {
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			t.Fatalf("tshare %s didn't exit on rns stop", p.name)
		}
	}
	// what it heard outlives it
	if peers := b.ok("rns", "peers"); !strings.Contains(peers, addrA) || !strings.Contains(peers, "Alice") {
		t.Errorf("rns peers should list A by name:\n%s", peers)
	}
}

// Swapping addresses in person: A puts its address and a code on screen, B —
// who saw them — sends the code, and from then on each knows the other by
// name. Then a share offers the same swap, and whoever takes it gets its link.
func TestE2EReticulumTrust(t *testing.T) {
	a, b := newEnv(t), newEnv(t)
	port := func() int {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	pa, pb := port(), port()
	ifA := []string{"--rnsd", "no", "--udp", fmt.Sprintf("127.0.0.1:%d>127.0.0.1:%d", pa, pb)}
	ifB := []string{"--rnsd", "no", "--udp", fmt.Sprintf("127.0.0.1:%d>127.0.0.1:%d", pb, pa)}
	la := a.start(append([]string{"r", "listen", "--no-notify", "--name", "Alice", "--page", "--page-allow", "trusted"}, ifA...)...)
	addrA := la.waitFor(t, "Listening as ")[:32]
	lb := b.start(append([]string{"r", "listen", "--no-notify", "--name", "Bob"}, ifB...)...)
	addrB := lb.waitFor(t, "Listening as ")[:32]
	codeIn := func(text string) string {
		return digitsOf(strings.SplitN(strings.SplitN(text, "code", 2)[1], "\n", 2)[0])
	}

	// A offers; the card says the address, the code and what it's good for
	offer := a.start("r", "trust", "--no-qr")
	offer.waitFor(t, "good for")
	card := offer.output()
	if !strings.Contains(card, "trust · Reticulum") || !strings.Contains(card, addrA) || !strings.Contains(card, "1 use · 10m") {
		t.Fatalf("the offer's card:\n%s", card)
	}
	code := codeIn(card)
	if len(code) != 6 {
		t.Fatalf("no six-digit code on the card:\n%s", card)
	}
	// someone who didn't see the screen guesses; nothing comes of it
	b.ok("r", "send", addrA, "12345"+string('0'+(code[5]-'0'+1)%10))
	// B saw it: trusts A under a name of B's choosing, and sends the code
	out := b.ok("r", "trust", addrA, code, "--name", "al")
	if !strings.Contains(out, "Trusted from now on: al <"+addrA+">") || !strings.Contains(out, "they trust you back") {
		t.Fatalf("tshare r trust <address> <code> said:\n%s", out)
	}
	offer.waitFor(t, "trusted from now on: bob <"+addrB+">")
	lb.waitFor(t, "Alice trusts this address now")
	select {
	case <-offer.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the offer should end once it's used")
	}
	if out := a.ok("r", "trusted"); !strings.Contains(out, "bob") || !strings.Contains(out, addrB) || strings.Contains(out, "ls/stop") {
		t.Errorf("A's trusted list:\n%s", out)
	}
	if out := b.ok("r", "trusted"); !strings.Contains(out, "al ") || !strings.Contains(out, addrA) {
		t.Errorf("B's trusted list:\n%s", out)
	}

	// a name works wherever an address did, and trusted messages say so
	b.ok("r", "send", "al", "hi by name")
	la.waitFor(t, "✓ bob <"+addrB+">: hi by name")
	r := a.share("-l", "--r-send", "bob", a.file("n.txt", "n"))
	lb.waitFor(t, r.URL)
	// trusted, but not given control: ls is a message like any other
	b.ok("r", "send", "al", "ls")
	la.waitFor(t, "✓ bob <"+addrB+">: ls")
	if strings.Contains(la.output(), "n.txt\n          ") || strings.Contains(lb.output(), r.ID+" n.txt") {
		t.Error("a trusted address without --control must not get remote control")
	}

	// a share that offers the swap: its state carries the address and the code,
	// and whoever takes it gets the link
	r2 := a.share("-l", "--r-trust", "1x", a.file("m.txt", "m"))
	var listed string
	eventually(t, "the share's swap to open", 15*time.Second, func() bool {
		listed = a.ok("ls")
		return strings.Contains(listed, "· code ")
	})
	if !strings.Contains(listed, "lxma://"+addrA+":") {
		t.Errorf("tshare ls should show the address on offer:\n%s", listed)
	}
	b.ok("r", "trust", addrA, codeIn(listed[strings.Index(listed, "lxma://"):]))
	lb.waitFor(t, r2.URL)
	eventually(t, "the used swap to leave tshare ls", 10*time.Second, func() bool { return !strings.Contains(a.ok("ls"), "· code ") })

	// untrust: the name stops meaning anyone
	a.ok("r", "untrust", "bob")
	if _, errs, st := a.run("r", "send", "bob", "anyone?"); st == 0 || !strings.Contains(errs, "trusted name") {
		t.Errorf("sending to an untrusted name: exit %d %s", st, errs)
	}
	if _, errs, st := a.run("-l", "--r-notify", "bob", a.file("o.txt", "o")); st == 0 || !strings.Contains(errs, "--r-notify") {
		t.Errorf("--r-notify with an unknown name: exit %d %s", st, errs)
	}
	b.ok("r", "stop")
	a.ok("r", "stop")
}
