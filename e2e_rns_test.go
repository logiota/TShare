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
	r2 := a.share("-l", "-p", "pw", "--rns-to", addrB, "--notify-rns", addrB, a.file("y.txt", "y"))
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
