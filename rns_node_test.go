//go:build unix && !norns

package main

// The live stack, two nodes talking: announces and path requests, packet
// proofs, links (with identify, requests and teardown), Resources big enough
// to need more hashmap, LXMF every way it travels, stamps, interface access
// codes, and a lossy medium.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipeNodes joins two nodes with an in-order, in-memory medium that drops
// the given fraction of packets.
func pipeNodes(t *testing.T, a, b *rnsNode, loss float64) (*rnsIface, *rnsIface) {
	t.Helper()
	var ia, ib *rnsIface
	var mu sync.Mutex
	rng := mrand.New(mrand.NewSource(1))
	lose := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rng.Float64() < loss
	}
	link := func(to *rnsNode, toIface **rnsIface) func([]byte) error {
		ch := make(chan []byte, 1024)
		go func() {
			for raw := range ch {
				to.inbound(raw, *toIface)
			}
		}()
		return func(raw []byte) error {
			if !lose() {
				ch <- bytes.Clone(raw)
			}
			return nil
		}
	}
	ia = &rnsIface{name: "pipe a"}
	ib = &rnsIface{name: "pipe b"}
	ia.write = link(b, &ib)
	ib.write = link(a, &ia)
	a.attach(ia)
	b.attach(ib)
	return ia, ib
}

type testPeer struct {
	node *rnsNode
	id   *rnsIdentity
	dest *rnsDest
	got  chan []byte
}

func newPeer(t *testing.T, name string) *testPeer {
	t.Helper()
	p := &testPeer{node: newNode(nil), id: newIdentity(), got: make(chan []byte, 16)}
	p.dest = &rnsDest{name: "tshare.test." + name, identity: p.id, proveAll: true, acceptLinks: true,
		onPacket: func(data []byte, _ *rnsPacket, _ *rnsIface) { p.got <- data }}
	p.node.register(p.dest)
	t.Cleanup(p.node.close)
	return p
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestRNSNodeAnnouncePathAndProof(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0)

	// b never announced: a asks for a path and b answers it
	k, err := a.node.findPath(ctxT(t, 10*time.Second), b.dest.hash)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.identity.pub(), b.id.pub()) {
		t.Fatal("learned the wrong identity")
	}
	if h, _ := a.node.hops(b.dest.hash); h != 1 {
		t.Errorf("a neighbour is %d hops away", h)
	}

	rc, err := a.node.sendSingle(b.dest.hash, []byte("hello b"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-b.got:
		if string(got) != "hello b" {
			t.Fatalf("b got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("b got nothing")
	}
	if !rc.wait(ctxT(t, 5*time.Second)) {
		t.Fatal("no proof of delivery")
	}

	// a packet too big for one packet is refused, not truncated
	if _, err := a.node.sendSingle(b.dest.hash, make([]byte, rnsEncryptedMDU+1)); err == nil {
		t.Error("an oversized packet was sent")
	}
}

func TestRNSNodeLinks(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0)
	b.node.announce(b.dest, nil, false)

	var serverLink *rnsLink
	up := make(chan struct{}, 1)
	b.dest.onLink = func(l *rnsLink) {
		serverLink = l
		l.onPacket = func(data []byte, l *rnsLink) { b.got <- data }
		l.acceptRes = func(*resourceAdv) bool { return true }
		l.onRes = func(data, _ []byte, _ *rnsLink) { b.got <- data }
		up <- struct{}{}
	}
	big := make([]byte, 150_000) // more parts than one hashmap holds
	rand.Read(big)
	b.dest.handle("/echo", nil, func(path string, data any, id []byte, l *rnsLink) any { return data })
	b.dest.handle("/big", nil, func(string, any, []byte, *rnsLink) any { return big })
	b.dest.handle("/who", func(id *rnsIdentity) bool { return id != nil && bytes.Equal(id.hash, a.id.hash) },
		func(string, any, []byte, *rnsLink) any { return "you are a" })

	l, err := a.node.openLink(ctxT(t, 10*time.Second), b.dest.hash)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-up:
	case <-time.After(5 * time.Second):
		t.Fatal("the destination never saw the link come up")
	}
	if !bytes.Equal(l.id, serverLink.id) || l.mdu != rnsLinkMDU {
		t.Fatalf("link ids or MDU differ: %x %x %d", l.id, serverLink.id, l.mdu)
	}

	rc, _ := l.sendPacket([]byte("over the link"))
	if got := <-b.got; string(got) != "over the link" {
		t.Fatalf("got %q", got)
	}
	if !rc.wait(ctxT(t, 5*time.Second)) {
		t.Error("link packet not proven")
	}

	resp, err := l.request(ctxT(t, 10*time.Second), "/echo", []byte("ping"))
	if err != nil || !bytes.Equal(mpBytes(resp), []byte("ping")) {
		t.Fatalf("small request: %v %v", resp, err)
	}
	// a request bigger than a packet goes as a Resource, and so does its echo
	payload := bytes.Repeat([]byte("q"), 3000)
	resp, err = l.request(ctxT(t, 20*time.Second), "/echo", payload)
	if err != nil || !bytes.Equal(mpBytes(resp), payload) {
		t.Fatalf("big request: %v", err)
	}
	resp, err = l.request(ctxT(t, 30*time.Second), "/big", nil)
	if err != nil || !bytes.Equal(mpBytes(resp), big) {
		t.Fatalf("big response: %v (%d bytes)", err, len(mpBytes(resp)))
	}
	// unidentified: refused (no answer); identified: answered
	if _, err := l.request(ctxT(t, 2*time.Second), "/who", nil); err == nil {
		t.Error("an unidentified peer was answered")
	}
	l.identify(a.id)
	time.Sleep(100 * time.Millisecond)
	if resp, err := l.request(ctxT(t, 5*time.Second), "/who", nil); err != nil || resp != "you are a" {
		t.Errorf("identified request: %v %v", resp, err)
	}

	if err := l.sendResource(ctxT(t, 30*time.Second), big); err != nil {
		t.Fatal(err)
	}
	if got := <-b.got; !bytes.Equal(got, big) {
		t.Fatal("the resource arrived different")
	}

	l.teardown()
	select {
	case <-serverLink.down:
		if serverLink.reason != closeInitiator {
			t.Errorf("destination saw reason %d", serverLink.reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the destination didn't see the teardown")
	}
}

// The NomadNet page, as a NomadNet browser fetches it: a link, then a
// request — answered only for an address on --page-allow.
func TestRNSPage(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0)
	s := &rnsSession{cfg: &rnsConfig{name: "Bob's `page`"}, id: b.id, node: b.node}
	if err := s.servePage([]string{hexAddr(a.id.hash)}); err != nil {
		t.Fatal(err)
	}
	l, err := a.node.openLink(ctxT(t, 10*time.Second), destHash("nomadnetwork.node", b.id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.request(ctxT(t, 1500*time.Millisecond), "/page/index.mu", nil); err == nil {
		t.Error("a page with --page-allow answered someone unidentified")
	}
	l.identify(a.id)
	time.Sleep(100 * time.Millisecond)
	resp, err := l.request(ctxT(t, 5*time.Second), "/page/index.mu", nil)
	page := string(mpBytes(resp))
	if err != nil || !strings.HasPrefix(page, ">Bob's 'page'\n") || !strings.Contains(page, "Nothing is shared right now.") {
		t.Errorf("page: %v\n%s", err, page)
	}
}

func TestRNSNodeLossyResource(t *testing.T) {
	t.Parallel()
	a, b := newPeer(t, "a"), newPeer(t, "b")
	pipeNodes(t, a.node, b.node, 0.08)
	got := make(chan []byte, 1)
	b.dest.onLink = func(l *rnsLink) {
		l.acceptRes = func(*resourceAdv) bool { return true }
		l.onRes = func(data, _ []byte, _ *rnsLink) { got <- data }
	}
	data := make([]byte, 40_000) // more parts than one hashmap holds
	rand.Read(data)
	var l *rnsLink
	var err error
	for try := 0; try < 5; try++ { // the link request itself may be lost
		b.node.announce(b.dest, nil, false)
		if l, err = a.node.openLink(ctxT(t, 4*time.Second), b.dest.hash); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	go l.sendResource(ctxT(t, 60*time.Second), data)
	select {
	case d := <-got:
		if !bytes.Equal(d, data) {
			t.Fatal("corrupted")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the resource never completed over a lossy medium")
	}
}

func TestRNSLXMF(t *testing.T) {
	t.Parallel()
	na, nb := newNode(nil), newNode(nil)
	defer na.close()
	defer nb.close()
	pipeNodes(t, na, nb, 0)
	ida, idb := newIdentity(), newIdentity()
	ra := newLXMF(na, ida, "Alice", 0, false, true)
	rb := newLXMF(nb, idb, "Bob", 8, true, true)
	type msg struct {
		m        *lxMessage
		verified bool
		method   string
	}
	inbox := make(chan msg, 8)
	rb.onMessage = func(m *lxMessage, v bool, method string) { inbox <- msg{m, v, method} }
	ra.announce()
	rb.announce()
	time.Sleep(200 * time.Millisecond)
	if na.nameOf(rb.dest.hash) != "Bob" || nb.nameOf(ra.dest.hash) != "Alice" {
		t.Fatalf("names: %q %q", na.nameOf(rb.dest.hash), nb.nameOf(ra.dest.hash))
	}

	cases := []struct {
		name, content, method string
		fields                mpMap
	}{
		{"short", "hi Bob", "opportunistic", nil},
		{"one link packet", string(bytes.Repeat([]byte("m"), 265)), "direct", nil},
		{"a resource", "with a file", "direct, as a resource", mpMap{{int64(lxmfFieldFileAttachments), []any{[]any{"notes.txt", bytes.Repeat([]byte("n"), 5000)}}}}},
	}
	for _, c := range cases {
		method, err := ra.send(ctxT(t, 30*time.Second), rb.dest.hash, "t", c.content, c.fields)
		if err != nil || method != c.method {
			t.Fatalf("%s: sent %q, %v (want %q)", c.name, method, err, c.method)
		}
		select {
		case m := <-inbox:
			if string(m.m.content) != c.content || !m.verified {
				t.Errorf("%s: got %q verified=%v", c.name, m.m.content, m.verified)
			}
			// Bob asked for a stamp of 8: Alice made one
			if !stampValid(stampWorkblock(m.m.id), m.m.stamp, 8) {
				t.Errorf("%s: no valid stamp", c.name)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: never arrived", c.name)
		}
	}

	// Bob enforces stamps: a message without one is dropped, and not proven
	packed, _ := lxmfPack(rb.dest.hash, ida, 1, nil, []byte("no stamp"), nil, 0)
	rc, _ := na.sendSingle(rb.dest.hash, packed[16:])
	select {
	case m := <-inbox:
		t.Errorf("an unstamped message was delivered: %q", m.m.content)
	case <-time.After(time.Second):
	}
	_ = rc
	// and the same message delivered twice shows once
	packed, _ = lxmfPack(ra.dest.hash, idb, 2, nil, []byte("once"), nil, 0)
	inboxA := make(chan string, 4)
	ra.onMessage = func(m *lxMessage, _ bool, _ string) { inboxA <- string(m.content) }
	nb.sendSingle(ra.dest.hash, packed[16:])
	nb.sendSingle(ra.dest.hash, packed[16:])
	<-inboxA
	select {
	case m := <-inboxA:
		t.Errorf("a duplicate was delivered: %q", m)
	case <-time.After(500 * time.Millisecond):
	}
}

// A short-lived node (send, put, alerts) proves nothing it doesn't keep.
func TestRNSOutboundOnlyNodeProvesNothing(t *testing.T) {
	t.Parallel()
	na, nb := newNode(nil), newNode(nil)
	defer na.close()
	defer nb.close()
	pipeNodes(t, na, nb, 0)
	ra := newLXMF(na, newIdentity(), "sender", 0, false, true)
	rb := newLXMF(nb, newIdentity(), "short-lived", 0, false, false)
	rb.announce()
	if _, err := ra.send(ctxT(t, 1500*time.Millisecond), rb.dest.hash, "", "anyone there?", nil); err == nil {
		t.Error("a node that keeps nothing confirmed delivery")
	}
}

func TestRNSUDPAndIFAC(t *testing.T) {
	t.Parallel()
	free := func() int {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	pa, pb := free(), free()
	spec := func(l, f int) (string, string) {
		return fmt.Sprintf("127.0.0.1:%d", l), fmt.Sprintf("127.0.0.1:%d", f)
	}
	// loopback answers in milliseconds: a second is long enough to call silence a no
	run := func(ifacA, ifacB *rnsIFAC, wait time.Duration) bool {
		a, b := newPeer(t, "a"), newPeer(t, "b")
		l, f := spec(pa, pb)
		if _, err := a.node.addUDP(l, f, ifacA); err != nil {
			t.Fatal(err)
		}
		l, f = spec(pb, pa)
		if _, err := b.node.addUDP(l, f, ifacB); err != nil {
			t.Fatal(err)
		}
		_, err := a.node.findPath(ctxT(t, wait), b.dest.hash)
		a.node.close()
		b.node.close()
		return err == nil
	}
	if !run(nil, nil, 5*time.Second) {
		t.Fatal("plain UDP didn't work")
	}
	if !run(newIFAC("net", "pw", 16), newIFAC("net", "pw", 16), 5*time.Second) {
		t.Fatal("UDP with matching access codes didn't work")
	}
	if run(newIFAC("net", "pw", 16), newIFAC("net", "other", 16), time.Second) {
		t.Fatal("different passphrases talked")
	}
	if run(nil, newIFAC("net", "pw", 16), time.Second) {
		t.Fatal("an interface with an access code accepted packets without one")
	}
}

func TestRNSAlerterRations(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	a := newAlerter("00", "share")
	a.send = func(r nodeReq) (string, error) {
		mu.Lock()
		sent = append(sent, r.Text)
		mu.Unlock()
		return "test", nil
	}
	a.add("tshare", "first")
	time.Sleep(100 * time.Millisecond)
	a.add("tshare", "second")
	a.add("tshare — invalid access attempt", "GET /x")
	mu.Lock()
	if len(sent) != 1 || sent[0] != "first" {
		t.Fatalf("the first alert should go at once, alone: %q", sent)
	}
	mu.Unlock()
	a.mu.Lock()
	a.timer.Stop()
	a.timer = nil
	a.mu.Unlock()
	a.flush()
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 || sent[1] != "second\ntshare — invalid access attempt: GET /x" {
		t.Fatalf("later alerts should be gathered into one: %q", sent)
	}
	a.sent = make([]time.Time, alertPerHour)
	for i := range a.sent {
		a.sent[i] = time.Now()
	}
	a.queue = []string{"over the cap"}
	a.flush()
	if len(sent) != 2 {
		t.Error("sent past the hourly cap")
	}
	a.timer.Stop()
}
