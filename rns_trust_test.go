//go:build unix && !norns

package main

import (
	"strings"
	"testing"
	"time"
)

// An offer stands, a stranger tries, the person who saw the code sends it:
// only that one is trusted, by name, from then on.
func TestRNSTrustSwap(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	na, nb, nc := newNode(nil), newNode(nil), newNode(nil)
	for _, n := range []*rnsNode{na, nb, nc} {
		t.Cleanup(n.close)
	}
	pipeNodes(t, na, nb, 0)
	pipeNodes(t, na, nc, 0)
	ida, idb, idc := newIdentity(), newIdentity(), newIdentity()
	sa := &rnsSession{cfg: &rnsConfig{name: "Alice", noNotify: true}, id: ida, node: na}
	sa.lx = newLXMF(na, ida, "Alice", 0, false, true)
	ctl := &rnsControl{s: sa, allowed: map[string]bool{}, last: map[string]time.Time{}}
	sa.lx.onMessage = func(m *lxMessage, v bool, method string) { sa.received(m, v, method, ctl) }
	rb, rc := newLXMF(nb, idb, "Bob", 0, false, true), newLXMF(nc, idc, "Mallory", 0, false, true)
	replies := make(chan string, 4)
	rb.onMessage = func(m *lxMessage, _ bool, _ string) { replies <- string(m.content) }
	sa.lx.announce()
	rb.announce()
	rc.announce()
	time.Sleep(200 * time.Millisecond)
	addrA, addrB, addrC := sa.lx.dest.hash, rb.dest.hash, rc.dest.hash
	send := func(r *lxmfRouter, text string) {
		t.Helper()
		if _, err := r.send(ctxT(t, 20*time.Second), addrA, "", text, nil); err != nil {
			t.Fatalf("send %q: %v", text, err)
		}
	}
	// a message is confirmed to its sender as it arrives, a moment before it
	// has been acted on: give a yes time to happen, and a no time not to
	trusted := func(addr []byte) (trustRec, bool) {
		r, ok := loadTrusted()[hexAddr(addr)]
		return r, ok
	}
	settle := func(cond func() bool) bool {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if cond() {
				return true
			}
		}
		return false
	}
	isTrusted := func(addr []byte) bool { return settle(func() bool { _, ok := trusted(addr); return ok }) }
	notTrusted := func(addr []byte) bool {
		time.Sleep(300 * time.Millisecond)
		_, ok := trusted(addr)
		return !ok
	}

	sw, err := sa.openSwap("1x", "", false)
	if err != nil || len(sw.code) != 6 {
		t.Fatalf("openSwap: %v %q", err, sw.code)
	}
	send(rc, "hello, who is this?") // not a try at the code
	send(rc, "000000"[:5]+string('0'+(sw.code[5]-'0'+1)%10))
	if !notTrusted(addrC) || !sw.offer.open() {
		t.Fatal("a wrong code must not be trusted, and one try doesn't close the offer")
	}
	send(rb, sw.code[:3]+" "+sw.code[3:]) // as the card prints it
	if !isTrusted(addrB) {
		t.Fatal("Bob sent the code and should be trusted")
	}
	if rec, _ := trusted(addrB); rec.Name != "bob" || rec.Public == "" || rec.Control {
		t.Fatalf("Bob should be trusted by the name he announced, without control: %+v", rec)
	}
	if evs, open, why := sw.state(0); len(evs) != 1 || evs[0].Name != "bob" || open || why != "it has been used" {
		t.Errorf("the offer after its one use: %+v open=%v %q", evs, open, why)
	}
	select {
	case r := <-replies:
		if !strings.Contains(r, "Alice trusts this address now") {
			t.Errorf("reply %q", r)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Bob never heard he was trusted")
	}
	send(rc, sw.code) // too late, and never shown to Mallory anyway
	if !notTrusted(addrC) {
		t.Fatal("a used offer must not trust anyone else")
	}
	if r, ok := sa.trustedRec(addrB); !ok || r.Name != "bob" {
		t.Error("the listener should know Bob as trusted at once")
	}

	// six digits are not for guessing: five wrong codes close an offer
	sw, _ = sa.openSwap("5x,10m", "", false)
	for i := 0; i < 5; i++ {
		send(rc, "1111"+string('0'+byte(i))+string('0'+(sw.code[5]-'0'+1)%10))
	}
	if !settle(func() bool { _, open, _ := sw.state(0); return !open }) {
		t.Fatal("five wrong codes should close the offer")
	}
	if _, _, why := sw.state(0); why != "too many wrong codes" {
		t.Errorf("closed because %q", why)
	}
	send(rc, sw.code)
	if !notTrusted(addrC) {
		t.Fatal("a closed offer must not trust")
	}

	// names: who a flag or a command means
	if a, err := rnsWho("Bob"); err != nil || a != hexAddr(addrB) {
		t.Errorf("rnsWho(Bob) = %q, %v", a, err)
	}
	if a, err := rnsWho(hexAddr(addrC)); err != nil || a != hexAddr(addrC) {
		t.Errorf("an address is an address: %q %v", a, err)
	}
	if _, err := rnsWho("mallory"); err == nil {
		t.Error("an untrusted name should not resolve")
	}
	// a second Bob is bob-2; a name can't pass for an address
	if r, _ := trustAddress(addrC, nil, "bob", "", true); r.Name != "bob-2" || !r.Control {
		t.Errorf("second bob: %+v", r)
	}
	if r, _ := trustAddress(addrA, nil, hexAddr(addrB), "", false); r.Name != "peer-"+hexAddr(addrA)[:6] {
		t.Errorf("a name that is an address: %+v", r)
	}

	// the QR code's link: the address and the key it is the hash of
	uri := lxmaURI(idb)
	if a, pub, err := parseContact(uri); err != nil || hexAddr(a) != hexAddr(addrB) || len(pub) != 64 {
		t.Errorf("parseContact(%q) = %x %d %v", uri, a, len(pub), err)
	}
	if _, _, err := parseContact("lxma://" + hexAddr(addrB) + ":" + strings.TrimPrefix(lxmaURI(idc), "lxma://"+hexAddr(addrC)+":")); err == nil {
		t.Error("a key that isn't the address's should be refused")
	}
	if a, pub, err := parseContact("<" + hexAddr(addrB) + ">"); err != nil || pub != nil || hexAddr(a) != hexAddr(addrB) {
		t.Errorf("a bare address: %x %v %v", a, pub, err)
	}
	// a trusted key is known to a node that never heard it announce
	fresh := newNode(nil)
	defer fresh.close()
	pinTrusted(fresh)
	if k := fresh.recall(addrB); k == nil || hexAddr(destHash(lxmfDeliveryName, k.identity)) != hexAddr(addrB) {
		t.Error("pinTrusted should give a new node Bob's key")
	}
	if err := rnsUntrust("bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok := trusted(addrB); ok {
		t.Error("untrust should forget Bob")
	}
	if rnsUntrust("bob") == nil {
		t.Error("untrusting nobody should say so")
	}
}
