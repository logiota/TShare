//go:build unix && !norns

package main

// Trusted mesh addresses, and the swap that makes them (see trust.go for how
// this lines up with passkeys).
//
// `tshare r trust` puts your address on screen as a QR code, with a six-digit
// code beside it. The person in front of you scans it (or types the address)
// and sends the code back as a message, from Sideband, MeshChat, a handheld —
// or `tshare r trust <address> <code>`. The message is encrypted to you, so
// only someone who saw the screen can have sent it, and a Reticulum address is
// the hash of its key: trusting the address is trusting the key. From then on
// that address has a name, its messages are marked ✓, it may read your page,
// and `--r-send`/`--r-notify`/`r send` take the name.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() {
	bareCommands = append(bareCommands, func(c *config) bool {
		if c.RTrust == "" || !c.nothingToShare() {
			return false
		}
		rc, err := loadRNSConfig()
		if err == nil {
			err = rnsOfferTrust(rc, swapOpts{limit: c.RTrust, qr: !c.NoQR})
		}
		if err != nil {
			log.Fatalf("tshare: %v", err)
		}
		return true
	})
}

// ---------------------------------------------------------------------------
// the trusted addresses: ~/.tshare/rns/trusted.json, keyed by address

type trustRec struct {
	Name    string    `json:"name"`
	Public  string    `json:"public,omitempty"`  // the identity's public key, once seen
	Control bool      `json:"control,omitempty"` // may also text ls, stop, extend
	Added   time.Time `json:"added"`
}

func trustedFile() string { return filepath.Join(rnsDir(), "trusted.json") }

func loadTrusted() map[string]trustRec {
	m := map[string]trustRec{}
	if b, err := os.ReadFile(trustedFile()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func updateTrusted(change func(m map[string]trustRec) error) error {
	lock, err := os.OpenFile(trustedFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	m := loadTrusted()
	if err := change(m); err != nil {
		return err
	}
	return writeJSON(trustedFile(), m)
}

// trustAddress records an address as trusted and returns its record. name ""
// keeps the name it has, or makes one from what it announced.
func trustAddress(addr, pub []byte, name, announced string, control bool) (trustRec, error) {
	var rec trustRec
	err := updateTrusted(func(m map[string]trustRec) error {
		key := hexAddr(addr)
		rec = m[key]
		if name = trustName(name); name == "" {
			name = rec.Name
		}
		if name == "" {
			name = trustName(announced)
		}
		if _, err := parseAddr(name); name == "" || err == nil {
			name = "peer-" + key[:6]
		}
		taken := map[string]bool{}
		for a, r := range m {
			if a != key {
				taken[r.Name] = true
			}
		}
		base := name
		for i := 2; taken[name]; i++ {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		rec.Name, rec.Control = name, rec.Control || control
		if len(pub) > 0 {
			rec.Public = hex.EncodeToString(pub)
		}
		if rec.Added.IsZero() {
			rec.Added = time.Now().UTC().Truncate(time.Second)
		}
		m[key] = rec
		return nil
	})
	return rec, err
}

// rnsWho turns what someone typed — an address, or a trusted name — into an
// address.
func rnsWho(who string) (string, error) {
	if b, _, err := parseContact(who); err == nil {
		return hexAddr(b), nil
	}
	name := trustName(who)
	for addr, r := range loadTrusted() {
		if r.Name == name && name != "" {
			return addr, nil
		}
	}
	return "", fmt.Errorf("%q is neither a Reticulum address (32 hex digits) nor a trusted name (tshare r trusted)", who)
}

// lxmaURI is an address with the key behind it, the form LXMF clients trade
// as QR codes: lxma://<address>:<public key>.
func lxmaURI(id *rnsIdentity) string {
	return "lxma://" + hexAddr(destHash(lxmfDeliveryName, id)) + ":" + hex.EncodeToString(id.pub())
}

// parseContact reads an address as typed or as scanned: 32 hex digits, or an
// lxma:// link. A key that comes with it must be the one the address is the
// hash of.
func parseContact(s string) (addr, pub []byte, err error) {
	s = strings.TrimSpace(s)
	rest, isURI := strings.CutPrefix(strings.ToLower(s), "lxma://")
	if !isURI {
		addr, err = parseAddr(s)
		return addr, nil, err
	}
	a, p, _ := strings.Cut(strings.TrimRight(rest, "/"), ":")
	if addr, err = parseAddr(a); err != nil {
		return nil, nil, err
	}
	if p == "" {
		return addr, nil, nil
	}
	pub, err = hex.DecodeString(p)
	if err != nil {
		return nil, nil, errors.New("the key in that lxma:// link isn't hex")
	}
	id, err := identityFromPublic(pub)
	if err != nil || !bytes.Equal(destHash(lxmfDeliveryName, id), addr) {
		return nil, nil, errors.New("the key in that lxma:// link isn't the one its address belongs to")
	}
	return addr, pub, nil
}

// pinTrusted gives a node the keys of trusted addresses it hasn't heard
// announce, so their messages can be checked from the first one.
func pinTrusted(n *rnsNode) {
	for a, r := range loadTrusted() {
		addr, err1 := hex.DecodeString(a)
		pub, err2 := hex.DecodeString(r.Public)
		if err1 != nil || err2 != nil || len(pub) == 0 || n.recall(addr) != nil {
			continue
		}
		id, err := identityFromPublic(pub)
		if err != nil || !bytes.Equal(destHash(lxmfDeliveryName, id), addr) {
			continue
		}
		n.remember(addr, &rnsKnown{identity: id, nameHash: nameHash(lxmfDeliveryName)})
	}
}

// trustedRec is the record of a trusted address, re-read when the file changes.
func (s *rnsSession) trustedRec(addr []byte) (trustRec, bool) {
	s.trustMu.Lock()
	defer s.trustMu.Unlock()
	if time.Since(s.trustAt) > time.Second {
		s.trustAt = time.Now()
		if fi, err := os.Stat(trustedFile()); err != nil {
			s.trust, s.trustMod = nil, time.Time{}
		} else if !fi.ModTime().Equal(s.trustMod) {
			s.trust, s.trustMod = loadTrusted(), fi.ModTime()
		}
	}
	r, ok := s.trust[hexAddr(addr)]
	return r, ok
}

// ---------------------------------------------------------------------------
// the swap

type trustEvent struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// rnsSwap is an open offer: the next address to send the code is trusted.
type rnsSwap struct {
	offer   *trustOffer
	code    string
	name    string
	control bool
	mu      sync.Mutex
	wrong   int
	events  []trustEvent
	closed  string // why it ended, once it has
}

func newSwapCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(900000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64()+100000)
}

func (s *rnsSession) openSwap(limit, name string, control bool) (*rnsSwap, error) {
	l, err := parseTrustLimit(limit)
	if err != nil {
		return nil, err
	}
	sw := &rnsSwap{code: newSwapCode(), name: name, control: control}
	sw.offer = newTrustOffer(l, func(why string) { sw.mu.Lock(); sw.closed = why; sw.mu.Unlock() })
	s.swapMu.Lock()
	if s.swap != nil {
		s.swap.offer.end("a new offer replaced it")
	}
	s.swap = sw
	s.swapMu.Unlock()
	return sw, nil
}

func digitsOf(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// trySwap trusts the sender of the code while an offer stands. Five wrong
// codes close it: six digits are not for guessing at.
func (s *rnsSession) trySwap(m *lxMessage, text string) bool {
	s.swapMu.Lock()
	sw := s.swap
	s.swapMu.Unlock()
	if sw == nil || !sw.offer.open() {
		return false
	}
	text = strings.TrimSpace(text)
	if d := digitsOf(text); d != sw.code {
		if len(d) >= 4 && len(text) <= 16 { // it looks like a try
			sw.mu.Lock()
			sw.wrong++
			tooMany := sw.wrong >= 5
			sw.mu.Unlock()
			if tooMany {
				sw.offer.end("too many wrong codes")
			}
		}
		return false
	}
	if !sw.offer.take() {
		return false
	}
	var pub []byte
	if k := s.node.recall(m.source); k != nil {
		pub = k.identity.pub()
	}
	rec, err := trustAddress(m.source, pub, sw.name, s.node.nameOf(m.source), sw.control)
	if err != nil {
		fmt.Printf("        (couldn't save the trusted address: %v)\n", err)
		return true
	}
	s.trustMu.Lock()
	s.trustAt = time.Time{}
	s.trustMu.Unlock()
	sw.mu.Lock()
	sw.events = append(sw.events, trustEvent{rec.Name, hexAddr(m.source)})
	sw.mu.Unlock()
	fmt.Printf("        → trusted from now on: %s <%s>\n", rec.Name, hexAddr(m.source))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		reply := fmt.Sprintf("✓ %s trusts this address now, as %q.", s.cfg.name, rec.Name)
		if _, err := s.lx.send(ctx, m.source, "", reply, nil); err != nil {
			fmt.Printf("        (the reply wasn't delivered: %v)\n", err)
		}
	}()
	return true
}

func (sw *rnsSwap) state(since int) (events []trustEvent, open bool, why string) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if since < len(sw.events) {
		events = append(events, sw.events[since:]...)
	}
	return events, sw.closed == "", sw.closed
}

// swapRows is the card an offer prints, the same rows a passkey's has.
func swapRows(addr, code, limit string) [][2]string {
	return [][2]string{
		{"address", addr},
		{"code", code[:3] + " " + code[3:]},
		{"", "↑ show this in person: they scan it (or type the address) and send the code"},
		{"", "  as a message. Whoever does is trusted from then on."},
		{"", "  From tshare:  tshare r trust " + addr + " " + code},
		{"good for", limit},
	}
}

// swapOpts is an offer to make: what it's good for, and who wants to know.
type swapOpts struct {
	limit, name string
	control     bool
	qr, quiet   bool                                                     // print the QR code; print nothing
	opened      func(addr, code, lxma string)                            // the offer stands
	trusted     func(ev trustEvent, send func(title, text string) error) // an address took it
	closed      func()                                                   // and it is over
	stop        <-chan struct{}                                          // withdraw it
}

// rnsOfferTrust makes the offer and waits it out: through the listener when
// one runs, else on a node of its own.
func rnsOfferTrust(c *rnsConfig, o swapOpts) error {
	l, err := parseTrustLimit(o.limit)
	if err != nil {
		return err
	}
	say := func(format string, a ...any) {
		if !o.quiet {
			fmt.Printf(format, a...)
		}
	}
	opened := func(addr, code, lxma string) {
		if !o.quiet {
			trustCard(os.Stdout, "Reticulum", swapRows(addr, code, l.String()), lxma, o.qr)
		}
		if o.opened != nil {
			o.opened(addr, code, lxma)
		}
	}
	if o.closed != nil {
		defer o.closed()
	}
	tell := func(evs []trustEvent, send func(to, title, text string) error) {
		for _, ev := range evs {
			say("  ✓ trusted from now on: %s <%s>\n", ev.Name, ev.Address)
			if o.trusted != nil {
				ev := ev
				go o.trusted(ev, func(title, text string) error { return send(ev.Address, title, text) })
			}
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	if resp, err := askNode(nodeReq{Op: "trust-open", Limit: o.limit, Name: o.name, Control: o.control}, 5*time.Second); err == nil {
		if !resp.OK {
			return errors.New(resp.Error)
		}
		opened(resp.Address, resp.Code, resp.Lxma)
		send := func(to, title, text string) error {
			_, err := rnsSend(nodeReq{To: to, Title: title, Text: text, Wait: 300})
			return err
		}
		for seen := 0; ; {
			select {
			case <-sig:
				askNode(nodeReq{Op: "trust-close"}, 5*time.Second)
				return nil
			case <-o.stop:
				askNode(nodeReq{Op: "trust-close"}, 5*time.Second)
				return nil
			case <-time.After(500 * time.Millisecond):
			}
			st, err := askNode(nodeReq{Op: "trust-poll", Since: seen}, 5*time.Second)
			if err != nil {
				return errors.New("the listener went away")
			}
			tell(st.Events, send)
			seen += len(st.Events)
			if !st.Open {
				say("  the offer is closed: %s\n", st.Why)
				return nil
			}
		}
	}
	s, err := openSession(c, true)
	if err != nil {
		return err
	}
	defer s.close()
	ctl := &rnsControl{s: s, allowed: map[string]bool{}, last: map[string]time.Time{}}
	s.lx.onMessage = func(m *lxMessage, verified bool, method string) { s.received(m, verified, method, ctl) }
	sw, err := s.openSwap(o.limit, o.name, o.control)
	if err != nil {
		return err
	}
	s.lx.announce()
	opened(s.address(), sw.code, lxmaURI(s.id))
	send := func(to, title, text string) error {
		addr, err := parseAddr(to)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, err = s.lx.send(ctx, addr, title, text, nil)
		return err
	}
	for seen := 0; ; {
		select {
		case <-sig:
			return nil
		case <-o.stop:
			return nil
		case <-time.After(300 * time.Millisecond):
		}
		evs, open, why := sw.state(seen)
		tell(evs, send)
		seen += len(evs)
		if !open {
			say("  the offer is closed: %s\n", why)
			time.Sleep(3 * time.Second) // let the reply to the last one leave
			return nil
		}
	}
}

// ---------------------------------------------------------------------------
// tshare r trust | trusted | untrust

func rnsTrustCmd(c *rnsConfig, fs *flag.FlagSet, pos []string, name string, control, qr bool) error {
	if len(pos) > 0 {
		if addr, pub, err := parseContact(pos[0]); err == nil {
			return rnsTrustThem(c, addr, pub, pos[1:], name, control)
		}
	}
	limit := strings.Join(pos, ",")
	if limit == "" {
		limit = trustDefault
	}
	return rnsOfferTrust(c, swapOpts{limit: limit, name: name, control: control, qr: qr})
}

// rnsTrustThem trusts an address you were shown, and — given the code on
// their screen — sends it, so they trust yours.
func rnsTrustThem(c *rnsConfig, addr, pub []byte, rest []string, name string, control bool) error {
	code := digitsOf(strings.Join(rest, ""))
	if len(rest) > 0 && len(code) != 6 {
		return errors.New("usage: tshare r trust <address> [the six-digit code on their screen]")
	}
	announced := ""
	n := newNode(nil)
	loadKnown(n)
	if k := n.recall(addr); k != nil {
		announced = n.nameOf(addr)
		if pub == nil {
			pub = k.identity.pub()
		}
	}
	n.close()
	rec, err := trustAddress(addr, pub, name, announced, control)
	if err != nil {
		return err
	}
	fmt.Printf("Trusted from now on: %s <%s>\n", rec.Name, hexAddr(addr))
	if code == "" {
		fmt.Println("To be trusted back, send the code on their screen: tshare r trust <address> <code>")
		return nil
	}
	method, err := rnsSend(nodeReq{To: hexAddr(addr), Text: code, Wait: 120})
	if err != nil {
		return fmt.Errorf("the code wasn't delivered, so they don't trust you yet: %v", err)
	}
	fmt.Printf("Sent them the code (%s): they trust you back.\n", method)
	return nil
}

func rnsTrustedList() {
	m := loadTrusted()
	if len(m) == 0 {
		fmt.Println("No address is trusted yet. Swap in person: tshare r trust")
		return
	}
	addrs := make([]string, 0, len(m))
	for a := range m {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return m[addrs[i]].Added.Before(m[addrs[j]].Added) })
	fmt.Printf("%-20s %-34s %-12s %s\n", "NAME", "ADDRESS", "TRUSTED", "MAY")
	for _, a := range addrs {
		r := m[a]
		may := "message, read your page"
		if r.Control {
			may += ", ls/stop/extend"
		}
		fmt.Printf("%-20s %-34s %-12s %s\n", r.Name, a, r.Added.Local().Format("Jan 2 15:04"), may)
	}
}

func rnsUntrust(who string) error {
	gone := ""
	err := updateTrusted(func(m map[string]trustRec) error {
		name := trustName(who)
		addr, _, _ := parseContact(who)
		for a, r := range m {
			if r.Name == name || a == hexAddr(addr) {
				gone = r.Name
				delete(m, a)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if gone == "" {
		return fmt.Errorf("no trusted address is called %s (tshare r trusted)", who)
	}
	fmt.Printf("%s is no longer trusted. A listener that is running stops trusting it within a second.\n", gone)
	return nil
}
