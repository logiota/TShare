//go:build unix && !norns

package main

// tshare on Reticulum: an address of your own, text messages (LXMF, which
// Sideband, NomadNet, MeshChat and LXMF firmware on handhelds speak), a
// share's alerts and its link sent as messages, remote control of your shares
// from addresses you list, a NomadNet page, and small files. Left out with
// -tags norns. The protocol is in rns_node.go; this file is the part that
// reads as tshare.
//
// One machine runs at most one node: `tshare rns listen`. Everything else that
// wants the mesh (send, put, a share's --r-notify) asks it over a private
// socket, and only when it isn't running starts a short-lived node of its own.

import (
	"bufio"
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
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() {
	register(cmdRNS, "rns", "r")
	rnsCheck = checkRNSFlags
	shareStarted = append(shareStarted, rnsShareStarted)
}

func rnsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = os.TempDir()
	}
	d := filepath.Join(home, ".tshare", "rns")
	os.MkdirAll(d, 0o700)
	return d
}

func rnsSocket() string { return filepath.Join(rnsDir(), "node.sock") }

// ---------------------------------------------------------------------------
// configuration: ~/.tshare/rns/config ("key = value" lines), then flags

type rnsConfig struct {
	udp, tcp      []string
	rnsd          string // "auto", "yes" or "no": connect to a local rnsd's shared instance
	netName, pass string
	ifacSize      int
	name          string
	stampCost     int
	enforce       bool
	control       []string
	announceEvery time.Duration
	page          bool
	pageAllow     []string
	inbox         string
	verbose       bool
	noNotify      bool
}

type listFlag struct{ v *[]string }

func (l listFlag) String() string { return "" }
func (l listFlag) Set(s string) error {
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l.v = append(*l.v, p)
		}
	}
	return nil
}

func defaultRNSConfig() *rnsConfig {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	return &rnsConfig{rnsd: "auto", name: "tshare on " + host, announceEvery: 30 * time.Minute,
		inbox: filepath.Join(rnsDir(), "inbox")}
}

func loadRNSConfig() (*rnsConfig, error) {
	c := defaultRNSConfig()
	b, err := os.ReadFile(filepath.Join(rnsDir(), "config"))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	for n, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("~/.tshare/rns/config line %d: expected key = value", n+1)
		}
		if err := c.set(strings.TrimSpace(k), strings.TrimSpace(v)); err != nil {
			return nil, fmt.Errorf("~/.tshare/rns/config line %d: %v", n+1, err)
		}
	}
	return c, nil
}

func (c *rnsConfig) set(k, v string) error {
	var err error
	switch strings.ReplaceAll(k, "-", "_") {
	case "udp":
		c.udp = append(c.udp, v)
	case "tcp":
		c.tcp = append(c.tcp, v)
	case "rnsd":
		c.rnsd = v
	case "network_name":
		c.netName = v
	case "passphrase":
		c.pass = v
	case "ifac_size":
		c.ifacSize, err = strconv.Atoi(v)
	case "name":
		c.name = v
	case "stamp_cost":
		c.stampCost, err = strconv.Atoi(v)
	case "enforce_stamps":
		c.enforce, err = strconv.ParseBool(v)
	case "control":
		listFlag{&c.control}.Set(v)
	case "announce_every":
		c.announceEvery, err = time.ParseDuration(v)
	case "page":
		c.page, err = strconv.ParseBool(v)
	case "page_allow":
		listFlag{&c.pageAllow}.Set(v)
	case "inbox":
		c.inbox = expandHome(v)
	default:
		return fmt.Errorf("unknown setting %q", k)
	}
	return err
}

// flags adds the settings every `tshare rns` command takes.
func (c *rnsConfig) flags(fs *flag.FlagSet) {
	fs.Var(listFlag{&c.udp}, "udp", "")
	fs.Var(listFlag{&c.tcp}, "tcp", "")
	fs.StringVar(&c.rnsd, "rnsd", c.rnsd, "")
	fs.StringVar(&c.netName, "network-name", c.netName, "")
	fs.StringVar(&c.pass, "passphrase", c.pass, "")
	fs.StringVar(&c.name, "name", c.name, "")
	fs.IntVar(&c.stampCost, "stamp-cost", c.stampCost, "")
	fs.BoolVar(&c.enforce, "enforce-stamps", c.enforce, "")
	fs.BoolVar(&c.verbose, "v", c.verbose, "")
	fs.BoolVar(&c.noNotify, "no-notify", c.noNotify, "")
}

const rnsUsage = `tshare r — text, alerts and small files over Reticulum   (tshare rns is the same)

  tshare r                          your address (made on first use), and announce it
  tshare r listen [-b]              receive messages: printed, notified, files to the inbox
      --control <who,...>           these may text: ls, stop <id>, extend <id> [dur]
      --page                        serve your shares as a NomadNet page (anyone on the mesh
                                    who browses to you sees the links: add --page-allow)
      --page-allow <who,...>        only these may read the page; "trusted" is everyone you trust
      --inbox <dir>                 where received files go (default ~/.tshare/rns/inbox)
  tshare r send <who> <text…>       send a message (--title t, --wait 60s)
  tshare r put <who> <file>         send a file (up to 1 MB) as an LXMF attachment
  tshare r peers                    addresses heard, with their names
  tshare r stop                     stop the listener

Trust, swapped in person (<who> is an address, an lxma:// link, or a trusted name):
  tshare r trust [limit]            show your address as a QR code, and a six-digit code;
                                    whoever sends you that code is trusted from then on.
                                    limit: uses and/or time, like 1x, 10m, "1d,5x" (default 1x,10m)
      --name n                      what to call them (default: the name they announce)
      --control                     …and let them text ls, stop, extend
      --no-qr                       don't draw the QR code
  tshare r trust <who> <code>       the other side: trust them, and send the code you saw
  tshare r trust <who>              trust an address you already know (scanned, or read out)
  tshare r trusted                  who you trust
  tshare r untrust <name|address>   stop trusting them

Where it connects (flags, or the same keys in ~/.tshare/rns/config):
  --rnsd auto|yes|no                a local rnsd's shared instance (default: auto, used when
                                    nothing else is set and rnsd is running)
  --udp 4242 | host:port | listen:port>send:port   UDP; a bare port broadcasts on the LAN
  --tcp host:port                   a Reticulum node's TCP interface
  --network-name n --passphrase p   interface access codes for --udp and --tcp
  --name "…"                        the name others see (default: tshare on <host>)
  --stamp-cost n --enforce-stamps   ask senders for proof of work; refuse messages without it

On a share:  tshare --r-notify <who> …    alerts as messages
             tshare --r-send <who> …      message the link (and password)
             tshare --r-trust [limit] …   offer the swap; whoever takes it gets the link
`

// ---------------------------------------------------------------------------
// the identity, and destinations heard

func loadIdentity() (*rnsIdentity, error) {
	p := filepath.Join(rnsDir(), "identity")
	b, err := os.ReadFile(p)
	if err == nil {
		return identityFromPrivate(b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	id := newIdentity()
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) { // another tshare made it first
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			return identityFromPrivate(b)
		}
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(id.private()); err != nil {
		return nil, err
	}
	return id, nil
}

type knownRec struct {
	Public  string    `json:"public"`
	AppData string    `json:"app_data,omitempty"`
	Ratchet string    `json:"ratchet,omitempty"`
	Name    string    `json:"name_hash"`
	Heard   time.Time `json:"heard"`
}

const knownMax = 2000

func knownFile() string { return filepath.Join(rnsDir(), "known.json") }

func loadKnown(n *rnsNode) {
	b, err := os.ReadFile(knownFile())
	if err != nil {
		return
	}
	var m map[string]knownRec
	if json.Unmarshal(b, &m) != nil {
		return
	}
	for h, r := range m {
		dest, err1 := hex.DecodeString(h)
		pub, err2 := hex.DecodeString(r.Public)
		if err1 != nil || err2 != nil || len(dest) != rnsHashLen {
			continue
		}
		id, err := identityFromPublic(pub)
		if err != nil {
			continue
		}
		app, _ := hex.DecodeString(r.AppData)
		rat, _ := hex.DecodeString(r.Ratchet)
		nh, _ := hex.DecodeString(r.Name)
		if !bytes.Equal(truncHash(nh, id.hash), dest) {
			continue // not what that key would announce
		}
		k := &rnsKnown{identity: id, appData: app, nameHash: nh, heard: r.Heard}
		if len(rat) == 32 {
			k.ratchet = rat
		}
		n.remember(dest, k)
	}
}

func saveKnown(n *rnsNode) {
	n.mu.Lock()
	type kv struct {
		h string
		r knownRec
	}
	all := make([]kv, 0, len(n.known))
	for d, k := range n.known {
		all = append(all, kv{hex.EncodeToString([]byte(d)), knownRec{Public: hex.EncodeToString(k.identity.pub()),
			AppData: hex.EncodeToString(k.appData), Ratchet: hex.EncodeToString(k.ratchet), Name: hex.EncodeToString(k.nameHash), Heard: k.heard}})
	}
	n.mu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].r.Heard.After(all[j].r.Heard) })
	m := map[string]knownRec{}
	for i, e := range all {
		if i >= knownMax {
			break
		}
		m[e.h] = e.r
	}
	b, _ := json.MarshalIndent(m, "", " ")
	tmp := knownFile() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, knownFile())
	}
}

// ---------------------------------------------------------------------------
// a session: the identity, a node on the configured interfaces, LXMF

type rnsSession struct {
	cfg  *rnsConfig
	id   *rnsIdentity
	node *rnsNode
	lx   *lxmfRouter
	page *rnsDest

	// the trusted addresses (re-read when the file changes),
	// and the offer to trust the next one that sends the code
	trustMu  sync.Mutex
	trust    map[string]trustRec
	trustAt  time.Time
	trustMod time.Time
	swapMu   sync.Mutex
	swap     *rnsSwap
}

func openSession(c *rnsConfig, inbound bool) (*rnsSession, error) {
	id, err := loadIdentity()
	if err != nil {
		return nil, fmt.Errorf("identity: %v", err)
	}
	logf := func(string, ...any) {}
	if c.verbose {
		logf = log.Printf
	}
	n := newNode(logf)
	ifac := newIFAC(c.netName, c.pass, c.ifacSize)
	fail := func(err error) (*rnsSession, error) { n.close(); return nil, err }
	for _, u := range c.udp {
		l, f, err := parseUDPSpec(u)
		if err != nil {
			return fail(err)
		}
		if _, err := n.addUDP(l, f, ifac); err != nil {
			return fail(err)
		}
	}
	for _, t := range c.tcp {
		if _, err := n.addTCP(t, ifac); err != nil {
			return fail(fmt.Errorf("tcp %s: %v", t, err))
		}
	}
	nothingElse := len(c.udp) == 0 && len(c.tcp) == 0
	switch c.rnsd {
	case "yes":
		if _, err := n.addShared(); err != nil {
			return fail(fmt.Errorf("no rnsd shared instance to connect to: %v", err))
		}
	case "auto":
		if nothingElse {
			if _, err := n.addShared(); err != nil {
				if os.Getenv("TSHARE_RNS_NO_DEFAULTS") != "" {
					return fail(errors.New("no interface given (tests must name one)"))
				}
				l, f, _ := parseUDPSpec("4242")
				if _, err := n.addUDP(l, f, ifac); err != nil {
					return fail(fmt.Errorf("no rnsd running, and UDP 4242: %v", err))
				}
			}
		}
	case "no":
		if nothingElse {
			return fail(errors.New("no interface: give --udp or --tcp, or use rnsd"))
		}
	default:
		return fail(fmt.Errorf("--rnsd %q: auto, yes or no", c.rnsd))
	}
	loadKnown(n)
	pinTrusted(n)
	s := &rnsSession{cfg: c, id: id, node: n}
	s.lx = newLXMF(n, id, c.name, c.stampCost, c.enforce, inbound)
	return s, nil
}

func (s *rnsSession) close() {
	saveKnown(s.node)
	s.node.close()
}

func (s *rnsSession) address() string { return hexAddr(s.lx.dest.hash) }

// ---------------------------------------------------------------------------
// LXMF delivery

type lxmfRouter struct {
	node      *rnsNode
	id        *rnsIdentity
	dest      *rnsDest
	stampCost int
	enforce   bool
	seen      *hashSeen
	mu        sync.Mutex
	onMessage func(m *lxMessage, verified bool, method string)
}

// lxmfIncomingMax is the most a message (attachments included) may be.
const lxmfIncomingMax = resourceMax

func newLXMF(n *rnsNode, id *rnsIdentity, name string, stampCost int, enforce, inbound bool) *lxmfRouter {
	r := &lxmfRouter{node: n, id: id, stampCost: stampCost, enforce: enforce, seen: newHashSeen(10000)}
	d := &rnsDest{name: lxmfDeliveryName, identity: id, appData: func() []byte { return lxmfAppData(name, stampCost) }}
	if inbound { // a node that will show what arrives; a short-lived one proves nothing it drops
		d.proveAll, d.acceptLinks = true, true
		d.onPacket = func(data []byte, p *rnsPacket, _ *rnsIface) { r.deliver(concat(p.dest, data), "opportunistic") }
		d.onLink = func(l *rnsLink) {
			l.onPacket = func(data []byte, _ *rnsLink) { r.deliver(data, "direct") }
			l.acceptRes = func(a *resourceAdv) bool { return a.d <= lxmfIncomingMax }
			l.onRes = func(data, _ []byte, _ *rnsLink) { r.deliver(data, "direct") }
		}
	}
	n.register(d)
	r.dest = d
	return r
}

func (r *lxmfRouter) deliver(b []byte, method string) {
	m, err := lxmfUnpack(b)
	if err != nil || !bytes.Equal(m.dest, r.dest.hash) {
		return
	}
	if r.seen.has(m.id) {
		return
	}
	r.seen.add(m.id)
	k := r.node.recall(m.source)
	verified := k != nil && m.verify(k.identity)
	if r.stampCost > 0 && !(m.stamp != nil && stampValid(stampWorkblock(m.id), m.stamp, r.stampCost)) && r.enforce {
		r.node.logf("rns: dropped a message from %s without a valid stamp", hexAddr(m.source))
		return
	}
	r.mu.Lock()
	cb := r.onMessage
	r.mu.Unlock()
	if cb != nil {
		cb(m, verified, method)
	}
}

func (r *lxmfRouter) announce() { r.node.announce(r.dest, nil, false) }

// send delivers a message: in one encrypted packet when it fits (tried three
// times), else over a link, as a Resource when it's bigger than a packet.
func (r *lxmfRouter) send(ctx context.Context, to []byte, title, content string, fields mpMap) (string, error) {
	k, err := r.node.findPath(ctx, to)
	if err != nil {
		return "", err
	}
	_, cost := lxmfParseAppData(k.appData)
	if cost > 0 && !bytes.Equal(k.nameHash, nameHash(lxmfDeliveryName)) {
		cost = 0
	}
	packed, _ := lxmfPack(to, r.id, float64(time.Now().UnixNano())/1e9, []byte(title), []byte(content), fields, min(cost, 32))
	hops, _ := r.node.hops(to)
	if len(packed)-rnsHashLen <= rnsEncryptedMDU {
		for try := 0; try < 3 && ctx.Err() == nil; try++ {
			rc, err := r.node.sendSingle(to, packed[rnsHashLen:])
			if err != nil {
				return "", err
			}
			wait, cancel := context.WithTimeout(ctx, 8*time.Second+6*time.Second*time.Duration(max(hops, 1)))
			ok := rc.wait(wait)
			cancel()
			if ok {
				return "opportunistic", nil
			}
		}
	}
	if ctx.Err() != nil {
		return "", errors.New("not delivered in time")
	}
	l, err := r.node.openLink(ctx, to)
	if err != nil {
		return "", err
	}
	defer l.teardown()
	if len(packed) <= l.mdu {
		rc, err := l.sendPacket(packed)
		if err != nil {
			return "", err
		}
		if !rc.wait(ctx) {
			return "", errors.New("sent over a link, but not confirmed in time")
		}
		return "direct", nil
	}
	if err := l.sendResource(ctx, packed); err != nil {
		return "", err
	}
	return "direct, as a resource", nil
}

// nameOf is what a destination announced as its name, if anything.
func (n *rnsNode) nameOf(dest []byte) string {
	k := n.recall(dest)
	if k == nil {
		return ""
	}
	if bytes.Equal(k.nameHash, nameHash("nomadnetwork.node")) {
		return cleanText(string(k.appData), 64)
	}
	name, _ := lxmfParseAppData(k.appData)
	return name
}

// ---------------------------------------------------------------------------
// talking to the node on this machine

type nodeReq struct {
	Op    string   `json:"op"`
	To    string   `json:"to,omitempty"`
	Title string   `json:"title,omitempty"`
	Text  string   `json:"text,omitempty"`
	Files []string `json:"files,omitempty"`
	Wait  float64  `json:"wait,omitempty"`
	// trust-open, trust-poll
	Limit   string `json:"limit,omitempty"`
	Name    string `json:"name,omitempty"`
	Control bool   `json:"control,omitempty"`
	Since   int    `json:"since,omitempty"`
}

type nodeResp struct {
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
	Method     string   `json:"method,omitempty"`
	Address    string   `json:"address,omitempty"`
	Name       string   `json:"name,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
	// trust-open, trust-poll
	Code   string       `json:"code,omitempty"`
	Lxma   string       `json:"lxma,omitempty"`
	Events []trustEvent `json:"events,omitempty"`
	Open   bool         `json:"open,omitempty"`
	Why    string       `json:"why,omitempty"`
}

func askNode(req nodeReq, timeout time.Duration) (*nodeResp, error) {
	c, err := net.DialTimeout("unix", rnsSocket(), time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp nodeResp
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// serveSocket answers other tshare processes on this machine. The socket is
// in a directory only its owner can enter.
func (s *rnsSession) serveSocket(quit func()) (func(), error) {
	p := rnsSocket()
	if _, err := askNode(nodeReq{Op: "status"}, time.Second); err == nil {
		return nil, errors.New("a tshare rns listener is already running (tshare rns stop)")
	}
	os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	os.Chmod(p, 0o600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				var req nodeReq
				if json.NewDecoder(bufio.NewReader(c)).Decode(&req) != nil {
					return
				}
				c.SetReadDeadline(time.Time{})
				resp := s.handle(req, quit)
				json.NewEncoder(c).Encode(resp)
			}()
		}
	}()
	return func() { ln.Close(); os.Remove(p) }, nil
}

func (s *rnsSession) handle(req nodeReq, quit func()) nodeResp {
	switch req.Op {
	case "status":
		var names []string
		for _, i := range s.node.interfaces() {
			names = append(names, i.name)
		}
		return nodeResp{OK: true, Address: s.address(), Name: s.cfg.name, Interfaces: names}
	case "announce":
		s.lx.announce()
		return nodeResp{OK: true, Address: s.address()}
	case "send":
		method, err := s.sendMessage(req)
		if err != nil {
			return nodeResp{Error: err.Error()}
		}
		return nodeResp{OK: true, Method: method}
	case "quit":
		go quit()
		return nodeResp{OK: true}
	case "trust-open":
		sw, err := s.openSwap(req.Limit, req.Name, req.Control)
		if err != nil {
			return nodeResp{Error: err.Error()}
		}
		s.lx.announce()
		fmt.Printf("        offering trust to whoever sends the code (%s)\n", sw.offer.limit)
		return nodeResp{OK: true, Code: sw.code, Address: s.address(), Lxma: lxmaURI(s.id)}
	case "trust-poll", "trust-close":
		s.swapMu.Lock()
		sw := s.swap
		s.swapMu.Unlock()
		if sw == nil {
			return nodeResp{OK: true, Why: "no offer is open"}
		}
		if req.Op == "trust-close" {
			sw.offer.end("it was withdrawn")
		}
		evs, open, why := sw.state(req.Since)
		return nodeResp{OK: true, Events: evs, Open: open, Why: why}
	}
	return nodeResp{Error: "unknown request " + req.Op}
}

func (s *rnsSession) sendMessage(req nodeReq) (string, error) {
	who, err := rnsWho(req.To)
	if err != nil {
		return "", err
	}
	to, _ := parseAddr(who)
	var fields mpMap
	if len(req.Files) > 0 {
		var atts []any
		total := 0
		for _, f := range req.Files {
			b, err := os.ReadFile(f)
			if err != nil {
				return "", err
			}
			total += len(b)
			if total > lxmfIncomingMax-4096 {
				return "", fmt.Errorf("attachments are limited to about 1 MB (a LoRa link carries a few kB a minute)")
			}
			atts = append(atts, []any{filepath.Base(f), b})
		}
		fields = mpMap{{int64(lxmfFieldFileAttachments), atts}}
	}
	wait := time.Duration(req.Wait * float64(time.Second))
	if wait <= 0 {
		wait = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return s.lx.send(ctx, to, req.Title, req.Text, fields)
}

// rnsSend sends a message through the listener when it runs, or through a
// node of its own for as long as the send takes.
func rnsSend(req nodeReq) (string, error) {
	req.Op = "send"
	wait := time.Duration(req.Wait*float64(time.Second)) + 15*time.Second
	if resp, err := askNode(req, wait); err == nil {
		if !resp.OK {
			return "", errors.New(resp.Error)
		}
		return resp.Method, nil
	}
	c, err := loadRNSConfig()
	if err != nil {
		return "", err
	}
	s, err := openSession(c, false)
	if err != nil {
		return "", err
	}
	defer s.close()
	s.lx.announce() // so the recipient can check who signed it
	return s.sendMessage(req)
}

// ---------------------------------------------------------------------------
// commands

func cmdRNS(args []string) {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	c, err := loadRNSConfig()
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	ownName := c.name
	fs := flag.NewFlagSet("rns "+sub, flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, rnsUsage) }
	c.flags(fs)
	var title string
	var wait time.Duration
	var bg, control, noQR bool
	switch sub {
	case "trust":
		fs.BoolVar(&control, "control", false, "")
		fs.BoolVar(&noQR, "no-qr", false, "")
	case "listen":
		fs.Var(listFlag{&c.control}, "control", "")
		fs.Var(listFlag{&c.control}, "rns-control", "")
		fs.BoolVar(&c.page, "page", c.page, "")
		fs.Var(listFlag{&c.pageAllow}, "page-allow", "")
		fs.StringVar(&c.inbox, "inbox", c.inbox, "")
		fs.DurationVar(&c.announceEvery, "announce-every", c.announceEvery, "")
		fs.BoolVar(&bg, "b", false, "")
		fs.BoolVar(&bg, "bg", false, "")
	case "send", "put":
		fs.StringVar(&title, "title", "", "")
		fs.DurationVar(&wait, "wait", 60*time.Second, "")
	}
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		os.Exit(2)
	}
	switch sub {
	case "help", "-h", "--help":
		fmt.Print(rnsUsage)
	case "status", "announce":
		rnsStatus(c)
	case "listen":
		if bg {
			rnsListenBackground(args)
			return
		}
		if err := rnsListen(c); err != nil {
			log.Fatalf("tshare: %v", err)
		}
	case "send", "put":
		if len(pos) < 2 {
			log.Fatalf("usage: tshare r %s <address|name> <%s>", sub, map[string]string{"send": "text…", "put": "file"}[sub])
		}
		to, err := rnsWho(pos[0])
		if err != nil {
			log.Fatalf("tshare: %v", err)
		}
		req := nodeReq{To: to, Title: title, Wait: wait.Seconds()}
		if sub == "send" {
			req.Text = strings.Join(pos[1:], " ")
		} else {
			for _, f := range pos[1:] {
				abs, err := filepath.Abs(expandHome(f))
				if err != nil {
					log.Fatalf("tshare: %v", err)
				}
				req.Files = append(req.Files, abs)
			}
			req.Text = "file: " + strings.Join(func() []string {
				var b []string
				for _, f := range req.Files {
					b = append(b, filepath.Base(f))
				}
				return b
			}(), ", ")
		}
		method, err := rnsSend(req)
		if err != nil {
			log.Fatalf("tshare: not delivered: %v", err)
		}
		fmt.Printf("delivered (%s)\n", method)
	case "trust":
		name := ""
		fs.Visit(func(f *flag.Flag) { // --name here names them, not you
			if f.Name == "name" {
				name, c.name = f.Value.String(), ownName
			}
		})
		if err := rnsTrustCmd(c, fs, pos, name, control, !noQR); err != nil {
			log.Fatalf("tshare: %v", err)
		}
	case "trusted":
		rnsTrustedList()
	case "untrust":
		if len(pos) != 1 {
			log.Fatal("usage: tshare r untrust <name|address>")
		}
		if err := rnsUntrust(pos[0]); err != nil {
			log.Fatalf("tshare: %v", err)
		}
	case "peers":
		rnsPeers()
	case "stop":
		if _, err := askNode(nodeReq{Op: "quit"}, 5*time.Second); err != nil {
			fmt.Println("no listener is running")
			return
		}
		fmt.Println("stopped the listener")
	default:
		fmt.Fprint(os.Stderr, rnsUsage)
		os.Exit(2)
	}
}

func rnsStatus(c *rnsConfig) {
	if resp, err := askNode(nodeReq{Op: "announce"}, 5*time.Second); err == nil && resp.OK {
		st, _ := askNode(nodeReq{Op: "status"}, 5*time.Second)
		fmt.Printf("Your Reticulum address: %s\n", resp.Address)
		if st != nil {
			fmt.Printf("Name: %s\nThe listener is running, on: %s\nAnnounced.\n", st.Name, strings.Join(st.Interfaces, "; "))
		}
		return
	}
	s, err := openSession(c, false)
	if err != nil {
		id, ierr := loadIdentity()
		if ierr == nil {
			fmt.Printf("Your Reticulum address: %s\n", hexAddr(destHash(lxmfDeliveryName, id)))
		}
		log.Fatalf("tshare: can't reach the network: %v", err)
	}
	defer s.close()
	s.lx.announce()
	var names []string
	for _, i := range s.node.interfaces() {
		names = append(names, i.name)
	}
	fmt.Printf("Your Reticulum address: %s\nName: %s\nAnnounced on: %s\n", s.address(), c.name, strings.Join(names, "; "))
	fmt.Println("Nothing is received until you run: tshare rns listen")
	time.Sleep(time.Second) // let the announce leave
}

func rnsPeers() {
	n := newNode(nil)
	loadKnown(n)
	type peer struct {
		addr, kind, name string
		heard            time.Time
	}
	var ps []peer
	lx, nn := nameHash(lxmfDeliveryName), nameHash("nomadnetwork.node")
	n.mu.Lock()
	for d, k := range n.known {
		kind := ""
		switch {
		case bytes.Equal(k.nameHash, lx):
			kind = "messages"
		case bytes.Equal(k.nameHash, nn):
			kind = "page"
		default:
			continue
		}
		ps = append(ps, peer{hexAddr([]byte(d)), kind, "", k.heard})
	}
	n.mu.Unlock()
	if len(ps) == 0 {
		fmt.Println("No one heard yet. Run: tshare rns listen")
		return
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].heard.After(ps[j].heard) })
	for _, p := range ps {
		b, _ := hex.DecodeString(p.addr)
		fmt.Printf("%s  %-8s  %-16s  %s\n", p.addr, p.kind, p.heard.Format("Jan 2 15:04"), n.nameOf(b))
	}
}

func rnsListenBackground(args []string) {
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	var rest []string
	for _, a := range args {
		if a != "-b" && a != "--b" && a != "-bg" && a != "--bg" {
			rest = append(rest, a)
		}
	}
	logPath := filepath.Join(rnsDir(), "listen.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	cmd := exec.Command(exe, append([]string{"rns", "listen"}, rest...)...)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		log.Fatalf("tshare: %v", err)
	}
	for i := 0; i < 50; i++ {
		if st, err := askNode(nodeReq{Op: "status"}, time.Second); err == nil {
			fmt.Printf("Listening in the background as %s (log: %s; stop: tshare rns stop)\n", st.Address, logPath)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Fatalf("tshare: the listener didn't start (see %s)", logPath)
}

// ---------------------------------------------------------------------------
// the listener

func rnsListen(c *rnsConfig) error {
	control := map[string]bool{}
	for _, a := range c.control {
		who, err := rnsWho(a)
		if err != nil {
			return fmt.Errorf("--control: %v", err)
		}
		b, _ := parseAddr(who)
		control[string(b)] = true
	}
	s, err := openSession(c, true)
	if err != nil {
		return err
	}
	defer s.close()
	done := make(chan struct{})
	var once sync.Once
	quit := func() { once.Do(func() { close(done) }) }
	stopSock, err := s.serveSocket(quit)
	if err != nil {
		return err
	}
	defer stopSock()
	if c.page {
		if err := s.servePage(c.pageAllow); err != nil {
			return err
		}
	}
	ctl := &rnsControl{s: s, allowed: control, last: map[string]time.Time{}}
	s.lx.onMessage = func(m *lxMessage, verified bool, method string) { s.received(m, verified, method, ctl) }
	var names []string
	for _, i := range s.node.interfaces() {
		names = append(names, i.name)
	}
	fmt.Printf("Listening as %s (%s) on %s\n", s.address(), c.name, strings.Join(names, "; "))
	if len(control) > 0 {
		fmt.Printf("Remote control allowed from %d address(es): ls, stop <id>, extend <id> [dur]\n", len(control))
	}
	if s.page != nil {
		fmt.Printf("NomadNet page at %s\n", hexAddr(s.page.hash))
	}
	s.lx.announce()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(c.announceEvery)
	defer tick.Stop()
	save := time.NewTicker(time.Minute)
	defer save.Stop()
	for {
		select {
		case <-sig:
			return nil
		case <-done:
			return nil
		case <-tick.C:
			s.node.announceAll()
		case <-save.C:
			saveKnown(s.node)
		}
	}
}

// received prints a message, notifies, saves attachments, and hands commands
// from allowed addresses to remote control.
func (s *rnsSession) received(m *lxMessage, verified bool, method string, ctl *rnsControl) {
	rec, trusted := s.trustedRec(m.source)
	from := firstNonEmpty(rec.Name, s.node.nameOf(m.source))
	who := hexAddr(m.source)
	if from != "" {
		who = from + " <" + who + ">"
	}
	switch {
	case !verified:
		who += " (unverified: no announce heard from it)"
	case trusted:
		who = "✓ " + who
	}
	text := cleanText(string(m.content), 4000)
	title := cleanText(string(m.title), 200)
	line := text
	if title != "" {
		line = title + " — " + text
	}
	var saved []string
	if att, ok := m.fields.get(int64(lxmfFieldFileAttachments)); ok {
		saved = s.saveAttachments(att)
	}
	fmt.Printf("[%s] %s: %s\n", time.Now().Format("15:04"), who, line)
	for _, f := range saved {
		fmt.Printf("        saved %s\n", f)
	}
	if s.trySwap(m, text) { // the code of an open offer: trusted from here on
		return
	}
	if verified && (ctl.allowed[string(m.source)] || (trusted && rec.Control)) && ctl.handle(m.source, text) {
		return
	}
	if !s.cfg.noNotify {
		body := line
		if len(saved) > 0 {
			body += fmt.Sprintf(" (%d file(s) saved)", len(saved))
		}
		go notify("tshare — message from "+cleanText(firstNonEmpty(from, hexAddr(m.source)[:8]), 40), body)
	}
	logMessage(m, from, verified, method)
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// logMessage keeps the last messages for anything that wants to show them.
func logMessage(m *lxMessage, from string, verified bool, method string) {
	p := filepath.Join(rnsDir(), "messages.jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(map[string]any{
		"time": time.Now().Format(time.RFC3339), "from": hexAddr(m.source), "name": from,
		"title": cleanText(string(m.title), 200), "text": cleanText(string(m.content), 4000),
		"verified": verified, "method": method,
	})
	if fi, err := f.Stat(); err == nil && fi.Size() > 1<<20 { // keep it small: start over
		os.Rename(p, p+".old")
	}
}

func (s *rnsSession) saveAttachments(att any) []string {
	list, _ := att.([]any)
	var saved []string
	if err := os.MkdirAll(s.cfg.inbox, 0o700); err != nil {
		return nil
	}
	for _, a := range list {
		pair, _ := a.([]any)
		if len(pair) < 2 {
			continue
		}
		name := sanitizeName(cleanText(string(mpBytes(pair[0])), 120))
		data := mpBytes(pair[1])
		if name == "" || strings.HasPrefix(name, ".") {
			name = "attachment"
		}
		dst := filepath.Join(s.cfg.inbox, name)
		for i := 2; fileExists(dst); i++ {
			ext := filepath.Ext(name)
			dst = filepath.Join(s.cfg.inbox, fmt.Sprintf("%s-%d%s", strings.TrimSuffix(name, ext), i, ext))
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			continue
		}
		f.Write(data)
		f.Close()
		saved = append(saved, dst)
	}
	return saved
}

// ---------------------------------------------------------------------------
// remote control: ls, stop and extend, from addresses on the list only, and
// through the same exact-id checks the GUI and the MCP server use.

type rnsControl struct {
	s       *rnsSession
	allowed map[string]bool
	mu      sync.Mutex
	last    map[string]time.Time
}

func (c *rnsControl) handle(from []byte, text string) bool {
	words := strings.Fields(strings.ToLower(strings.TrimSpace(text)))
	if len(words) == 0 {
		return false
	}
	var reply string
	switch words[0] {
	case "ls", "list":
		reply = controlList()
	case "stop", "rm":
		if len(words) != 2 {
			reply = "usage: stop <id>"
		} else if err := stopShare(strings.Fields(text)[1]); err != nil {
			reply = err.Error()
		} else {
			reply = "stopped " + strings.Fields(text)[1]
		}
	case "extend":
		if len(words) < 2 || len(words) > 3 {
			reply = "usage: extend <id> [duration]"
		} else {
			reply = controlExtend(strings.Fields(text)[1:])
		}
	case "help", "?":
		reply = "ls · stop <id> · extend <id> [duration, e.g. 1d]"
	default:
		return false
	}
	fmt.Printf("        → %s\n", strings.ReplaceAll(reply, "\n", "\n          "))
	c.mu.Lock()
	since := time.Since(c.last[string(from)])
	c.last[string(from)] = time.Now()
	c.mu.Unlock()
	go func() {
		if since < 5*time.Second { // airtime: one reply per few seconds per sender
			time.Sleep(5*time.Second - since)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := c.s.lx.send(ctx, from, "", reply, nil); err != nil {
			fmt.Printf("        (the reply wasn't delivered: %v)\n", err)
		}
	}()
	return true
}

func controlList() string {
	shares := liveShares()
	if len(shares) == 0 {
		return "no shares running"
	}
	var b strings.Builder
	for _, r := range shares {
		fmt.Fprintf(&b, "%s %s %s", r.ID, firstNonEmpty(r.Title, r.Mode), r.URL)
		if !r.Expires.IsZero() {
			fmt.Fprintf(&b, " (expires in %s)", time.Until(r.Expires).Round(time.Minute))
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}

func controlExtend(args []string) string {
	if _, err := requireLive(args[0]); err != nil {
		return err.Error()
	}
	out, err := runSelf(15*time.Second, append([]string{"extend"}, args...)...)
	if err != nil {
		return err.Error()
	}
	return cleanText(out, 300)
}

// ---------------------------------------------------------------------------
// the NomadNet page: your shares, for someone browsing to you on the mesh

func (s *rnsSession) servePage(allow []string) error {
	ok := map[string]bool{}
	trusted := false
	for _, a := range allow {
		if a == "trusted" { // whoever is trusted, now or later
			trusted = true
			continue
		}
		who, err := rnsWho(a)
		if err != nil {
			return fmt.Errorf("--page-allow: %v", err)
		}
		b, _ := parseAddr(who)
		ok[string(b)] = true
	}
	d := &rnsDest{name: "nomadnetwork.node", identity: s.id, acceptLinks: true,
		appData: func() []byte { return []byte(s.cfg.name) }}
	var check func(*rnsIdentity) bool
	if len(ok) > 0 || trusted {
		check = func(id *rnsIdentity) bool {
			if id == nil {
				return false
			}
			lx := destHash(lxmfDeliveryName, id)
			if ok[string(id.hash)] || ok[string(lx)] {
				return true
			}
			_, is := s.trustedRec(lx)
			return trusted && is
		}
	}
	d.handle("/page/index.mu", check, func(string, any, []byte, *rnsLink) any { return []byte(sharesPage(s.cfg.name)) })
	s.node.register(d)
	s.page = d
	return nil
}

func sharesPage(name string) string {
	esc := func(t string) string {
		t = strings.ReplaceAll(cleanText(t, 200), "`", "'")
		return strings.TrimLeft(strings.ReplaceAll(t, "\n", " "), "><-#")
	}
	var b strings.Builder
	fmt.Fprintf(&b, ">%s\n\n", esc(name))
	shares := liveShares()
	if len(shares) == 0 {
		b.WriteString("Nothing is shared right now.\n")
	}
	for _, r := range shares {
		fmt.Fprintf(&b, ">>%s\n%s\n", esc(firstNonEmpty(r.Title, r.Mode)), esc(r.URL))
		var notes []string
		if r.Password {
			notes = append(notes, "password protected")
		}
		if !r.Expires.IsZero() {
			notes = append(notes, "expires "+r.Expires.Format("Jan 2 15:04"))
		}
		if len(notes) > 0 {
			fmt.Fprintf(&b, "%s\n", strings.Join(notes, ", "))
		}
		b.WriteString("\n")
	}
	b.WriteString("-\nThe links open in a browser, over the internet: Reticulum carries this page, not the files.\n")
	return b.String()
}

// ---------------------------------------------------------------------------
// shares: --r-send, --r-notify and --r-trust

func checkRNSFlags(c *config) error {
	for flag, v := range map[string]*string{"--r-send": &c.RSend, "--r-notify": &c.RNotify} {
		if *v != "" {
			addr, err := rnsWho(*v) // a trusted name becomes its address here, once
			if err != nil {
				return fmt.Errorf("%s: %v", flag, err)
			}
			*v = addr
		}
	}
	if c.RTrust != "" {
		if _, err := parseTrustLimit(c.RTrust); err != nil {
			return fmt.Errorf("--r-trust: %v", err)
		}
	}
	return nil
}

// linkMessage is a share's link as a message: the link, and its password.
func linkMessage(s *share) string {
	text := s.prettyURL()
	if s.cfg.Password != "" {
		text += "\npassword: " + s.cfg.Password
	}
	return text
}

func rnsShareStarted(s *share) {
	c := s.cfg
	if c.RSend != "" {
		go func() {
			method, err := rnsSend(nodeReq{To: c.RSend, Title: s.title(), Text: linkMessage(s), Wait: 300})
			if err != nil {
				log.Printf("rns: the link wasn't delivered to %s: %v", c.RSend, err)
			} else if !c.Quiet {
				log.Printf("rns: sent the link to %s (%s)", c.RSend, method)
			}
		}()
	}
	if c.RNotify != "" {
		a := newAlerter(c.RNotify, s.title())
		alertSinks = append(alertSinks, a.add)
	}
	if c.RTrust != "" { // swap addresses in person; whoever does gets this share's link
		go func() {
			rc, err := loadRNSConfig()
			if err == nil {
				err = rnsOfferTrust(rc, swapOpts{limit: c.RTrust, qr: !c.NoQR, quiet: c.Quiet || c.JSON || c.daemonChild,
					opened: func(addr, code, lxma string) { s.setMesh(lxma, code) },
					closed: func() { s.setMesh("", "") },
					trusted: func(ev trustEvent, send func(title, text string) error) {
						if err := send(s.title(), linkMessage(s)); err != nil {
							log.Printf("rns: the link wasn't delivered to %s: %v", ev.Name, err)
						} else if !c.Quiet {
							log.Printf("rns: sent the link to %s", ev.Name)
						}
					}})
			}
			if err != nil {
				log.Printf("rns: --r-trust: %v", err)
			}
		}()
	}
}

// rnsAlerter rations a share's alerts for a slow radio: the first goes at
// once, later ones are gathered for a minute and sent as one message, and no
// more than 20 messages an hour leave.
type rnsAlerter struct {
	to, title string
	mu        sync.Mutex
	queue     []string
	dropped   int
	sent      []time.Time
	timer     *time.Timer
	last      time.Time
	send      func(req nodeReq) (string, error)
}

const (
	alertGather  = time.Minute
	alertPerHour = 20
)

func newAlerter(to, title string) *rnsAlerter {
	return &rnsAlerter{to: to, title: title, send: rnsSend}
}

func (a *rnsAlerter) add(title, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.queue) >= 50 {
		a.dropped++
		return
	}
	a.queue = append(a.queue, strings.TrimPrefix(title+": ", "tshare: ")+body)
	if a.timer != nil {
		return
	}
	wait := alertGather - time.Since(a.last)
	if wait < 0 {
		wait = 0
	}
	a.timer = time.AfterFunc(wait, a.flush)
}

func (a *rnsAlerter) flush() {
	a.mu.Lock()
	a.timer = nil
	now := time.Now()
	recent := a.sent[:0]
	for _, t := range a.sent {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	a.sent = recent
	if len(a.sent) >= alertPerHour {
		a.timer = time.AfterFunc(time.Hour-now.Sub(a.sent[0]), a.flush)
		a.mu.Unlock()
		return
	}
	items, dropped := a.queue, a.dropped
	a.queue, a.dropped = nil, 0
	a.sent = append(a.sent, now)
	a.last = now
	a.mu.Unlock()
	if len(items) == 0 {
		return
	}
	text := strings.Join(items, "\n")
	if dropped > 0 {
		text += fmt.Sprintf("\n(+%d more not sent)", dropped)
	}
	go func() {
		if _, err := a.send(nodeReq{To: a.to, Title: a.title, Text: text, Wait: 300}); err != nil {
			log.Printf("rns: an alert wasn't delivered to %s: %v", a.to, err)
		}
	}()
}

// ---------------------------------------------------------------------------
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
