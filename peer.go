//go:build unix && !nopeer

package main

// A peer (`tshare peer`): another machine of the same tailnet that keeps a
// copy of what is shared here and serves it at its own address, behind the
// same secret path, so that there is still a link that works when this
// machine sleeps, is offline or breaks.
//
// The two are paired once: `tshare peer add` prints a command with a code in
// it, which is run on the other machine. From then on the peer asks the first
// machine every ten seconds what is shared, over the tailnet: a TLS connection
// to the first's tailnet address, each end sure of the other (the certificate's
// fingerprint was in the code, and pairing gave the peer a key).
//
//   - Files, folders and websites are up on both at once.
//   - An app tshare starts (run, host) is copied when that is asked for, and
//     started on the peer only while the first can't be reached: two running
//     copies of one app would each go their own way.
//   - What can't be in two places isn't copied, and `tshare peer` says why:
//     inboxes, one-download links, passkeys, rooms (copyNever, peer_copy.go).
//   - A share that is stopped here stops there. One that vanishes with this
//     machine (a crash, a shutdown) stays up there.
//   - Who is banned on one of the two gets no answer from the other.
//
// There is no single link that moves over by itself: a Funnel address belongs
// to one machine, and Tailscale's shared names (Services) don't work with it.
//
// One process does all this on either side, `tshare peer run`: started when
// it is needed, by whichever tshare comes first, and at login by `resume`.
// Optional: build with -tags nopeer to leave it out.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() {
	register(cmdPeer, "peer", "peers")
	peering = &peerHooks{Also: peerAlso, Spec: func(s *share) any { return s.copySpec() }, Start: startPeers,
		Ended: peerEnded, Stopped: peerStopped, Panicked: peerPanicked, Link: peerLink, Check: peerCheck}
	shareStarted = append(shareStarted, func(s *share) {
		if !s.cfg.Local {
			startPeers()
		}
	})
}

// peerTick is how often a peer asks the first machine.
var peerTick = func() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("TSHARE_PEER_TICK")); err == nil && d > 0 { // for tests
		return d
	}
	return 10 * time.Second
}()

const (
	awayTicks  = 3 // the first machine is away when it hasn't answered for this many
	graceTicks = 6 // a share that vanished without being stopped is held on to for this many
	inviteFor  = 10 * time.Minute
)

// ---------------------------------------------------------------------------
// what a machine knows of itself and the others (~/.tshare/peer/peer.json)

type peerConf struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	Cert    string       `json:"cert"`
	Key     string       `json:"key"`
	Port    int          `json:"port"`
	Invites []peerInvite `json:"invites,omitempty"`
	Gives   []peerRec    `json:"gives,omitempty"` // they hold copies of what is shared here
	Takes   []peerRec    `json:"takes,omitempty"` // what they share is copied here
	Left    []peerRec    `json:"left,omitempty"`  // no longer paired, and not told yet: their copies end when they hear it

	Copy   map[string]bool `json:"copy,omitempty"`   // by secret path: copied because somebody said so…
	Skip   map[string]bool `json:"skip,omitempty"`   // …or not
	Apps   bool            `json:"apps,omitempty"`   // commands from another machine may be run here
	Paused bool            `json:"paused,omitempty"` // after a panic: no copy is served until `tshare peer resume`
}

type peerInvite struct {
	Hash  string    `json:"hash"`
	Until time.Time `json:"until"`
}

type peerRec struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Host  string    `json:"host"`           // its name on the tailnet, which is in its links
	Addr  string    `json:"addr,omitempty"` // where it is asked
	Pin   string    `json:"pin,omitempty"`  // of its certificate
	Key   string    `json:"key"`            // what the peer shows; the first machine keeps only its hash
	Since time.Time `json:"since"`
}

// forget what was said about single shares, once there is nobody it is for.
func (n *peerConf) forget() {
	if len(n.Gives)+len(n.Takes) == 0 {
		n.Copy, n.Skip = nil, nil
	}
}

// peerName is a machine's name as it is shown and noted: it says that itself.
func peerName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return -1
	}, s)
	return cmp.Or(shorten(s, 63), "peer")
}

func peerPath(parts ...string) string {
	return filepath.Join(append([]string{filepath.Dir(stateDir()), "peer"}, parts...)...)
}

func loadPeers() (n peerConf) {
	if b, err := os.ReadFile(peerPath("peer.json")); err == nil {
		json.Unmarshal(b, &n)
	}
	return n
}

// changePeers changes the file, one process at a time.
func changePeers(change func(*peerConf) error) error {
	if err := os.MkdirAll(peerPath(), 0o700); err != nil {
		return err
	}
	return locked(peerPath("peer.json.lock"), func() error {
		n := loadPeers()
		if err := change(&n); err != nil {
			return err
		}
		return writeJSON(peerPath("peer.json"), n)
	})
}

// born gives this machine what it is known by, the first time.
func (n *peerConf) born(name string) error {
	if n.ID != "" {
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "tshare peer"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(100, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	n.Cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	n.Key = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	n.ID, n.Name = randToken(12), name
	for try := 0; try < 50; try++ { // one it keeps: the peer remembers it
		n.Port = 32000 - 1 - mrand.IntN(12000)
		if ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(n.Port)); err == nil {
			ln.Close()
			break
		}
	}
	return nil
}

func (n peerConf) pin() string {
	b, _ := pem.Decode([]byte(n.Cert))
	if b == nil {
		return ""
	}
	return pinOf(b.Bytes)
}

func pinOf(der []byte) string { h := sha256.Sum256(der); return hex.EncodeToString(h[:]) }
func hashKey(k string) string { return pinOf([]byte(k)) }

// tailnetSelf is this machine on the tailnet: its name there and its address.
func tailnetSelf() (host, addr string, err error) {
	ts, err := tsStatus(&config{})
	if err != nil {
		return "", "", err
	}
	if host = strings.TrimSuffix(ts.Self.DNSName, "."); host == "" || len(ts.Self.TailscaleIPs) == 0 {
		return "", "", errors.New("this machine has no name or address on the tailnet (tshare doctor)")
	}
	return host, ts.Self.TailscaleIPs[0], nil
}

// peerCode is what `peer add` prints and `peer join` takes.
type peerCode struct {
	Addr   string `json:"a"`
	Pin    string `json:"p"`
	Secret string `json:"s"`
}

func (c peerCode) String() string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func parsePeerCode(s string) (c peerCode, err error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if _, _, e := net.SplitHostPort(c.Addr); err != nil || e != nil || len(c.Pin) != 64 || c.Secret == "" {
		return c, errors.New("that isn't a code from `tshare peer add` (all of it, in one piece?)")
	}
	return c, nil
}

// peerClient speaks to the one machine that has this certificate.
func peerClient(pin string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // no authority signed it: it is known by its fingerprint
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || pinOf(cs.PeerCertificates[0].Raw) != pin {
					return errors.New("that is not the machine this one was paired with")
				}
				return nil
			}},
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute, // a big folder is gone through first
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       2 * time.Minute,
	}}
}

// ---------------------------------------------------------------------------
// what the two tell each other, and `tshare peer` tells you

type peerAsk struct { // POST /state
	Copies []copyStatus `json:"copies"`
	Bans   []ban        `json:"bans"`
}

type peerAnswer struct {
	Name   string     `json:"name"`
	Shares []copySpec `json:"shares"`
	Bans   []ban      `json:"bans"`
}

type copyStatus struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	State string `json:"state"` // up, ready, copying, error, no
	Link  string `json:"link,omitempty"`
	Note  string `json:"note,omitempty"`
	Done  int64  `json:"done,omitempty"`
	Total int64  `json:"total,omitempty"`
}

type peerReport struct { // status.json, as `tshare peer run` last wrote it
	Shares []copySpec             `json:"shares"` // what is shared here, for the others
	Gives  map[string]peerStatus  `json:"gives"`  // by its ID
	Takes  map[string]*peerStatus `json:"takes"`
}

type peerStatus struct {
	Seen   time.Time    `json:"seen"`
	Away   bool         `json:"away,omitempty"`
	Error  string       `json:"error,omitempty"`
	Copies []copyStatus `json:"copies"`
}

// ---------------------------------------------------------------------------
// the first machine: says what is shared, and hands out the files

type peerGiver struct {
	looking sync.Mutex // one look at a time

	mu     sync.Mutex
	shares []copySpec
	trees  map[string]*copyTree
	seen   map[string]time.Time // when each share was last running
	peers  map[string]peerStatus
	srv    *http.Server
	born   time.Time
	told   map[string]time.Time // which of conf.Left have heard it, by key
}

func offerFile(id string) string { return peerPath("offers", id+".json") }

// look sees what is shared now. A share is asked over its control socket, and
// what it says is kept: one that goes down with its record in place, or hardly
// a minute ago, is still offered, so that a peer doesn't take a reboot
// here for "it was stopped". Stopping one on purpose takes the file away.
func (g *peerGiver) look(conf peerConf) {
	g.looking.Lock()
	defer g.looking.Unlock()
	os.MkdirAll(peerPath("offers"), 0o700)
	now := time.Now()
	var shares []copySpec
	live := map[string]bool{}
	for _, r := range loadStates() {
		if r.Local || r.CopyOf != "" || r.Mode == "trust" || !recAlive(r) {
			continue
		}
		live[r.ID], g.seen[r.ID] = true, now
		sp, err := askSpec(r.ID)
		if err != nil {
			if b, e := os.ReadFile(offerFile(r.ID)); e != nil || json.Unmarshal(b, &sp) != nil {
				sp = copySpec{ID: r.ID, Token: r.Token, Title: r.Title, Mode: r.Mode, URL: r.URL, Up: true, Hold: true,
					Why: "it can't say what it is: it is still starting, or an older tshare started it (stop it and start it again)"}
			}
		} else if b, _ := json.Marshal(sp); true {
			if was, _ := os.ReadFile(offerFile(r.ID)); !bytes.Equal(was, b) && recAlive(r) {
				os.WriteFile(offerFile(r.ID), b, 0o600)
			}
		}
		shares = append(shares, sp)
	}
	des, _ := os.ReadDir(peerPath("offers"))
	for _, de := range des {
		id := strings.TrimSuffix(de.Name(), ".json")
		if live[id] {
			continue
		}
		var sp copySpec
		b, err := os.ReadFile(offerFile(id))
		if err != nil || json.Unmarshal(b, &sp) != nil {
			continue
		}
		last := g.seen[id]
		if last.IsZero() {
			last = g.born
		}
		over := !sp.Expires.IsZero() && now.After(sp.Expires)
		if over || !isPersisted(id) && now.Sub(last) > graceTicks*peerTick {
			os.Remove(offerFile(id))
			continue
		}
		sp.Up = false
		shares = append(shares, sp)
	}
	for i := range shares {
		g.prepare(conf, &shares[i])
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i].Title < shares[j].Title })
	g.mu.Lock()
	g.shares = shares
	for id := range g.trees {
		if !slices.ContainsFunc(shares, func(s copySpec) bool { return s.ID == id }) {
			delete(g.trees, id)
		}
	}
	g.mu.Unlock()
}

// prepare decides whether a share is copied, and lists its files.
func (g *peerGiver) prepare(conf peerConf, sp *copySpec) {
	switch {
	case conf.Skip[sp.Token]:
		sp.Why, sp.Ask = "you left it out (tshare peer copy "+sp.ID+" takes it in)", true
	case sp.Why != "":
	case len(sp.App) > 0 && !conf.Copy[sp.Token]:
		sp.Why, sp.Ask = "it is an app: tshare peer copy "+sp.ID+" copies its folder too", true
	default:
		t, err := g.files(*sp, g.freshness())
		if err != nil {
			sp.Why, sp.Hold = "its files can't be read: "+err.Error(), true
			break
		}
		sp.Hash, sp.Files, sp.Bytes = t.hash, len(t.abs), t.bytes
		if t.bytes > copyAuto && !conf.Copy[sp.Token] {
			sp.Why, sp.Ask = "it is "+humanSize(t.bytes)+": tshare peer copy "+sp.ID+" copies it all the same", true
		}
	}
}

// freshness is how old a list may be: while no peer asks, any will do.
func (g *peerGiver) freshness() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, p := range g.peers {
		if time.Since(p.Seen) < awayTicks*peerTick {
			return peerTick
		}
	}
	return time.Hour
}

// files is the list of a share's files, not older than this — but going
// through a big folder is never more than a fiftieth of the time. A negative
// age asks for a new one whatever it takes.
func (g *peerGiver) files(sp copySpec, age time.Duration) (*copyTree, error) {
	g.mu.Lock()
	t := g.trees[sp.ID]
	g.mu.Unlock()
	if t != nil && age >= 0 && time.Since(t.at) < max(age, 50*t.took) {
		return t, nil
	}
	t, err := walkCopy(sp.Roots, len(sp.App) > 0)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.trees[sp.ID] = t
	g.mu.Unlock()
	return t, nil
}

func askSpec(id string) (sp copySpec, err error) {
	client, err := ctlClient(id)
	if err != nil {
		return sp, err
	}
	client.Timeout = 3 * time.Second
	defer client.CloseIdleConnections()
	resp, err := client.Get("http://tshare/copy")
	if err != nil {
		return sp, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return sp, errors.New(resp.Status)
	}
	return sp, json.NewDecoder(resp.Body).Decode(&sp)
}

// listen answers peers on this machine's tailnet address, and only there.
func (g *peerGiver) listen(conf peerConf) error {
	g.mu.Lock()
	on := g.srv != nil
	g.mu.Unlock()
	if on {
		return nil
	}
	_, ip, err := tailnetSelf()
	if err != nil {
		return err
	}
	cert, err := tls.X509KeyPair([]byte(conf.Cert), []byte(conf.Key))
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(conf.Port)))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/join", g.join)
	mux.HandleFunc("/state", g.only(g.state))
	mux.HandleFunc("/files", g.only(g.list))
	mux.HandleFunc("/file", g.only(g.file))
	mux.HandleFunc("/leave", g.only(g.leave))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, ErrorLog: log.New(io.Discard, "", 0)}
	g.mu.Lock()
	g.srv = srv
	g.mu.Unlock()
	go func() {
		srv.ServeTLS(ln, "", "")
		g.mu.Lock()
		g.srv = nil // the address went away with the tailnet: the next look listens again
		g.mu.Unlock()
	}()
	return nil
}

func fromTailnet(r *http.Request) bool {
	a := addrOf(r.RemoteAddr)
	return a.IsLoopback() || slices.ContainsFunc(tailnetRanges, func(p netip.Prefix) bool { return p.Contains(a) })
}

// only lets paired peers in.
func (g *peerGiver) only(next func(http.ResponseWriter, *http.Request, peerRec)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := hashKey(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if fromTailnet(r) {
			for _, p := range loadPeers().Gives {
				if subtle.ConstantTimeCompare([]byte(p.Key), []byte(key)) == 1 {
					next(w, r, p)
					return
				}
			}
			g.mu.Lock()
			if g.told[key].IsZero() {
				g.told[key] = time.Now()
			}
			g.mu.Unlock()
		}
		http.Error(w, "not paired", http.StatusUnauthorized)
	}
}

type peerJoin struct {
	Secret string `json:"secret,omitempty"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Host   string `json:"host"`
	Key    string `json:"key,omitempty"`
}

// join pairs a machine that has the code from `tshare peer add`: once.
func (g *peerGiver) join(w http.ResponseWriter, r *http.Request) {
	var ask peerJoin
	if r.Method != "POST" || !fromTailnet(r) || json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&ask) != nil {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	var answer peerJoin
	err := changePeers(func(n *peerConf) error {
		i := slices.IndexFunc(n.Invites, func(v peerInvite) bool {
			return time.Now().Before(v.Until) && subtle.ConstantTimeCompare([]byte(v.Hash), []byte(hashKey(ask.Secret))) == 1
		})
		switch {
		case i < 0:
			return errors.New("that code was used already, or is more than ten minutes old: tshare peer add makes another")
		case ask.ID == n.ID:
			return errors.New("that is the machine the code is from: run it on the other one")
		case ask.ID == "" || ask.Host == "":
			return errors.New("that machine doesn't say who it is")
		}
		n.Invites = slices.Delete(n.Invites, i, i+1)
		ask.Name = peerName(ask.Name)
		n.Left = slices.DeleteFunc(n.Left, func(p peerRec) bool { return p.ID == ask.ID })
		answer = peerJoin{ID: n.ID, Name: n.Name, Key: randToken(32)}
		if host, _, err := tailnetSelf(); err == nil {
			answer.Host = host
		}
		n.Gives = append(slices.DeleteFunc(n.Gives, func(p peerRec) bool { return p.ID == ask.ID }),
			peerRec{ID: ask.ID, Name: ask.Name, Host: ask.Host, Key: hashKey(answer.Key), Since: time.Now()})
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	g.look(loadPeers())
	json.NewEncoder(w).Encode(answer)
}

func (g *peerGiver) state(w http.ResponseWriter, r *http.Request, p peerRec) {
	var ask peerAsk
	if json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&ask) != nil {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	bansFrom(p.Name, ask.Bans)
	ans := peerAnswer{Name: loadPeers().Name, Bans: ownBans(), Shares: []copySpec{}}
	g.mu.Lock()
	g.peers[p.ID] = peerStatus{Seen: time.Now(), Copies: ask.Copies}
	for _, sp := range g.shares {
		if sp.Why == "" && !fileExists(offerFile(sp.ID)) {
			continue // stopped since the last look
		}
		sp.Roots = slices.Clone(sp.Roots)
		for i := range sp.Roots {
			sp.Roots[i].Abs = ""
		}
		if sp.Why != "" {
			sp.Password = ""
		}
		ans.Shares = append(ans.Shares, sp)
	}
	g.mu.Unlock()
	json.NewEncoder(w).Encode(ans)
}

// leave is a peer that wants no more copies.
func (g *peerGiver) leave(w http.ResponseWriter, r *http.Request, p peerRec) {
	bansFrom(p.Name, nil)
	if err := changePeers(func(n *peerConf) error {
		n.Gives = slices.DeleteFunc(n.Gives, func(q peerRec) bool { return q.ID == p.ID })
		return nil
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// goodbyes is which of the peers that are no longer paired still have to hear
// it. One that is offline has a month: by then its copies have expired, unless
// they never do.
func (g *peerGiver) goodbyes(left []peerRec) []peerRec {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(left), func(p peerRec) bool {
		told := g.told[p.Key]
		return !told.IsZero() && time.Since(told) > awayTicks*peerTick || time.Since(p.Since) > 30*24*time.Hour
	})
}

func (g *peerGiver) share(r *http.Request) (copySpec, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, sp := range g.shares {
		if sp.ID == r.FormValue("id") && sp.Why == "" {
			return sp, true
		}
	}
	return copySpec{}, false
}

func (g *peerGiver) list(w http.ResponseWriter, r *http.Request, _ peerRec) {
	sp, ok := g.share(r)
	if !ok {
		http.Error(w, "not shared", http.StatusNotFound)
		return
	}
	t, err := g.files(sp, -1) // as it is now: this is how a copy sees that nothing moved meanwhile
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(t)
}

// file sends one file of the list, or the rest of it — if it is still the one
// that was listed.
func (g *peerGiver) file(w http.ResponseWriter, r *http.Request, _ peerRec) {
	sp, ok := g.share(r)
	if !ok {
		http.Error(w, "not shared", http.StatusNotFound)
		return
	}
	g.mu.Lock()
	t := g.trees[sp.ID]
	g.mu.Unlock()
	if t == nil || t.abs[r.FormValue("p")] == "" {
		http.Error(w, "changed", http.StatusConflict)
		return
	}
	f, err := os.Open(t.abs[r.FormValue("p")])
	if err != nil {
		http.Error(w, "changed", http.StatusConflict)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || strconv.FormatInt(fi.Size(), 10) != r.FormValue("s") || strconv.FormatInt(fi.ModTime().UnixNano(), 10) != r.FormValue("m") {
		http.Error(w, "changed", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", time.Time{}, f)
}

// ---------------------------------------------------------------------------
// the peer: keeps the copies, and serves them

type peerTaker struct {
	peer   peerRec
	remote *peerRemote
	stop   context.CancelFunc
	ctx    context.Context

	mu     sync.Mutex
	shares []copySpec // as the first machine last said
	known  bool       // it has said so, now or before this process started
	lastOK time.Time
	fails  int // asked in vain, one after the other
	err    error
	status map[string]copyStatus
	down   map[string]time.Time // since when a share isn't up there, though the machine is
	again  map[string]time.Time // not to be tried before
	busy   map[string]bool      // being copied now
}

func (t *peerTaker) dir(id string) copyDir {
	return copyDir(peerPath("copies", t.peer.ID, id))
}

func (t *peerTaker) lastFile() string { return peerPath("copies", t.peer.ID, "last.json") }

func newTaker(p peerRec) *peerTaker {
	t := &peerTaker{peer: p, remote: &peerRemote{peer: p, client: peerClient(p.Pin)},
		status: map[string]copyStatus{}, down: map[string]time.Time{}, again: map[string]time.Time{}, busy: map[string]bool{}}
	t.ctx, t.stop = context.WithCancel(context.Background())
	os.MkdirAll(peerPath("copies", p.ID), 0o700)
	if b, err := os.ReadFile(t.lastFile()); err == nil { // the first may be the one that is down
		t.known = json.Unmarshal(b, &t.shares) == nil
	}
	return t
}

// away counts, and doesn't look at the clock: a machine that wakes up was out
// of touch for hours itself, and that says nothing about the other one.
func (t *peerTaker) away() bool { return t.fails >= awayTicks }

// ask gets the first machine's word. It returns false when the pairing is over.
func (t *peerTaker) ask() bool {
	t.mu.Lock()
	ask := peerAsk{Copies: t.copiesLocked(), Bans: ownBans()}
	t.mu.Unlock()
	body, _ := json.Marshal(ask)
	ctx, cancel := context.WithTimeout(t.ctx, max(2*peerTick, 5*time.Second))
	defer cancel()
	var ans peerAnswer
	resp, err := t.remote.do(ctx, "POST", "/state", bytes.NewReader(body), 0)
	if err == nil {
		err = json.NewDecoder(resp.Body).Decode(&ans)
		resp.Body.Close()
	}
	if errors.Is(err, errUnpaired) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.err = err
	if err != nil {
		t.fails++
		return true
	}
	t.lastOK, t.known, t.fails = time.Now(), true, 0
	ans.Shares = slices.DeleteFunc(ans.Shares, func(sp copySpec) bool { return !sp.sound() })
	if !sameJSON(t.shares, ans.Shares) {
		t.shares = ans.Shares
		writeJSON(t.lastFile(), t.shares)
	}
	bansFrom(t.peer.Name, ans.Bans)
	return true
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func (t *peerTaker) copiesLocked() []copyStatus {
	out := []copyStatus{}
	for _, sp := range t.shares {
		if st, ok := t.status[sp.ID]; ok {
			out = append(out, st)
		}
	}
	return out
}

func (t *peerTaker) set(sp copySpec, state, link, note string) {
	t.mu.Lock()
	t.status[sp.ID] = copyStatus{ID: sp.ID, Title: sp.Title, State: state, Link: link, Note: note}
	t.mu.Unlock()
}

// copyMark is what a copy's record says about where it is from.
func (t *peerTaker) copyMark(id string) string { return t.peer.ID + "/" + id + "/" + t.peer.Name }

func copyFrom(mark string) (peer, id, name string) {
	p := strings.SplitN(mark, "/", 3)
	for len(p) < 3 {
		p = append(p, "")
	}
	return p[0], p[1], p[2]
}

// tend sees to it that what should be served here is, and nothing else.
func (t *peerTaker) tend(conf peerConf) {
	running := map[string]stateRec{}
	for _, r := range loadStates() {
		switch peer, id, _ := copyFrom(r.CopyOf); {
		case peer != t.peer.ID:
		case recAlive(r):
			running[id] = r
		default:
			stopCopy(r) // it went down with this machine: what it left goes
		}
	}
	t.mu.Lock()
	shares, known, away := t.shares, t.known, t.away()
	for _, sp := range shares {
		if sp.Up || away {
			delete(t.down, sp.ID)
		} else if t.down[sp.ID].IsZero() {
			t.down[sp.ID] = time.Now()
		}
	}
	t.mu.Unlock()
	if !known {
		return
	}
	shares = slices.Clone(shares)
	slices.SortStableFunc(shares, func(a, b copySpec) int { return cmp.Compare(a.Bytes, b.Bytes) }) // the small ones first
	wanted := map[string]bool{}
	for _, sp := range shares {
		over := !sp.Expires.IsZero() && time.Now().After(sp.Expires)
		if (sp.Why == "" || sp.Hold) && !over && !conf.Skip[sp.Token] {
			wanted[sp.ID] = true
			t.tendOne(conf, sp, running, away)
			continue
		}
		why := sp.Why
		if conf.Skip[sp.Token] {
			why = "it was stopped here (tshare peer copy " + sp.ID + " brings it back)"
		} else if over {
			why = "it has expired"
		}
		t.set(sp, "no", "", why)
	}
	// what isn't shared there any more goes, once that is certain
	des, _ := os.ReadDir(peerPath("copies", t.peer.ID))
	for _, de := range des {
		if id := de.Name(); de.IsDir() && !wanted[id] {
			t.drop(id, running)
		}
	}
}

// tendOne does the next thing one share needs.
func (t *peerTaker) tendOne(conf peerConf, sp copySpec, running map[string]stateRec, away bool) {
	d := t.dir(sp.ID)
	have, _, synced := d.load()
	if sp.Hold { // nothing new about it can be had now: what is here stays
		if !synced {
			t.set(sp, "no", "", sp.Why)
			return
		}
		was := have
		was.Up = sp.Up
		sp = was
	}
	r, up := running[sp.ID]
	app := len(sp.App) > 0

	t.mu.Lock()
	since := t.down[sp.ID]
	busy := t.busy[sp.ID]
	free, again := !busy && len(t.busy) < copiesAtOnce(sp.Bytes), t.again[sp.ID]
	t.mu.Unlock()
	gone := away || !since.IsZero() && time.Since(since) > awayTicks*peerTick

	want := synced && !conf.Paused && (!app || gone && conf.Apps)
	if up && !want {
		stopCopy(r)
		up = false
	}
	if app && !gone { // the first has it again: what changed here meanwhile is put by before it is copied over
		if to, err := d.keepChanges(sp.Title); err != nil {
			t.set(sp, "error", "", "its changes made here can't be put by, so it isn't copied over: "+err.Error())
			return
		} else if to != "" {
			log.Printf("%s was in use here while %s was away: what changed is in %s", sp.Title, t.peer.Name, to)
			noteChanged(to, sp.Title)
		}
	}

	// served, or started again if it is another share now
	if want {
		mark := specPrint(have)
		if up {
			if b, _ := os.ReadFile(d.at("running")); string(b) != mark && !gone {
				stopCopy(r)
				up = false
			}
		}
		if !up && time.Now().After(again) && !(app && busy) { // (not from a folder that is being written)
			rec, err := t.launch(d, have, mark)
			if err != nil {
				t.mu.Lock()
				t.again[sp.ID] = time.Now().Add(6 * peerTick)
				t.mu.Unlock()
				log.Printf("%s can't be served here: %v", sp.Title, err)
				t.set(sp, "error", "", "it can't be served here: "+err.Error())
				return
			}
			r, up = rec, true
		}
	}

	stale := !synced || have.Hash != sp.Hash || specPrint(have) != specPrint(sp)
	if stale && !gone && !(app && up) && free && time.Now().After(again) {
		t.mu.Lock()
		t.busy[sp.ID] = true
		t.mu.Unlock()
		go t.sync(d, sp)
	}

	t.mu.Lock()
	copying := t.busy[sp.ID]
	t.mu.Unlock()
	switch {
	case up:
		note := ""
		if app {
			note = "in place of " + t.peer.Name
		}
		t.set(sp, "up", r.URL, note)
	case copying: // sync says how far it is
	case !synced && away:
		t.set(sp, "error", "", t.peer.Name+" went away before all of it was here")
	case !synced && !time.Now().After(again): // sync has said what is wrong
	case !synced:
		t.set(sp, "copying", "", "")
	case conf.Paused:
		t.set(sp, "no", "", "copies are off after a panic here: tshare peer resume")
	case app && !conf.Apps:
		t.set(sp, "no", "", "another machine's apps aren't started here: tshare peer apps on")
	case app && !haveCommand(d, sp):
		t.set(sp, "error", "", sp.App[0]+" isn't installed here, so it couldn't be started")
	case app:
		t.set(sp, "ready", "", "starts here when "+t.peer.Name+" is away")
	}
}

// copiesAtOnce: two big ones don't keep a small one waiting.
func copiesAtOnce(size int64) int {
	if size < 100<<20 {
		return 4
	}
	return 2
}

func haveCommand(d copyDir, sp copySpec) bool {
	_, err := exec.LookPath(appCommand(d, sp)[0])
	return err == nil
}

// appCommand is the app's command with its folder where it is here.
func appCommand(d copyDir, sp copySpec) (out []string) {
	for _, a := range sp.App {
		if rest, inside := strings.CutPrefix(a, "\x00"); inside {
			a = d.paths(sp)[0] + rest
		}
		out = append(out, a)
	}
	return out
}

func (t *peerTaker) sync(d copyDir, sp copySpec) {
	var last time.Time
	var mu sync.Mutex
	note, err := d.sync(t.ctx, t.remote, sp, func(done, total int64) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) > 200*time.Millisecond {
			last = time.Now()
			t.mu.Lock()
			if st := t.status[sp.ID]; st.State != "up" { // an older copy may be up meanwhile
				t.status[sp.ID] = copyStatus{ID: sp.ID, Title: sp.Title, State: "copying", Done: done, Total: total}
			}
			t.mu.Unlock()
		}
	})
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.busy, sp.ID)
	if err != nil && t.ctx.Err() == nil {
		t.again[sp.ID] = time.Now().Add(2 * peerTick)
		if st := t.status[sp.ID]; st.State != "up" {
			t.status[sp.ID] = copyStatus{ID: sp.ID, Title: sp.Title, State: "error", Note: "not copied yet: " + err.Error()}
		}
	} else if note != "" {
		log.Printf("%s: %s", sp.Title, note)
	}
}

// specPrint tells one way of serving a share from another: when it changes, the
// copy is started again. A single file's page names its size.
func specPrint(sp copySpec) string {
	x := copySpec{Token: sp.Token, Mode: sp.Mode, Flags: ownFlags(sp.Flags), Password: sp.Password, Expires: sp.Expires,
		Index: sp.Index, App: sp.App, Port: sp.Port}
	if sp.Mode == "file" {
		x.Hash = sp.Hash
	}
	for _, r := range sp.Roots {
		x.Roots = append(x.Roots, copyRoot{Base: r.Base})
	}
	b, _ := json.Marshal(x)
	return pinOf(b)
}

// launch serves a copy, as an ordinary share of this machine.
func (t *peerTaker) launch(d copyDir, sp copySpec, mark string) (stateRec, error) {
	var args []string
	if len(sp.App) > 0 {
		args = append(args, "run", "--dir", d.paths(sp)[0])
		if sp.Port > 0 {
			args = append(args, "--port", strconv.Itoa(sp.Port))
		}
	}
	args = append(args, ownFlags(sp.Flags)...)
	args = append(args, "--no-config", "--no-lan", "--__token", sp.Token, "--__copy", t.copyMark(sp.ID))
	if sp.Expires.IsZero() {
		args = append(args, "-e", "never")
	} else {
		args = append(args, "--__expires", sp.Expires.Format(time.RFC3339))
	}
	if len(sp.App) > 0 {
		args = append(append(args, "--"), appCommand(d, sp)...)
		if err := os.WriteFile(d.at("ran"), nil, 0o600); err != nil {
			return stateRec{}, err
		}
	} else {
		args = append(args, d.paths(sp)...)
	}
	rec, err := launchShareEnv(args, "TSHARE_PASSWORD="+sp.Password)
	if err == nil {
		os.WriteFile(d.at("running"), []byte(mark), 0o600)
	}
	return rec, err
}

func stopCopy(r stateRec) {
	if _, err := runSelf(40*time.Second, "rm", r.ID); err != nil {
		log.Printf("stopping the copy %s: %v", r.ID, err)
	}
}

// drop ends a copy and takes its files away, but for what an app wrote here.
func (t *peerTaker) drop(id string, running map[string]stateRec) {
	t.mu.Lock()
	busy := t.busy[id]
	t.mu.Unlock()
	if busy {
		return // the next look
	}
	if r, up := running[id]; up {
		stopCopy(r)
	}
	d := t.dir(id)
	sp, _, _ := d.load()
	if to, err := d.keepChanges(cmp.Or(sp.Title, id)); err != nil {
		log.Printf("%s: what changed here can't be put by, so the copy stays in %s: %v", sp.Title, d, err)
		return
	} else if to != "" {
		noteChanged(to, cmp.Or(sp.Title, id))
	}
	os.RemoveAll(string(d))
	t.mu.Lock()
	delete(t.status, id)
	t.mu.Unlock()
}

// end is the pairing's: everything from that machine goes.
func (t *peerTaker) end() {
	t.stop()
	running := map[string]stateRec{}
	for _, r := range loadStates() {
		if peer, id, _ := copyFrom(r.CopyOf); peer == t.peer.ID && recAlive(r) {
			running[id] = r
		}
	}
	for i := 0; i < 100; i++ { // a copy under way stops first
		t.mu.Lock()
		busy := len(t.busy)
		t.mu.Unlock()
		if busy == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	des, _ := os.ReadDir(peerPath("copies", t.peer.ID))
	for _, de := range des {
		if de.IsDir() {
			t.drop(de.Name(), running)
		}
	}
	os.Remove(t.lastFile())
	os.Remove(peerPath("copies", t.peer.ID)) // if nothing had to stay
}

// noteChanged remembers where a share's changes were put by, until somebody
// has dealt with that folder.
func noteChanged(dir, title string) {
	noting.Lock()
	defer noting.Unlock()
	m := kept()
	m[dir] = title
	writeJSON(peerPath("changed.json"), m)
}

var noting sync.Mutex

// kept is the title of each folder with changes that are still there.
func kept() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(peerPath("changed.json")); err == nil {
		json.Unmarshal(b, &m)
	}
	for dir := range m {
		if _, err := os.Stat(dir); err != nil { // dealt with
			delete(m, dir)
		}
	}
	return m
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// ---------------------------------------------------------------------------
// bans, the same on both machines

// ownBans are the ones made here: those are told to the other machine.
func ownBans() []ban {
	out := []ban{}
	for _, b := range loadBans() {
		if b.From == "" {
			out = append(out, b)
		}
	}
	return out
}

// bansFrom takes over the other machine's, all of them each time: one that was
// lifted there is lifted here.
func bansFrom(name string, list []ban) {
	list = slices.DeleteFunc(slices.Clone(list), func(b ban) bool { return !b.Range.IsValid() || checkBan(b.Range) != nil })
	for i := range list {
		list[i].From = name
	}
	var was []ban
	for _, b := range loadBans() {
		if b.From == name {
			was = append(was, b)
		}
	}
	if len(was) == len(list) && (len(list) == 0 || sameJSON(was, list)) {
		return
	}
	changeBans(func(now []ban) []ban {
		now = slices.DeleteFunc(now, func(b ban) bool { return b.From == name })
		return append(now, list...)
	})
}

// ---------------------------------------------------------------------------
// the process that does it

// startPeers sees to it that `tshare peer run` runs, if there is anything to do.
func startPeers() {
	n := loadPeers()
	if len(n.Gives)+len(n.Takes)+len(n.Invites)+len(n.Left) == 0 {
		return
	}
	if f := peerLock(); f == nil {
		return // it does
	} else {
		f.Close()
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir := filepath.Join(filepath.Dir(stateDir()), "logs")
	os.MkdirAll(dir, 0o700)
	file := filepath.Join(dir, "peer.log")
	if fi, err := os.Stat(file); err == nil && fi.Size() > 1<<20 {
		os.Rename(file, file+".old")
	}
	out, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer out.Close()
	cmd := exec.Command(exe, "peer", "run")
	cmd.Dir, cmd.Stdout, cmd.Stderr = peerPath(), out, out
	cmd.Env = withoutEnv(withoutEnv(os.Environ(), daemonEnv), "TSHARE_PASSWORD") // whoever starts it: it is nobody's child
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// peerLock is held by the one process; nil while another has it.
func peerLock() *os.File {
	f, err := os.OpenFile(peerPath("lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil
	}
	return f
}

func peerRun() {
	lock := peerLock()
	if lock == nil {
		return
	}
	defer lock.Close()
	lock.Truncate(0)
	lock.WriteAt([]byte(strconv.Itoa(os.Getpid())), 0)
	os.Setenv("TSHARE_PEER", "1") // what it stops wasn't stopped by a person (peerStopped)
	log.SetFlags(log.LstdFlags)
	log.Printf("peer: started, pid %d", os.Getpid())
	g := &peerGiver{trees: map[string]*copyTree{}, seen: map[string]time.Time{}, peers: map[string]peerStatus{}, told: map[string]time.Time{}, born: time.Now()}
	takers := map[string]*peerTaker{}
	listening, me := "", programMark()
	for {
		began := time.Now()
		conf := loadPeers()
		conf.Invites = slices.DeleteFunc(conf.Invites, func(v peerInvite) bool { return began.After(v.Until) })
		var wg sync.WaitGroup
		if len(conf.Gives)+len(conf.Invites)+len(conf.Left) > 0 {
			err := g.listen(conf)
			if s := fmt.Sprint(err); err != nil && s != listening {
				log.Printf("peer: no peer can ask this machine yet: %v", err)
				listening = s
			}
			wg.Add(1)
			go func() { defer wg.Done(); g.look(conf) }()
			if left := g.goodbyes(conf.Left); len(left) < len(conf.Left) {
				changePeers(func(n *peerConf) error { n.Left = g.goodbyes(n.Left); return nil })
			}
		}
		for _, p := range conf.Takes {
			t := takers[p.ID]
			if t != nil && t.peer != p { // paired again
				t.stop()
				t = nil
			}
			if t == nil {
				t = newTaker(p)
				takers[p.ID] = t
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if !t.ask() {
					log.Printf("peer: %s has ended the pairing", p.Name)
					changePeers(func(n *peerConf) error {
						n.Takes = slices.DeleteFunc(n.Takes, func(q peerRec) bool { return q == p })
						n.forget()
						return nil
					})
					bansFrom(p.Name, nil)
					return
				}
				t.tend(conf)
			}()
		}
		wg.Wait()
		// pairings that are over, now or while nothing ran here
		conf = loadPeers()
		takes := func(id string) bool {
			return slices.ContainsFunc(conf.Takes, func(p peerRec) bool { return p.ID == id })
		}
		des, _ := os.ReadDir(peerPath("copies"))
		for _, de := range des {
			if id := de.Name(); !takes(id) {
				t := takers[id]
				if t == nil {
					t = newTaker(peerRec{ID: id})
				}
				t.end()
				delete(takers, id)
			}
		}
		writePeerReport(g, takers)
		if len(conf.Gives)+len(conf.Takes)+len(conf.Left) == 0 && !slices.ContainsFunc(conf.Invites, func(v peerInvite) bool { return time.Now().Before(v.Until) }) {
			log.Printf("peer: nothing to do any more")
			os.RemoveAll(peerPath("offers"))
			os.Remove(peerPath("status.json"))
			return
		}
		if now := programMark(); now != me && now != "" { // tshare was updated: go on as the new one
			if time.Sleep(time.Second); programMark() == now {
				if exe, err := os.Executable(); err == nil {
					log.Printf("peer: tshare was updated, starting the new one")
					syscall.Exec(exe, os.Args, os.Environ())
				}
			}
		}
		time.Sleep(max(peerTick-time.Since(began), peerTick/5))
	}
}

func programMark() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	fi, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	return fmt.Sprint(fi.Size(), fi.ModTime().UnixNano())
}

func writePeerReport(g *peerGiver, takers map[string]*peerTaker) {
	st := peerReport{Gives: map[string]peerStatus{}, Takes: map[string]*peerStatus{}, Shares: []copySpec{}}
	g.mu.Lock()
	for _, sp := range g.shares {
		sp.Password, sp.Roots, sp.App = "", nil, nil
		st.Shares = append(st.Shares, sp)
	}
	for id, p := range g.peers {
		st.Gives[id] = p
	}
	g.mu.Unlock()
	for id, t := range takers {
		t.mu.Lock()
		ps := &peerStatus{Seen: t.lastOK, Away: t.away(), Copies: t.copiesLocked()}
		if t.err != nil {
			ps.Error = t.err.Error()
		}
		st.Takes[id] = ps
		t.mu.Unlock()
	}
	writeJSON(peerPath("status.json"), st)
}

func loadPeerReport() (st peerReport) {
	if b, err := os.ReadFile(peerPath("status.json")); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

// ---------------------------------------------------------------------------
// where the rest of tshare meets this

// peerAlso is this share's address on the peer, "" if it has none.
func peerAlso(s *share) string {
	n := loadPeers()
	if len(n.Gives) == 0 || s.cfg.Local || s.cfg.copyOf != "" || n.Skip[s.token] {
		return ""
	}
	sp := s.copySpec()
	if sp.Why != "" || len(sp.App) > 0 && !n.Copy[s.token] {
		return ""
	}
	return linkAt(sp.URL, n.Gives[0].Host)
}

// peerLink is where a share's copy is: as the peer says, or, as long as it
// hasn't said, where it will be.
func peerLink(r stateRec) string {
	n := loadPeers()
	if len(n.Gives) == 0 || r.CopyOf != "" {
		return ""
	}
	st := loadPeerReport()
	for _, p := range n.Gives {
		for _, c := range st.Gives[p.ID].Copies {
			if c.ID == r.ID && c.Link != "" {
				return c.Link
			}
		}
	}
	return r.Also
}

// peerCheck is a line for tshare doctor, "" without a peer.
func peerCheck() (ok bool, line string) {
	n, st := loadPeers(), loadPeerReport()
	ok = true
	var parts []string
	say := func(what string, p peerRec, seen time.Time) {
		if time.Since(seen) > awayTicks*peerTick {
			ok = false
			what += " (not in touch)"
		}
		parts = append(parts, fmt.Sprintf(what, p.Name))
	}
	for _, p := range n.Gives {
		say("copies go to %s", p, st.Gives[p.ID].Seen)
	}
	for _, p := range n.Takes {
		var seen time.Time
		if s := st.Takes[p.ID]; s != nil {
			seen = s.Seen
		}
		say("copies come from %s", p, seen)
	}
	if len(parts) == 0 {
		return true, ""
	}
	return ok, "peer: " + strings.Join(parts, ", ") + " · tshare peer"
}

func linkAt(link, host string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	u.Host = host
	return u.String()
}

// peerEnded: a share was stopped on purpose, so its copies end too.
func peerEnded(id string) {
	if id == "" {
		os.RemoveAll(peerPath("offers"))
		return
	}
	os.Remove(offerFile(id))
}

// peerStopped: somebody stopped a copy here. It stays stopped.
func peerStopped(r stateRec) {
	if r.CopyOf == "" || os.Getenv("TSHARE_PEER") != "" {
		return
	}
	_, id, name := copyFrom(r.CopyOf)
	if changePeers(func(n *peerConf) error {
		if n.Skip == nil {
			n.Skip = map[string]bool{}
		}
		n.Skip[r.Token] = true
		return nil
	}) == nil {
		fmt.Printf("    it was a copy from %s, and stays off here: tshare peer copy %s brings it back\n", name, id)
	}
}

// peerPanicked: nothing shared here is offered any more, and no copy is served.
func peerPanicked() {
	os.RemoveAll(peerPath("offers"))
	if len(loadPeers().Takes) > 0 {
		changePeers(func(n *peerConf) error { n.Paused = true; return nil })
		fmt.Println("  ✓ copies from another machine stay off: tshare peer resume turns them on again")
	}
}

// ---------------------------------------------------------------------------
// tshare peer …

func cmdPeer(args []string) {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	var err error
	switch sub {
	case "", "status", "ls", "--json":
		peerShow(sub == "--json" || slices.Contains(args, "--json"))
	case "add":
		err = peerAdd()
	case "join":
		err = peerJoinTo(args)
	case "copy", "skip":
		err = peerChoose(sub == "copy", args)
	case "apps":
		if len(args) != 1 || args[0] != "on" && args[0] != "off" {
			err = errors.New("tshare peer apps on, or off: whether another machine's apps may be started here")
			break
		}
		if err = changePeers(func(n *peerConf) error { n.Apps = args[0] == "on"; return nil }); err == nil {
			fmt.Printf("  ✓ another machine's apps are %s\n", map[string]string{"on": "started here while it is away", "off": "not started here"}[args[0]])
		}
	case "resume":
		if err = changePeers(func(n *peerConf) error { n.Paused = false; return nil }); err == nil {
			startPeers()
			fmt.Println("  ✓ copies are served here again")
		}
	case "remove", "rm":
		err = peerRemove(args)
	case "run":
		peerRun()
	default:
		err = fmt.Errorf("there is no `tshare peer %s` (tshare help peer)", sub)
	}
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

func peerAdd() error {
	host, addr, err := tailnetSelf()
	if err != nil {
		return fmt.Errorf("tailscale not ready: %v", err)
	}
	secret := randToken(24)
	var conf peerConf
	err = changePeers(func(n *peerConf) error {
		if err := n.born(strings.Split(host, ".")[0]); err != nil {
			return err
		}
		n.Invites = []peerInvite{{Hash: hashKey(secret), Until: time.Now().Add(inviteFor)}} // the last one made is the one that counts
		conf = *n
		return nil
	})
	if err != nil {
		return err
	}
	startPeers()
	at := net.JoinHostPort(addr, strconv.Itoa(conf.Port))
	up := false
	for end, i := time.Now().Add(peerTick+5*time.Second), 1; !up && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if i++; i%20 == 0 {
			startPeers() // one that was just ending may have been in the way
		}
		if c, err := net.DialTimeout("tcp", at, time.Second); err == nil {
			c.Close()
			up = true
		}
	}
	if !up {
		return fmt.Errorf("a peer couldn't reach this machine at %s: see %s", at, filepath.Join(filepath.Dir(stateDir()), "logs", "peer.log"))
	}
	fmt.Printf("\n  On the other machine (same tailnet, tshare installed), run:\n\n    tshare peer join %s\n\n", peerCode{at, conf.pin(), secret})
	fmt.Println("  Good once, for ten minutes. Whoever runs it gets a copy of everything you share.")
	if fi, err := os.Stdout.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	fmt.Print("  Waiting for it… (Ctrl-C is fine: the code stays good) ")
	for had := len(conf.Gives); time.Now().Before(conf.Invites[0].Until); time.Sleep(300 * time.Millisecond) {
		if n := loadPeers(); len(n.Gives) > had || len(n.Invites) == 0 {
			fmt.Printf("\n  ✓ %s keeps copies from now on. What it has: tshare peer\n\n", n.Gives[len(n.Gives)-1].Name)
			peerAtLogin()
			return nil
		}
	}
	fmt.Println("\n  the code has run out")
	return nil
}

func peerJoinTo(args []string) error {
	apps := slices.Contains(args, "--apps")
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--apps" })
	if len(args) != 1 {
		return errors.New("tshare peer join <code>: the code is what `tshare peer add` prints on the other machine")
	}
	code, err := parsePeerCode(args[0])
	if err != nil {
		return err
	}
	host, _, err := tailnetSelf()
	if err != nil {
		return fmt.Errorf("tailscale not ready: %v", err)
	}
	var me peerConf
	if err := changePeers(func(n *peerConf) error {
		err := n.born(strings.Split(host, ".")[0])
		me = *n
		return err
	}); err != nil {
		return err
	}
	b, _ := json.Marshal(peerJoin{Secret: code.Secret, ID: me.ID, Name: me.Name, Host: host})
	client := peerClient(code.Pin)
	resp, err := client.Post("https://"+code.Addr+"/join", "application/json", bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("the other machine doesn't answer: %v\n  is Tailscale up on both, and do your tailnet's access rules let this one reach it?", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return errors.New(strings.TrimSpace(string(b)))
	}
	var first peerJoin
	if err := json.NewDecoder(resp.Body).Decode(&first); err != nil || !filepath.IsLocal(first.ID) || strings.Contains(first.ID, "/") {
		return fmt.Errorf("the other machine's answer makes no sense: %v", err)
	}
	p := peerRec{ID: first.ID, Name: peerName(first.Name), Host: first.Host, Addr: code.Addr, Pin: code.Pin, Key: first.Key, Since: time.Now().Round(0)}
	if err := changePeers(func(n *peerConf) error {
		n.Takes = append(slices.DeleteFunc(n.Takes, func(q peerRec) bool { return q.ID == p.ID }), p)
		n.Apps, n.Paused = n.Apps || apps, false
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("  ✓ this machine keeps copies of what %s shares\n", p.Name)
	peerAtLogin()
	startPeers()
	for end := time.Now().Add(peerTick + 10*time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		startPeers()
		if st := loadPeerReport().Takes[p.ID]; st != nil && !st.Seen.IsZero() && !slices.ContainsFunc(st.Copies, func(c copyStatus) bool { return c.State == "copying" }) {
			break
		}
	}
	peerShow(false)
	return nil
}

// peerAtLogin: after a restart something has to start this again.
func peerAtLogin() {
	switch {
	case loginAgent != nil && loginAgent.Installed():
	case runtime.GOOS != "darwin" || loginAgent == nil:
		fmt.Println("  ⚠ to go on after a restart, run `tshare resume` at login (systemd --user, .profile, …)")
	default:
		if err := loginAgent.Install(); err != nil {
			fmt.Printf("  ⚠ to go on after a restart it needs the login agent, and installing that failed: %v\n", err)
			return
		}
		fmt.Println("  ✓ installed the login agent, so this goes on after a restart (undo: tshare agent uninstall)")
	}
}

// peerChoose is copy and skip: for shares of this machine, or copies on it.
func peerChoose(yes bool, args []string) error {
	word := map[bool]string{true: "copy", false: "skip"}[yes]
	if len(args) == 0 {
		return fmt.Errorf("tshare peer %s <share>: by name or id, as tshare peer lists them", word)
	}
	var all []stateRec
	listed, never := map[string]bool{}, map[string]string{} // why one can't be copied by saying so here
	st := loadPeerReport()
	for _, sp := range st.Shares {
		all, listed[sp.ID] = append(all, stateRec{ID: sp.ID, Token: sp.Token, Title: sp.Title, URL: sp.URL}), true
		if sp.Why != "" && !sp.Ask && !sp.Hold {
			never[sp.ID] = sp.Why
		}
	}
	for _, r := range loadStates() { // shared a moment ago
		if r.CopyOf == "" && !r.Local && !listed[r.ID] {
			all = append(all, r)
		}
	}
	for _, p := range loadPeers().Takes {
		var there []copySpec
		if b, err := os.ReadFile(peerPath("copies", p.ID, "last.json")); err == nil {
			json.Unmarshal(b, &there)
		}
		for _, sp := range there {
			if sp.Ask {
				never[sp.ID] = "that is for " + p.Name + " to say: run this there"
			} else if sp.Why != "" && !sp.Hold {
				never[sp.ID] = sp.Why
			}
			all = append(all, stateRec{ID: sp.ID, Token: sp.Token, Title: sp.Title, URL: sp.URL})
		}
	}
	var picked []stateRec
	for _, a := range args {
		r, err := oneShare(all, a)
		if err != nil {
			return err
		}
		if why := never[r.ID]; yes && why != "" {
			return fmt.Errorf("%s can't be copied: %s", cmp.Or(r.Title, r.ID), why)
		}
		picked = append(picked, r)
	}
	err := changePeers(func(n *peerConf) error {
		if n.Copy == nil {
			n.Copy = map[string]bool{}
		}
		if n.Skip == nil {
			n.Skip = map[string]bool{}
		}
		for _, r := range picked {
			delete(n.Copy, r.Token)
			delete(n.Skip, r.Token)
			if yes {
				n.Copy[r.Token] = true
			} else {
				n.Skip[r.Token] = true
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	startPeers()
	for _, r := range picked {
		if yes {
			fmt.Printf("  ✓ %s is copied from now on (tshare peer shows how far it is)\n", cmp.Or(r.Title, r.ID))
		} else {
			fmt.Printf("  ✓ %s isn't copied any more, and its copy goes\n", cmp.Or(r.Title, r.ID))
		}
	}
	return nil
}

func peerRemove(args []string) error {
	n := loadPeers()
	all := append(slices.Clone(n.Gives), n.Takes...)
	if len(all) == 0 {
		return errors.New("there is no peer (tshare peer add makes one)")
	}
	pick := all[0]
	if len(args) > 0 || len(all) > 1 {
		i := slices.IndexFunc(all, func(p peerRec) bool { return len(args) > 0 && strings.EqualFold(p.Name, args[0]) })
		if i < 0 {
			var names []string
			for _, p := range all {
				names = append(names, p.Name)
			}
			return fmt.Errorf("which one? tshare peer remove %s", strings.Join(slices.Compact(names), " | "))
		}
		pick = all[i]
	}
	gone := func(p peerRec) bool { return p.ID == pick.ID }
	took := slices.IndexFunc(n.Takes, gone)
	heard := false
	if took >= 0 { // the first is told, if it is there
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		r := &peerRemote{peer: n.Takes[took], client: peerClient(n.Takes[took].Pin)}
		if resp, err := r.do(ctx, "POST", "/leave", nil, 0); err == nil {
			resp.Body.Close()
			heard = true
		} else {
			heard = errors.Is(err, errUnpaired)
		}
		cancel()
	}
	if err := changePeers(func(n *peerConf) error {
		for _, p := range n.Gives {
			if gone(p) {
				p.Since = time.Now()
				n.Left = append(n.Left, p)
			}
		}
		n.Gives, n.Takes = slices.DeleteFunc(n.Gives, gone), slices.DeleteFunc(n.Takes, gone)
		n.forget()
		return nil
	}); err != nil {
		return err
	}
	bansFrom(pick.Name, nil)
	if took < 0 {
		startPeers() // to tell it
	}
	if took >= 0 {
		// the process that runs sees it within a tick; if none does, it is done here
		if f := peerLock(); f != nil {
			f.Close()
			os.Setenv("TSHARE_PEER", "1") // it isn't the single share that isn't wanted (peerStopped)
			newTaker(pick).end()
		}
		fmt.Printf("  ✓ no more copies from %s: the ones here are stopped and deleted\n", pick.Name)
		if !heard {
			fmt.Printf("    it doesn't answer now, so tell it there:  tshare peer remove %s\n", n.Name)
		}
	} else {
		fmt.Printf("  ✓ %s gets no more copies. Those it has are stopped and deleted there as soon as it asks again\n", pick.Name)
	}
	return nil
}

func peerShow(asJSON bool) {
	n, st := loadPeers(), loadPeerReport()
	if asJSON {
		type peer struct {
			Name  string    `json:"name"`
			Host  string    `json:"host"`
			Since time.Time `json:"since"`
			peerStatus
		}
		out := struct {
			Name    string            `json:"name"`
			Shares  []copySpec        `json:"shares"`
			Gives   []peer            `json:"copies_go_to"`
			Takes   []peer            `json:"copies_come_from"`
			Changed map[string]string `json:"changed,omitempty"`
		}{Name: n.Name, Shares: st.Shares, Gives: []peer{}, Takes: []peer{}, Changed: kept()}
		for _, p := range n.Gives {
			out.Gives = append(out.Gives, peer{p.Name, p.Host, p.Since, st.Gives[p.ID]})
		}
		for _, p := range n.Takes {
			x := peer{Name: p.Name, Host: p.Host, Since: p.Since}
			if s := st.Takes[p.ID]; s != nil {
				x.peerStatus = *s
			}
			out.Takes = append(out.Takes, x)
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(n.Gives)+len(n.Takes) == 0 {
		fmt.Println("  no peer. With one, your links have a double on another machine of your tailnet,")
		fmt.Println("  which works while this one is asleep or offline:  tshare peer add")
		return
	}
	if f := peerLock(); f != nil {
		f.Close()
		startPeers()
	}
	ago := func(t time.Time) string {
		if t.IsZero() {
			return "not seen yet"
		}
		if d := time.Since(t); d < awayTicks*peerTick {
			return "in touch"
		} else {
			return "last seen " + humanDur(d) + " ago"
		}
	}
	mark := map[string]string{"up": "✓", "ready": "✓", "copying": "⇣", "error": "✗", "no": "·"}
	line := func(c copyStatus) {
		text := c.Note
		switch c.State {
		case "up":
			text = c.Link
			if c.Note != "" {
				text += "  (" + c.Note + ")"
			}
		case "copying":
			text = "being copied"
			if c.Total > 0 {
				text += fmt.Sprintf(": %d%% of %s", c.Done*100/c.Total, humanSize(c.Total))
			}
		case "ready":
			text = "copied; " + c.Note
		}
		fmt.Printf("    %s %-22s %s\n", mark[c.State], shorten(c.Title, 22), text)
	}
	for _, p := range n.Gives {
		ps := st.Gives[p.ID]
		fmt.Printf("\n  copies go to %s · %s\n", p.Name, ago(ps.Seen))
		there := map[string]copyStatus{}
		for _, c := range ps.Copies {
			there[c.ID] = c
		}
		for _, sp := range st.Shares {
			c, ok := there[sp.ID]
			switch {
			case sp.Why != "":
				c = copyStatus{State: "no", Note: sp.Why}
			case !ok:
				c = copyStatus{State: "copying"}
			}
			c.Title = sp.Title
			line(c)
		}
		if len(st.Shares) == 0 {
			fmt.Println("    nothing is shared here now")
		}
	}
	for _, p := range n.Takes {
		ps := st.Takes[p.ID]
		if ps == nil {
			ps = &peerStatus{}
		}
		fmt.Printf("\n  copies come from %s · %s\n", p.Name, ago(ps.Seen))
		if ps.Away {
			fmt.Printf("    it is away: its shares are up here (%s)\n", cmp.Or(ps.Error, "no answer"))
		}
		for _, c := range ps.Copies {
			line(c)
		}
		if len(ps.Copies) == 0 {
			fmt.Println("    nothing is shared there now")
		}
	}
	changed := kept()
	dirs := make([]string, 0, len(changed))
	for dir := range changed {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		fmt.Printf("\n  ⚠ %s was changed here while the first machine was away. What changed: %s\n", changed[dir], dir)
		fmt.Println("    take over there what you need, then delete that folder")
	}
	fmt.Println("\n  tshare peer copy|skip <share> · remove · add another")
}
