//go:build unix

package main

// No answer for strangers. Whoever asks for an address that isn't a share's
// gets nothing back: no 404, no error page, no header that says what runs
// here. The connection just ends.
//
// Most of them never reach a share. Behind Tailscale a wrong address is
// answered by Tailscale itself, with a 404 of its own, because nothing is
// mounted there. So one of the running shares also takes the root of the node
// and lets everything that isn't a share's fall silent: the guard.
//
// What stays visible is Tailscale's own doing, before a request gets here: the
// TLS handshake, with the node's name in its certificate, and the refusal of
// requests that aren't HTTP.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const holdFor = 5 * time.Minute

var (
	held      = make(chan struct{}, 256) // requests left waiting, at most
	letGo     = make(chan struct{})      // closed when the share ends: they are let go
	letGoOnce sync.Once
)

func stopHolding() { letGoOnce.Do(func() { close(letGo) }) }

// silence ends a request without an answer. It doesn't return.
//
// A visitor who is connected to us just loses the connection. One who comes
// through Tailscale would get its error page for that ("502"), so there an
// answer is begun and broken off: a proxy that has lost the rest of an answer
// can only drop the connection too, and none of what it had is sent on. A HEAD
// request has no rest to lose: it is left waiting until the visitor gives up.
func silence(w http.ResponseWriter, r *http.Request) {
	if !remoteIsLoopback(r.RemoteAddr) || r.Header.Get("X-Forwarded-For") == "" {
		panic(http.ErrAbortHandler)
	}
	if r.Method == http.MethodHead || r.Method == "PRI" { // (PRI: HTTP/2 without TLS, which is how Tailscale passes gRPC on)
		select {
		case held <- struct{}{}:
			t := time.NewTimer(holdFor)
			select {
			case <-r.Context().Done():
			case <-t.C:
			case <-letGo:
			}
			t.Stop()
			<-held
		default:
		}
		panic(http.ErrAbortHandler)
	}
	h := w.Header()
	clear(h)
	h.Set("Content-Length", "1")
	w.WriteHeader(http.StatusOK)
	http.NewResponseController(w).Flush()
	panic(http.ErrAbortHandler)
}

// probing: nobody follows a link to this. It is what scanners ask of every
// address they find — the files that give a server away. Where one isn't
// there, that isn't said either.
func probing(p string) bool {
	for i, seg := range strings.Split(strings.ToLower(strings.TrimPrefix(p, "/")), "/") {
		switch {
		case seg == "":
			continue
		case seg[0] == '.' && seg != "." && seg != ".well-known" && seg != ".cpr": // (.cpr: copyparty's own files)
			if i == 0 || seg == ".." || strings.HasPrefix(seg, ".env") || strings.HasPrefix(seg, ".git") ||
				probeNames[seg] {
				return true
			}
		case strings.HasPrefix(seg, "wp-") || probeNames[seg]:
			return true
		}
		switch path.Ext(seg) {
		case ".php", ".asp", ".aspx", ".jsp", ".cgi", ".env":
			return true
		}
	}
	return false
}

var probeNames = map[string]bool{
	".aws": true, ".ssh": true, ".svn": true, ".hg": true, ".ds_store": true, ".htaccess": true, ".htpasswd": true,
	"cgi-bin": true, "phpmyadmin": true, "phpunit": true, "actuator": true, "boaform": true, "hnap1": true,
	"_ignition": true, "server-status": true, "geoserver": true, "id_rsa": true,
}

// asked by every browser and every app that shows a link's preview, of the
// host and not of the page: no guess.
var alwaysAsked = map[string]bool{"": true, "favicon.ico": true, "favicon.png": true, "favicon.svg": true, "robots.txt": true,
	"sitemap.xml": true, "manifest.json": true, "site.webmanifest": true, "sw.js": true, ".well-known": true,
	"apple-touch-icon.png": true, "apple-touch-icon-precomposed.png": true, "apple-app-site-association": true, "browserconfig.xml": true}

// wrongAddress counts an address that isn't there. What is counted is the
// first part of it, where a share's secret would be: a tab that was left open
// on a share that has ended asks for many things under one old address.
func (s *share) wrongAddress(r *http.Request, viaTailscale, desktop bool) {
	if r.Header.Get("Tailscale-User-Login") != "" && viaTailscale && remoteIsLoopback(r.RemoteAddr) {
		return // somebody of the owner's own tailnet
	}
	seg, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if alwaysAsked[strings.ToLower(seg)] {
		return
	}
	s.guess(visitorAddr(r, viaTailscale), guessAddress, seg, desktop)
}

// ---------------------------------------------------------------------------
// the guard

// guard is a share's part in keeping the root of the node. Every share on the
// same HTTPS port waits for one lock; whoever has it answers — with nothing —
// for every address no share is at. When that share ends, or is killed, the
// next one has the lock at once, takes the same port again and goes on: the
// mount in Tailscale stays as it is.
//
// The root is only taken where it is free. A --root share, a room, Uptime
// Kuma or something of the owner's own goes there instead, and the guard comes
// back when it is gone.
type guard struct {
	s      *share
	mu     sync.Mutex
	file   *os.File // the lock, once it is ours
	ln     net.Listener
	port   int
	was    int       // the port of the guard before, if that couldn't be had again
	up     bool      // the root is ours
	looked time.Time // when Tailscale was last asked…
	shares string    // …and which shares there were
	closed bool
	done   chan struct{}
}

const (
	guardTick = 3 * time.Second // how soon the guard sees that the root was taken or left
	guardLook = time.Minute     // how often Tailscale itself is asked
)

// guardRec is what the lock file says: which port the guard is on.
type guardRec struct {
	Port int    `json:"port"`
	ID   string `json:"id"` // the share that keeps it
}

func guardFile(httpsPort int) string {
	d := filepath.Join(filepath.Dir(stateDir()), "guard")
	os.MkdirAll(d, 0o700)
	return filepath.Join(d, strconv.Itoa(httpsPort)+".json")
}

func guardOn(httpsPort int) (rec guardRec) {
	if b, err := os.ReadFile(guardFile(httpsPort)); err == nil {
		json.Unmarshal(b, &rec)
	}
	return rec
}

func localTarget(port int) string { return "http://127.0.0.1:" + strconv.Itoa(port) }

// isGuard: this mount at the root is the guard's, which makes way for a share.
func isGuard(httpsPort int, target string) bool {
	p := guardOn(httpsPort).Port
	return p > 0 && target == localTarget(p)
}

// sharesOn is which shares there are on this HTTPS port, dead ones marked, and
// the live one that has the root, or "".
func sharesOn(httpsPort int) (all, root string) {
	for _, r := range loadStates() {
		if r.HTTPSPort != httpsPort || r.Local {
			continue
		}
		up := recAlive(r)
		all += fmt.Sprint(r.ID, up, " ")
		if r.RootMount && up {
			root = r.ID
		}
	}
	return all, root
}

func (g *guard) run() {
	f, err := os.OpenFile(guardFile(g.s.cfg.HTTPSPort), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return
	}
	if flockWait(f) != nil || !g.take(f) { // waits for as long as another share has it
		f.Close()
		return
	}
	for {
		g.tend()
		select {
		case <-g.done:
			return
		case <-time.After(guardTick):
		}
	}
}

// take makes this share the one that keeps the guard.
func (g *guard) take(f *os.File) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	was := guardOn(g.s.cfg.HTTPSPort).Port
	ln, err := guardListen(was)
	if err != nil {
		return false
	}
	g.was = was
	g.file, g.ln, g.port = f, ln, ln.Addr().(*net.TCPAddr).Port
	b, _ := json.Marshal(guardRec{Port: g.port, ID: g.s.id})
	f.Truncate(0) // written in place: the lock is on this file, not on its name
	f.WriteAt(b, 0)
	srv := &http.Server{Handler: http.HandlerFunc(g.stranger), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(ln)
	return true
}

// guardListen takes the guard's port: the one it always had, or a new one. It
// is not one of those the system hands out: should every share be killed at
// once, the root still leads to this port, and no other program should ever
// find itself on it, in front of the whole internet.
func guardListen(port int) (net.Listener, error) {
	var ln net.Listener
	err := error(syscall.EADDRINUSE)
	for try := 0; try < 50 && err != nil; try++ {
		if port == 0 || try > 0 {
			port = 20000 + rand.IntN(12000)
		}
		ln, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	}
	return ln, err
}

func (g *guard) stranger(w http.ResponseWriter, r *http.Request) {
	if !bouncer.banned(visitorAddr(r, true)) {
		g.s.wrongAddress(r, true, false)
	}
	silence(w, r)
}

// tend sees to it that the root leads here, unless something else is there.
func (g *guard) tend() {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.s.cfg
	if g.closed {
		return
	}
	shares, root := sharesOn(c.HTTPSPort)
	if root != "" {
		g.up, g.looked = false, time.Time{} // look again as soon as it is gone
		return
	}
	if shares == g.shares && time.Since(g.looked) < guardLook {
		return
	}
	g.shares = shares // one that came and went may have had the root
	st, err := tsServing(c)
	if err != nil {
		g.looked = time.Now()
		return
	}
	g.looked = time.Now()
	to, there := st.mounts()[strconv.Itoa(c.HTTPSPort)+"/"]
	switch {
	case there && to == localTarget(g.port):
		g.up = true
		return
	case there && to != localTarget(g.was) && (to == "" || proxyAnswers(to)):
		g.up = false // the owner's own: it stays
		return
	}
	// Public if the port is: `tailscale serve` on a port with Funnel on would
	// turn Funnel off for every link there.
	mc := &config{Tailnet: !st.public(c.HTTPSPort), HTTPSPort: c.HTTPSPort, TSBin: c.TSBin}
	if out, err := tsMount(mc, "", g.port); err != nil {
		g.up = false
		if !c.Quiet {
			log.Printf("warn: wrong addresses are still answered by Tailscale (404): %s", strings.TrimSpace(out))
		}
		return
	}
	g.up = true
}

// close hands the guard on with the share that kept it: to the next share, or
// to nobody, and then the root is given back. The share's own record is gone
// by now, so that of two that end together the last one sees that it is.
func (g *guard) close() {
	if g == nil {
		return
	}
	c := g.s.cfg
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	close(g.done)
	next, port := nextGuard(g.s.id, c.HTTPSPort), g.port
	if g.file == nil { // it was never ours…
		if next {
			return
		}
		f, err := os.OpenFile(guardFile(c.HTTPSPort), os.O_RDWR, 0o600)
		if err != nil {
			return
		}
		defer f.Close()
		// …but whoever had it may have left it to us a moment ago
		for end := time.Now().Add(2 * time.Second); syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil; {
			if time.Now().After(end) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		port = guardOn(c.HTTPSPort).Port
	} else {
		defer g.file.Close()
		defer g.ln.Close()
	}
	if next || port == 0 {
		return
	}
	if st, err := tsServing(c); err == nil && st.mounts()[strconv.Itoa(c.HTTPSPort)+"/"] == localTarget(port) {
		tsUnmount(&config{Tailnet: !st.public(c.HTTPSPort), HTTPSPort: c.HTTPSPort, TSBin: c.TSBin}, "")
	}
	b, _ := json.Marshal(guardRec{Port: port}) // nobody's, but the port is kept for the next
	os.WriteFile(guardFile(c.HTTPSPort), b, 0o600)
}

// releaseGuard gives the root back for shares that are gone and couldn't.
// mounts is what Tailscale said it serves, if it was asked.
func releaseGuard(c *config, mounts map[string]string, known bool) {
	if guardOn(c.HTTPSPort).Port == 0 || nextGuard("", c.HTTPSPort) {
		return
	}
	if !known {
		mounts, _ = tsMounted(c)
	}
	to, there := mounts[strconv.Itoa(c.HTTPSPort)+"/"]
	if !there || !isGuard(c.HTTPSPort, to) {
		return
	}
	for try := 0; try < 20; try++ { // killed a moment ago, its port may take one to close
		if !proxyAnswers(to) {
			tsUnmount(c, "")
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// nextGuard: a live share, other than this one, that keeps the guard or will.
func nextGuard(id string, httpsPort int) bool {
	for _, r := range loadStates() {
		if r.Guard && r.ID != id && r.HTTPSPort == httpsPort && recAlive(r) {
			return true
		}
	}
	return false
}

type checkLine struct {
	ok   bool
	text string
}

// portLines is what `tshare doctor` says about the HTTPS ports shares are on:
// whether wrong addresses are ignored there, and whether public links are.
func portLines() (out []checkLine) {
	ports, public := map[int]bool{}, map[int][]string{}
	for _, r := range loadStates() {
		if r.Local || !recAlive(r) {
			continue
		}
		ports[r.HTTPSPort] = true
		if !r.Tailnet {
			public[r.HTTPSPort] = append(public[r.HTTPSPort], r.ID)
		}
	}
	if len(ports) == 0 {
		ports[443] = true
	}
	for _, p := range []int{443, 8443, 10000} { // all that Funnel has
		if !ports[p] {
			continue
		}
		on := ""
		if len(ports) > 1 || p != 443 {
			on = fmt.Sprintf(" on port %d", p)
		}
		ok, line := guardLine(&config{HTTPSPort: p})
		out = append(out, checkLine{ok, "wrong addresses" + on + " " + line})
		if st, err := tsServing(&config{HTTPSPort: p}); err == nil && len(public[p]) > 0 && !st.public(p) {
			out = append(out, checkLine{false, fmt.Sprintf("Funnel is off on port %d, so these links work on your tailnet only: %s\n"+
				"    something was put there with `tailscale serve`, which turns it off (tshare ls shows what is tailnet-only)\n"+
				"    stop that, then start one of these again: that turns it on for all of them", p, strings.Join(public[p], ", "))})
		}
	}
	return out
}

// guardLine is what portLines says about wrong addresses.
func guardLine(c *config) (ok bool, text string) {
	st, err := tsServing(c)
	if err != nil {
		return false, "unknown (tailscale can't be asked)"
	}
	to, there := st.mounts()[strconv.Itoa(c.HTTPSPort)+"/"]
	_, root := sharesOn(c.HTTPSPort)
	switch {
	case there && isGuard(c.HTTPSPort, to) && proxyAnswers(to):
		return true, "get no answer (share " + guardOn(c.HTTPSPort).ID + " sees to it)"
	case there && root != "":
		return true, "go to share " + root + ", which is at the root"
	case there:
		return false, "go to " + to + ", which is mounted at the root and isn't tshare's"
	case len(st.mounts()) == 0:
		return true, "nothing is shared"
	}
	return false, "are answered by Tailscale (404) — shares started by an older tshare don't stop that: restart them"
}

// ---------------------------------------------------------------------------
// the door

// door stands in front of an app that can't live under a path of its own, and
// so is mounted at the root: a MiroTalk room, Uptime Kuma. There is no secret
// path in front of it there, and a public address is found by scanners within
// the hour. So only those get in who have shown the secret link: they carry a
// cookie from then on, and their address is remembered for the requests a
// browser sends without one. For anybody else there is nothing here.
type door struct {
	s      *share
	next   http.Handler
	lan    bool // visitors reach it directly; otherwise only Tailscale does
	secret string
	pass   func(r *http.Request) bool // a request that is as good as the secret link
	alone  func(r *http.Request) bool // one that needs no link: it has a secret of its own, which the app checks

	ln net.Listener
}

func (s *share) openDoor(next http.Handler, lan bool) (*door, error) {
	addr := "127.0.0.1:0"
	if lan {
		addr = ":0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	d := &door{s: s, next: next, lan: lan, secret: randToken(22), ln: ln}
	switch s.mode {
	case "room":
		d.pass = s.joins
	case "kuma": // what a monitored machine calls in on
		d.alone = func(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/push/") }
	}
	s.stateMu.Lock()
	s.doors = append(s.doors, d)
	s.stateMu.Unlock()
	srv := &http.Server{Handler: d, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute}
	go srv.Serve(ln)
	return d, nil
}

func (d *door) port() int { return d.ln.Addr().(*net.TCPAddr).Port }

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := visitorAddr(r, !d.lan)
	own := !d.lan && remoteIsLoopback(r.RemoteAddr) && r.Header.Get("Tailscale-User-Login") != ""
	switch {
	case bouncer.banned(a):
		silence(w, r)
	case d.known(r) || own || d.pass != nil && d.pass(r):
		d.admit(w, r)
		bouncer.welcome(a)
	case bouncer.isGuest(a):
	case d.alone != nil && d.alone(r):
		rec := &respRec{ResponseWriter: w, mute: func(code int) bool { return code >= 400 }}
		d.next.ServeHTTP(rec, r)
		if rec.muted {
			d.s.guess(a, guessAddress, r.URL.Path, false)
			silence(w, r)
		}
		return
	default:
		d.s.wrongAddress(r, !d.lan, false)
		silence(w, r)
	}
	withoutCookies(r, d.cookieName()) // the app has no business with it
	d.next.ServeHTTP(w, r)
}

// withoutCookies takes the cookies whose names start like this off a request.
func withoutCookies(r *http.Request, prefix string) {
	var kept []string
	for _, line := range r.Header.Values("Cookie") {
		for _, c := range strings.Split(line, ";") {
			if c = strings.TrimSpace(c); c != "" && !strings.HasPrefix(c, prefix) {
				kept = append(kept, c)
			}
		}
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func (d *door) cookieName() string { return "tshare-d-" + d.s.id }

func (d *door) known(r *http.Request) bool {
	c, err := r.Cookie(d.cookieName())
	return err == nil && c.Value == d.secret
}

// admit makes a visitor known: called where they have shown the secret link.
func (d *door) admit(w http.ResponseWriter, r *http.Request) {
	if d.known(r) {
		return
	}
	https := strings.HasPrefix(d.s.baseURL, "https://") && remoteIsLoopback(r.RemoteAddr) && !d.s.cfg.Local
	http.SetCookie(w, &http.Cookie{Name: d.cookieName(), Value: d.secret, Path: "/",
		MaxAge: int(knownFor / time.Second), HttpOnly: true, Secure: https, SameSite: http.SameSiteLaxMode})
}

func (s *share) doorList() []*door {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return append([]*door(nil), s.doors...)
}

func (s *share) closeDoors() {
	for _, d := range s.doorList() {
		d.ln.Close()
	}
}

// joins: this is a join link of the share's room. That is what people pass on,
// so it is as good as the secret link: with the room and the visitor's name
// sealed in it where this MiroTalk reads that, and with the room's name where
// it doesn't.
func (s *share) joins(r *http.Request) bool {
	if r.URL.Path != "/join" && r.URL.Path != "/join/" {
		return false
	}
	q := r.URL.Query()
	if s.mirotalkJWTKey == "" {
		return s.roomName != "" && q.Get("room") == s.roomName
	}
	claims, ok := readJWT(s.mirotalkJWTKey, q.Get("token"))
	return ok && claims["room"] == s.roomName
}

// knock is somebody at the secret link of a share whose app has a door: they
// are known from here on, and a server that sleeps starts waking.
func (s *share) knock(w http.ResponseWriter, r *http.Request) {
	doors := s.doorList()
	for _, d := range doors {
		d.admit(w, r)
	}
	if len(doors) > 0 {
		for _, z := range s.napList() {
			z.nudge()
		}
	}
}

// frontPort is the port to mount, or to send visitors to, for an app tshare
// started: a door of its own, with the passkey gate behind it when the share
// is locked. Under --local an app that is always up is reached directly.
func (s *share) frontPort(port int, lan bool) (int, error) {
	var next http.Handler
	if z := s.napOn(port); z != nil {
		next = z
	} else if lan {
		return port, nil
	} else {
		u, err := url.Parse(localTarget(port))
		if err != nil {
			return 0, err
		}
		next = newProxy(u, s.cfg, s.title(), true)
	}
	if !lan && s.cfg.locked() {
		if frontGate == nil {
			return 0, fmt.Errorf("this build has no passkey module (built with -tags nokeys)")
		}
		next = frontGate(s, next)
	}
	d, err := s.openDoor(next, lan)
	if err != nil {
		return 0, err
	}
	return d.port(), nil
}

// ---------------------------------------------------------------------------
// Banned addresses, the way fail2ban does it: whoever guesses — at addresses,
// at a password, at a passkey — is counted, and after five different guesses
// in ten minutes gets no answer from any share here for a day.
//
// It is built in because fail2ban itself can't do it for a Funnel link: it
// blocks addresses in the firewall, and there every visitor has the address of
// Tailscale, which is where they come in. Who they are is only known in the
// request, so that is where they are turned away.
//
// One list, ~/.tshare/bans.json, is shared by every share: banned at one,
// banned at all. Ranges are banned like single addresses. An IPv6 address
// always stands for its /64, which is what one customer has.

const (
	guessLimit  = 5                // this many different guesses…
	guessWindow = 10 * time.Minute // …within this
	banDefault  = 24 * time.Hour
	rangeLimit  = 3 // banned neighbours that make it the whole range
	guestFor    = 24 * time.Hour
	seenMost    = 4096 // visitors remembered at a time
	bansMost    = 5000 // automatic bans kept
)

type ban struct {
	Range netip.Prefix `json:"range"`
	Since time.Time    `json:"since"`
	Until time.Time    `json:"until"` // zero: until somebody lifts it
	Why   string       `json:"why"`
	Auto  bool         `json:"auto"`           // counted, not set by hand
	From  string       `json:"from,omitempty"` // the other machine it was made on (peer.go), "" for this one
}

func (b ban) over(now time.Time) bool { return !b.Until.IsZero() && !now.Before(b.Until) }

func bansFile() string { return filepath.Join(filepath.Dir(stateDir()), "bans.json") }

func loadBans() []ban {
	b, err := os.ReadFile(bansFile())
	if err != nil {
		return nil
	}
	var all, on []ban
	if json.Unmarshal(b, &all) != nil {
		return nil
	}
	now := time.Now()
	for _, x := range all {
		if x.Range.IsValid() && !x.over(now) {
			on = append(on, x)
		}
	}
	return on
}

// changeBans rewrites the list under a file lock: every share is a process of
// its own, and any of them can ban somebody.
func changeBans(change func([]ban) []ban) error {
	return locked(bansFile()+".lock", func() error {
		list := change(loadBans())
		if list == nil {
			list = []ban{}
		}
		return writeJSON(bansFile(), list)
	})
}

// locked does something while holding a lock file that other tshares wait for.
func locked(file string, do func() error) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // (which lets go of the lock)
	if err := flockWait(f); err != nil {
		return err
	}
	return do()
}

func flockWait(f *os.File) error {
	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != syscall.EINTR {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// the check every request goes through

// banSet is the list as it is looked up: by range, for each length there is.
type banSet struct {
	mod   time.Time
	size  int64
	until map[netip.Prefix]time.Time
	v4    []int
	v6    []int
}

// visitors is what this process knows about who comes: the ban list, and who
// has guessed or shown a secret lately.
type visitors struct {
	set    atomic.Pointer[banSet]
	looked atomic.Int64 // when the file was last looked at, in milliseconds

	mu   sync.Mutex
	seen map[netip.Prefix]*visitorRec
}

type visitorRec struct {
	guest   time.Time // when they last showed a secret: a link, a password
	guesses map[uint64]time.Time
}

var bouncer visitors

// look reads the list again when it has changed, and looks once a second.
func (v *visitors) look() {
	now, last := time.Now().UnixMilli(), v.looked.Load()
	if now-last < 1000 && last != 0 || !v.looked.CompareAndSwap(last, now) {
		return
	}
	v.read()
}

func (v *visitors) read() {
	fi, err := os.Stat(bansFile())
	if err != nil {
		v.set.Store(nil)
		return
	}
	if s := v.set.Load(); s != nil && s.mod.Equal(fi.ModTime()) && s.size == fi.Size() {
		return
	}
	s := &banSet{mod: fi.ModTime(), size: fi.Size(), until: map[netip.Prefix]time.Time{}}
	for _, b := range loadBans() {
		p := b.Range.Masked()
		if old, ok := s.until[p]; ok && (old.IsZero() || !b.Until.IsZero() && b.Until.Before(old)) {
			continue
		} else if !ok {
			lens := &s.v4
			if p.Addr().Is6() {
				lens = &s.v6
			}
			if !slices.Contains(*lens, p.Bits()) {
				*lens = append(*lens, p.Bits())
			}
		}
		s.until[p] = b.Until
	}
	v.set.Store(s)
}

// banned: this address is on the list, by itself or in a range.
func (v *visitors) banned(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	v.look()
	s := v.set.Load()
	if s == nil || len(s.until) == 0 {
		return false
	}
	lens := s.v4
	if a.Is6() {
		lens = s.v6
	}
	for _, n := range lens {
		if p, err := a.Prefix(n); err == nil {
			if until, ok := s.until[p]; ok && (until.IsZero() || time.Now().Before(until)) {
				return true
			}
		}
	}
	return false
}

// visitorAddr is the address a request comes from. Tailscale hands requests
// over on this machine and says who they are from in a header it writes
// itself; anywhere else that header is the visitor's own to fill in.
func visitorAddr(r *http.Request, viaTailscale bool) netip.Addr {
	a := addrOf(r.RemoteAddr)
	if viaTailscale && a.IsLoopback() {
		if fwd, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ","); fwd != "" {
			return addrOf(strings.TrimSpace(fwd))
		}
	}
	return a
}

func addrOf(s string) netip.Addr {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	a, _ := netip.ParseAddr(s)
	return a.Unmap().WithZone("")
}

// unitOf is what is counted and banned for one address: itself, or its /64.
func unitOf(a netip.Addr) netip.Prefix {
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

var tailnetRanges = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// countable: guesses from here are held against somebody. This machine and
// the owner's own tailnet are not strangers.
func countable(a netip.Addr) bool {
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	for _, p := range tailnetRanges {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func (v *visitors) recLocked(u netip.Prefix) *visitorRec {
	if v.seen == nil {
		v.seen = map[netip.Prefix]*visitorRec{}
	}
	rec := v.seen[u]
	if rec == nil {
		if len(v.seen) >= seenMost {
			v.sweepLocked()
		}
		rec = &visitorRec{}
		v.seen[u] = rec
	}
	return rec
}

// sweepLocked makes room: first whoever is of no more interest, then anybody.
func (v *visitors) sweepLocked() {
	now := time.Now()
	for u, rec := range v.seen {
		for g, t := range rec.guesses {
			if now.Sub(t) > guessWindow {
				delete(rec.guesses, g)
			}
		}
		if len(rec.guesses) == 0 && now.Sub(rec.guest) > guestFor {
			delete(v.seen, u)
		}
	}
	for u := range v.seen {
		if len(v.seen) < seenMost*3/4 {
			break
		}
		delete(v.seen, u)
	}
}

// welcome notes that a visitor has shown a secret. What they ask for beside it
// — a page's /style.css, a browser's /favicon.ico — isn't guessing.
func (v *visitors) welcome(a netip.Addr) {
	if !a.IsValid() {
		return
	}
	v.mu.Lock()
	rec, now := v.recLocked(unitOf(a)), time.Now()
	if now.Sub(rec.guest) > guestFor { // wrong addresses until now were a mistyped link; wrong passwords from now on count
		rec.guesses = nil
	}
	rec.guest = now
	v.mu.Unlock()
}

func (v *visitors) isGuest(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	rec := v.seen[unitOf(a)]
	return rec != nil && time.Since(rec.guest) < guestFor
}

var guessSeed = maphash.MakeSeed()

// guessed counts a guess and reports how many different ones this visitor has
// made lately. The same one again is a page reloading, not another guess. A
// guess is only compared, and kept as a hash: it may be nearly a password.
func (v *visitors) guessed(a netip.Addr, guess string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	rec, now := v.recLocked(unitOf(a)), time.Now()
	if rec.guesses == nil {
		rec.guesses = map[uint64]time.Time{}
	}
	for g, t := range rec.guesses {
		if now.Sub(t) > guessWindow {
			delete(rec.guesses, g)
		}
	}
	rec.guesses[maphash.String(guessSeed, guess)] = now
	return len(rec.guesses)
}

func (v *visitors) forget(a netip.Addr) {
	v.mu.Lock()
	if rec := v.seen[unitOf(a)]; rec != nil {
		rec.guesses = nil
	}
	v.mu.Unlock()
}

// ---------------------------------------------------------------------------
// banning

type guessKind string

const (
	guessAddress  guessKind = "addresses that aren't there"
	guessPassword guessKind = "wrong passwords"
	guessPasskey  guessKind = "passkeys that aren't trusted"
)

// banTime is how long --ban says, 0 for never.
func (c *config) banTime() (time.Duration, error) {
	if c.Ban == "" {
		return banDefault, nil
	}
	d, err := parseDuration(c.Ban)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("--ban %q isn't a time: 24h, 7d, or never", c.Ban)
	}
	return d, nil
}

// guess holds a wrong guess against a visitor, and bans them when it is one
// too many. desktop: worth a notification — a share's own visitors are, the
// scanners that find every public address are not.
func (s *share) guess(a netip.Addr, kind guessKind, what string, desktop bool) {
	d, _ := s.cfg.banTime()
	if d == 0 || !countable(a) || kind == guessAddress && bouncer.isGuest(a) {
		return
	}
	n := bouncer.guessed(a, string(kind)+"\x00"+what)
	if n < guessLimit {
		return
	}
	if kind == guessAddress && guestElsewhere(s.id, a) {
		bouncer.welcome(a)
		return
	}
	bouncer.forget(a)
	own := ownAddrs(s.cfg)
	for _, o := range own {
		if unitOf(o) == unitOf(a) { // locking the owner out is the one thing worse than a guess
			return
		}
	}
	b := ban{Range: unitOf(a), Since: time.Now(), Until: time.Now().Add(d), Auto: true,
		Why: fmt.Sprintf("%d %s", n, kind)}
	done, err := addAutoBan(b, own)
	if err != nil {
		log.Printf("warn: couldn't ban %s: %v", rangeText(b.Range), err)
		return
	}
	bouncer.looked.Store(0) // from the next request on
	msg := fmt.Sprintf("%s until %s: %s", rangeText(done.Range), done.Until.Format("Jan 2 15:04"), done.Why)
	if !s.cfg.Quiet {
		log.Printf("⛔ banned %s  (tshare unban %s)", msg, rangeText(done.Range))
	}
	if desktop {
		s.alert("tshare — banned", msg, true)
	}
}

// addAutoBan puts one more on the list — or, when enough of its neighbours are
// there already, their whole range in place of them all.
func addAutoBan(b ban, own []netip.Addr) (ban, error) {
	err := changeBans(func(list []ban) []ban {
		wide := widerOf(b.Range)
		n := 1
		for _, x := range list {
			if x.Auto && x.Range != b.Range && wide.Overlaps(x.Range) && x.Range.Bits() > wide.Bits() {
				n++
			}
		}
		for _, o := range own {
			if wide.Contains(o) {
				n = 0
			}
		}
		if n >= rangeLimit && !b.Range.Addr().IsPrivate() && !b.Range.Addr().IsLinkLocalUnicast() {
			b.Range, b.Why = wide, fmt.Sprintf("%d of its addresses were banned, the last for %s", n, b.Why)
		}
		out := list[:0:0]
		for _, x := range list {
			if x.Auto && b.Range.Overlaps(x.Range) && x.Range.Bits() >= b.Range.Bits() {
				continue // the new one covers it
			}
			out = append(out, x)
		}
		out = append(out, b)
		for i := 0; len(out) > bansMost && i < len(out); {
			if out[i].Auto {
				out = append(out[:i], out[i+1:]...) // the oldest go first
			} else {
				i++
			}
		}
		return out
	})
	return b, err
}

// widerOf is the range an address's neighbours are in.
func widerOf(p netip.Prefix) netip.Prefix {
	bits := 24
	if p.Addr().Is6() {
		bits = 48
	}
	w, _ := p.Addr().Prefix(bits)
	return w
}

// ownAddrs is every address this machine has: on its networks, on the tailnet,
// and the public one its router gives it, which Tailscale knows.
func ownAddrs(c *config) []netip.Addr {
	var out []netip.Addr
	if ifs, err := net.InterfaceAddrs(); err == nil {
		for _, i := range ifs {
			if p, err := netip.ParsePrefix(i.String()); err == nil {
				out = append(out, p.Addr().Unmap())
			}
		}
	}
	if c.Local {
		return out
	}
	if info, err := tsStatus(c); err == nil {
		for _, s := range info.Self.Addrs {
			if a := addrOf(s); a.IsValid() {
				out = append(out, a)
			}
		}
	}
	return out
}

// guestElsewhere asks the other shares here whether they know a visitor: a
// page of one that asks for /style.css asks it of the machine, not of the share.
func guestElsewhere(id string, a netip.Addr) bool {
	for _, r := range liveShares() {
		if r.ID == id {
			continue
		}
		client, err := ctlClient(r.ID)
		if err != nil {
			continue
		}
		client.Timeout = 500 * time.Millisecond
		resp, err := client.Get("http://tshare/guest?a=" + a.String())
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			return true
		}
	}
	return false
}

func ctlGuest(w http.ResponseWriter, r *http.Request) {
	if !bouncer.isGuest(addrOf(r.FormValue("a"))) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// tshare ban, tshare unban

func init() {
	register(cmdBan, "ban", "bans")
	register(cmdUnban, "unban")
}

// parseRange reads an address or a range; a single IPv6 address is its /64.
func parseRange(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return unitOf(a.Unmap().WithZone("")), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q isn't an address or a range (203.0.113.7, 203.0.113.0/24, 2001:db8::/32)", s)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return p, fmt.Errorf("%q isn't a range of one kind of address", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// rangeText is a range as people write it: one IPv4 address without its /32.
func rangeText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// checkBan refuses the ranges nobody means to ban.
func checkBan(p netip.Prefix) error {
	switch {
	case p.Bits() == 0:
		return errors.New(p.String() + " is everybody: to stop sharing, use tshare rm")
	case p.Overlaps(netip.MustParsePrefix("127.0.0.0/8")) || p.Contains(netip.IPv6Loopback()):
		return errors.New(rangeText(p) + " has this computer in it")
	}
	return nil
}

// interleaved parses flags wherever they stand among the arguments.
func interleaved(fl *flag.FlagSet, args []string) (rest []string) {
	for {
		fl.Parse(args)
		if fl.NArg() == 0 {
			return rest
		}
		rest, args = append(rest, fl.Arg(0)), fl.Args()[1:]
	}
}

func cmdBan(args []string) {
	fl := flag.NewFlagSet("ban", flag.ExitOnError)
	span := fl.String("e", "never", "how long: 2h, 7d, never")
	fl.StringVar(span, "expires", "never", "how long: 2h, 7d, never")
	asJSON := fl.Bool("json", false, "the list as JSON")
	why := fl.String("why", "by hand", "a note for the list")
	names := interleaved(fl, args)
	if len(names) == 0 {
		listBans(*asJSON)
		return
	}
	d, err := parseDuration(*span)
	if err != nil || d < 0 {
		log.Fatalf("tshare: -e %q isn't a time: 2h, 7d, never", *span)
	}
	var add []ban
	for _, n := range names { // all of them, or none
		p, err := parseRange(n)
		if err == nil {
			err = checkBan(p)
		}
		if err != nil {
			log.Fatalf("tshare: nothing banned — %v", err)
		}
		b := ban{Range: p, Since: time.Now(), Why: *why}
		if d > 0 {
			b.Until = b.Since.Add(d)
		}
		add = append(add, b)
	}
	if err := changeBans(func(list []ban) []ban { return mergeBans(list, add) }); err != nil {
		log.Fatalf("tshare: %v", err)
	}
	for _, b := range add {
		fmt.Printf("  ⛔ %s gets no answer from any share here %s\n", rangeText(b.Range), untilText(b.Until))
	}
}

// mergeBans adds to the list; a range that is on it is replaced.
func mergeBans(list, add []ban) []ban {
	at := map[netip.Prefix]int{}
	for i, b := range list {
		at[b.Range] = i
	}
	for _, b := range add {
		if i, ok := at[b.Range]; ok {
			list[i] = b
			continue
		}
		at[b.Range] = len(list)
		list = append(list, b)
	}
	return list
}

func untilText(t time.Time) string {
	if t.IsZero() {
		return "until you lift it"
	}
	return "until " + t.Format("Jan 2 15:04")
}

func listBans(asJSON bool) {
	list := loadBans()
	sort.SliceStable(list, func(i, j int) bool { return list[i].Since.After(list[j].Since) })
	if asJSON {
		if list == nil {
			list = []ban{}
		}
		b, _ := json.MarshalIndent(list, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(list) == 0 {
		fmt.Printf("  nobody is banned. %d wrong guesses in %d minutes ban an address; tshare ban <address or range> does it by hand\n",
			guessLimit, int(guessWindow/time.Minute))
		return
	}
	width := 0
	for _, b := range list {
		width = max(width, len(rangeText(b.Range)))
	}
	for _, b := range list {
		why := strconv.QuoteToGraphic(b.Why) // the file is the owner's, but a note may be anybody's words
		from := ""
		if b.From != "" {
			from = "  (banned on " + b.From + ")"
		}
		fmt.Printf("  %-*s  %-20s %s%s\n", width, rangeText(b.Range), untilText(b.Until), why[1:len(why)-1], from)
	}
	fmt.Println("\n  lift one: tshare unban " + rangeText(list[0].Range))
}

func cmdUnban(args []string) {
	fl := flag.NewFlagSet("unban", flag.ExitOnError)
	all := fl.Bool("all", false, "lift every ban")
	names := interleaved(fl, args)
	if len(names) == 0 && !*all {
		log.Fatal("usage: tshare unban <address or range>… | --all     (the list: tshare ban)")
	}
	var lift []netip.Prefix
	for _, n := range names {
		p, err := parseRange(n)
		if err != nil {
			log.Fatalf("tshare: %v", err)
		}
		lift = append(lift, p)
	}
	var gone, kept []ban
	if err := changeBans(func(list []ban) []ban {
		gone, kept = liftBans(list, lift, *all)
		return kept
	}); err != nil {
		log.Fatalf("tshare: %v", err)
	}
	for _, b := range gone {
		fmt.Printf("  ✓ %s is let in again\n", rangeText(b.Range))
		if b.From != "" {
			fmt.Printf("    it was banned on %s, and comes back from there: lift it there too\n", b.From)
		}
	}
	missed := false
	for _, p := range lift {
		for _, b := range kept {
			if b.Range.Overlaps(p) { // wider than what was asked for: say so, don't guess
				fmt.Printf("  %s is in a range that is still banned: tshare unban %s\n", rangeText(p), rangeText(b.Range))
				missed = true
			}
		}
	}
	if len(gone) == 0 && !missed {
		fmt.Println("  that isn't banned (the list: tshare ban)")
	}
	if missed {
		os.Exit(1)
	}
}

// liftBans takes off the list whatever lies inside the ranges given.
func liftBans(list []ban, lift []netip.Prefix, all bool) (gone, kept []ban) {
	for _, b := range list {
		off := all
		for _, p := range lift {
			off = off || p.Bits() <= b.Range.Bits() && p.Overlaps(b.Range)
		}
		if off {
			gone = append(gone, b)
		} else {
			kept = append(kept, b)
		}
	}
	return gone, kept
}
