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
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
