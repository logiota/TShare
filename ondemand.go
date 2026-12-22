//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// on demand: a server tshare starts runs only while somebody uses the link.
//
// What sleeps is a managed server: an app (run, host), copyparty behind a
// folder, a MiroTalk room, or a service tshare is told how to start and stop
// (-s with --d-start and --d-stop). The link is tshare itself, which stays up
// and costs next to nothing. A visitor to a sleeping server wakes it and
// watches a bar that runs for as long as a start takes: timed at the first
// setup, kept in ~/.tshare/startup.json, and corrected by every start since.
// Left alone for the idle time, the server is stopped again: no RAM, no CPU.
//
// It is how every such server runs. With no flag it starts with its share, as
// it always did, and is stopped after 90 minutes with nobody there. -d [idle]
// goes further: a server that has been timed starts asleep, and the idle time
// can be set. -d never is the old way: up for as long as the share is.
//
// A nap is the door in front of one such server — an http.Handler that is
// asleep, waking, awake or stopping. Awake, it passes requests through and
// counts the ones in flight (a stream or an open WebSocket is somebody being
// there). Otherwise a browser gets the loading page, which asks once and is
// answered when the server is up; anything else — an app's API call, a WebDAV
// client, curl — is simply held until then, so it only sees a slow first reply.
// So is a browser, where the start takes under a second.

const (
	napAsleep = iota
	napWaking
	napAwake
	napStopping
)

const (
	wakeHeader  = "X-Tshare-Wake"     // the loading page asking how the wake is going
	idleDefault = "90m"               // with no -d, and -d on its own
	napRetry    = 5 * time.Second     // after a start that failed, don't try again at once
	napAsk      = 25 * time.Second    // how long one question from the loading page is held
	napHold     = 3 * time.Minute     // how long any other request is held
	napGlance   = time.Second         // a wake expected to be over this soon is waited out: no loading page
	napAnswer   = 20 * time.Second    // how long a listening server may keep saying 5xx
	napSilent   = 3 * time.Second     // how long it may then refuse to be asked
	guessStart  = 8 * time.Second     // the bar's length while nothing has been timed
	knownFor    = 30 * 24 * time.Hour // how long a visitor stays known at a front door
)

// -d may come without its idle time, like --k-trust without its limit: what
// follows is the time only if it reads as one (tshare -d ~/Music, tshare -d 1h
// ~/Music, tshare -d never ~/Music).
func init() {
	for _, name := range []string{"d", "on-demand"} {
		optionalValues[name] = optionalValue{idleDefault, func(s string) bool {
			_, err := idleTime(s)
			return err == nil || idleNever(s)
		}}
	}
}

// idleNever: the words that mean a server stays up, as -e never means a link does.
func idleNever(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "never" || s == "off"
}

// demandOff: -d never. What tshare starts stays up for as long as its share.
func (c *config) demandOff() bool { return idleNever(c.OnDemand) }

// demandAsked: -d was given, or the commands that go with it. Then a server
// that has been timed starts asleep, and tshare says so where nothing sleeps.
func (c *config) demandAsked() bool {
	return !c.demandOff() && (strings.TrimSpace(c.OnDemand) != "" || c.DStart != "" || c.DStop != "")
}

// onDemand: a server tshare starts is stopped when nobody is there. That is
// so unless -d never says otherwise.
func (c *config) onDemand() bool { return !c.demandOff() }

// idleFor is how long nobody may be there before the server stops.
func (c *config) idleFor() (time.Duration, error) {
	if strings.TrimSpace(c.OnDemand) == "" {
		return idleTime(idleDefault)
	}
	d, err := idleTime(c.OnDemand)
	if err != nil {
		return 0, fmt.Errorf("-d takes the time it may sit idle, a second or more (30s, 10m, 2h), or never — not %q", c.OnDemand)
	}
	return d, nil
}

func idleTime(s string) (time.Duration, error) {
	d, err := parseDuration(s)
	if err == nil && d < time.Second {
		err = errors.New("too short")
	}
	return d, err
}

// napSpec says what sleeps and how it is started.
type napSpec struct {
	name string // what a visitor waits for: "jellyfin"
	key  string // what its startup time is filed under
	port int    // its port, where that is fixed: a front door is found by it
	// launch starts it and returns once it listens, with where. born, if the
	// server is a process of ours, gets it as soon as it exists.
	launch func(born func(*serverProc)) (*serverProc, *url.URL, error)
	proxy  func(*url.URL) http.Handler // how requests reach it there
	halt   func(*serverProc)           // nil: stop the process
	up     func() *url.URL             // nil, or: where it is running already, started by something else
}

type nap struct {
	s *share
	napSpec
	idle   time.Duration
	asked  bool   // -d was given: it may start asleep, and says more about itself
	secret string // what a known visitor's cookie holds, at a front door

	mu     sync.Mutex
	state  int
	proc   *serverProc
	next   http.Handler
	at     *url.URL      // where it is listening, while it is up
	since  time.Time     // when it began waking
	expect time.Duration // how long a start takes: the length of the bar (0: never timed)
	turn   chan struct{} // closed when the wake or the stop under way is over
	err    error         // why the last start failed
	failed time.Time
	busy   int         // requests in flight
	used   time.Time   // the last time somebody was there
	doze   *time.Timer // the idle time, running since then
	wakes  int
	opened map[string]bool // request URIs that are as good as the secret link (a room's join link)
	ln     net.Listener    // the front door, if it has one
	side   net.Listener    // the side door, if it has one
	last   int             // the port it listens on, or did last: the side door is found by it
	closed bool
}

var (
	errClosing           = errors.New("the share is closing")
	errNeverWithCommands = errors.New("--d-start and --d-stop are how a server is put to sleep and woken: they don't go with -d never")
)

// onDemand puts a server behind a door that can put it to sleep, and waits for
// the start that comes with the share: that checks that it starts at all, and
// times it.
func (s *share) onDemand(sp napSpec) (*nap, error) {
	z, err := s.newNap(sp)
	if err != nil {
		return nil, err
	}
	if err := z.begin(); err != nil {
		return z, err
	}
	z.sideDoor()
	return z, nil
}

// newNap makes the door and sets the server going. Only where -d was given
// does one that has been timed before start asleep.
func (s *share) newNap(sp napSpec) (*nap, error) {
	c := s.cfg
	idle, err := c.idleFor()
	if err != nil {
		return nil, err
	}
	z := &nap{s: s, napSpec: sp, idle: idle, asked: c.demandAsked(), secret: randToken(22)}
	z.doze = time.AfterFunc(idle, z.nobody)
	if t, ok := startTimeOf(sp.key); ok {
		z.expect, z.last = t.expected(), t.Port
	}
	if sp.port > 0 {
		z.last = sp.port
	}
	var at *url.URL
	if sp.up != nil {
		at = sp.up()
	}
	z.mu.Lock()
	switch {
	case at != nil:
		z.state, z.next, z.at, z.last = napAwake, sp.proxy(at), at, portOf(at)
		z.settle()
		z.say("  ▷ %s is up already: it is stopped after %s with nobody there", sp.name, spanOf(idle))
	case z.expect > 0 && z.asked:
		z.say("  💤 %s is asleep until the link is opened (it starts in about %s)", sp.name, spanOf(z.expect))
	default:
		if z.asked {
			z.say("  ⏱  starting %s once, to time it …", sp.name)
		}
		z.wake()
	}
	z.mu.Unlock()
	s.stateMu.Lock()
	s.naps = append(s.naps, z)
	s.recordLocked()
	s.stateMu.Unlock()
	return z, nil
}

// begin waits for the start that comes with the share, where there is one. A
// server that can't start leaves no nap behind.
func (z *nap) begin() error {
	z.mu.Lock()
	turn := z.turn
	z.mu.Unlock()
	if turn == nil {
		return nil
	}
	<-turn
	z.mu.Lock()
	err, took := z.err, z.expect
	z.mu.Unlock()
	if err != nil {
		s := z.s
		s.stateMu.Lock()
		s.naps = slices.DeleteFunc(s.naps, func(y *nap) bool { return y == z })
		s.recordLocked()
		s.stateMu.Unlock()
		return err
	}
	if z.asked {
		z.say("  ⏱  %s took %s to start: that is how long its loading bar runs", z.name, spanOf(took))
		z.say("  💤 on demand: it is stopped after %s with nobody there, and the next visitor starts it", spanOf(z.idle))
	}
	return nil
}

func (z *nap) say(format string, a ...any) {
	if !z.s.cfg.Quiet {
		log.Printf(format, a...)
	}
}

// wake starts the server. The caller holds mu, and the nap is asleep. The
// channel it returns closes when the server is up, or has failed to start.
func (z *nap) wake() chan struct{} {
	z.state, z.since, z.err, z.turn = napWaking, time.Now(), nil, make(chan struct{})
	// the start that comes with the share is the share's to announce; a wake is ours
	go z.rouse(z.turn, z.since, z.wakes > 0 || z.asked && z.expect > 0)
	return z.turn
}

func (z *nap) rouse(turn chan struct{}, began time.Time, aloud bool) {
	if aloud {
		z.say("  ⏰ waking %s …", z.name)
	}
	p, at, err := z.launch(z.born)
	var learned startTime
	if err == nil {
		answering(at, p, napAnswer)
		learned = learnStartTime(z.key, z.name, portOf(at), time.Since(began))
	}
	took := time.Since(began)
	var next http.Handler
	if err == nil {
		next = z.proxy(at)
		if rp, ok := next.(*httputil.ReverseProxy); ok {
			rp.Transport = &warming{rp.Transport, p, began, time.Now().Add(napAnswer)}
		}
	}
	z.mu.Lock()
	if err == nil && z.closed {
		err = errClosing
	}
	var dead *serverProc
	if err != nil {
		dead, z.proc = z.proc, nil // it was born, and then didn't make it
		z.state, z.err, z.failed = napAsleep, err, time.Now()
	} else {
		z.state, z.proc, z.next, z.at, z.last = napAwake, p, next, at, portOf(at)
		z.wakes++
		z.expect = learned.expected()
		z.settle()
		if p != nil && p.done != nil {
			go func() { <-p.done; z.gone(p) }()
		}
	}
	z.mu.Unlock()
	dead.stop()
	close(turn)
	if err != nil && !errors.Is(err, errClosing) {
		z.say("  ⚠ %s didn't start: %v", z.name, err)
	} else if err == nil && aloud {
		z.say("  ▶ %s is up, in %s", z.name, spanOf(took))
	}
	z.s.disown(dead)
}

// born takes a process the moment it exists, well before it is ready: it is
// on the share's record at once, where `tshare rm` and `panic` find it, and a
// share that closes in the middle of a start can stop it.
func (z *nap) born(p *serverProc) {
	z.mu.Lock()
	z.proc = p
	closed := z.closed
	z.mu.Unlock()
	if closed {
		go p.stop()
		return
	}
	z.s.adopt(p)
}

// answering waits, once the port is open, for the server to answer a request
// with something better than a 5xx: a big app listens well before it can
// serve, and may close its port once more in between (Jellyfin has a small
// server that says "starting" until the real one takes over). It gives up
// quietly — a server that only ever says 500 is still up.
func answering(at *url.URL, p *serverProc, limit time.Duration) {
	if at == nil {
		return
	}
	cl := &http.Client{Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	began := time.Now()
	for heard := began; ; {
		looked := time.Now()
		resp, err := cl.Get(at.String())
		if err == nil {
			heard = time.Now()
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return
			}
		}
		if time.Since(began) > limit || time.Since(heard) > napSilent || p != nil && p.exited() {
			return
		}
		time.Sleep(nextLook(began, looked))
	}
}

// warming is the way to a server that has just woken. Its front page may work
// before the rest does: for seconds, Jellyfin's says 302 and its API "503 …
// is loading". So until then is over, a GET that gets a 503 or no answer is
// asked again, and the visitor sees a slow reply instead of an error. What
// has a body can't be sent twice, and goes through as it is.
type warming struct {
	http.RoundTripper
	p     *serverProc
	since time.Time // when it began waking
	until time.Time
}

func (t *warming) RoundTrip(r *http.Request) (*http.Response, error) {
	for {
		looked := time.Now()
		resp, err := t.RoundTripper.RoundTrip(r)
		if err == nil && resp.StatusCode != http.StatusServiceUnavailable || r.Body != nil ||
			r.Method != http.MethodGet && r.Method != http.MethodHead ||
			time.Now().After(t.until) || t.p != nil && t.p.exited() {
			return resp, err
		}
		if err == nil {
			resp.Body.Close()
		}
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(nextLook(t.since, looked)):
		}
	}
}

// settle is somebody having been there: the idle time starts over. The caller
// holds mu. While a request is in flight it doesn't count: leave settles again.
func (z *nap) settle() {
	z.used = time.Now()
	z.doze.Reset(z.idle)
}

// nobody is the idle time running out, and gone is the server having stopped
// on its own. Either way it is asleep from here on.
func (z *nap) nobody() {
	z.sleep(func() string {
		if z.busy > 0 || time.Since(z.used) < z.idle {
			return ""
		}
		return "nobody there for " + spanOf(z.idle)
	})
}

func (z *nap) gone(p *serverProc) {
	z.sleep(func() string {
		if z.proc != p { // we stopped it
			return ""
		}
		return "it stopped on its own"
	})
}

// sleep stops the server if it is up and there is a reason to; why is asked
// with mu held, and "" is none. Whoever comes while it is stopping waits for
// that, and then wakes it.
func (z *nap) sleep(why func() string) {
	z.mu.Lock()
	reason := ""
	if z.state == napAwake && !z.closed {
		reason = why()
	}
	if reason == "" {
		z.mu.Unlock()
		return
	}
	p, turn := z.proc, make(chan struct{})
	z.state, z.proc, z.next, z.at, z.turn = napStopping, nil, nil, nil, turn
	z.mu.Unlock()

	z.stop(p)
	z.mu.Lock()
	z.state = napAsleep
	z.mu.Unlock()
	close(turn)
	z.say("  💤 %s is asleep (%s) — the next visitor wakes it", z.name, reason)
	z.s.disown(p)
}

func (z *nap) stop(p *serverProc) {
	if z.halt != nil {
		z.halt(p)
	} else if p != nil {
		p.stop()
	}
}

// close ends the nap with its share: whatever is up, or on its way up, stops.
func (z *nap) close() {
	z.mu.Lock()
	if z.closed {
		z.mu.Unlock()
		return
	}
	z.closed = true
	z.doze.Stop()
	p, state, turn, doors := z.proc, z.state, z.turn, []net.Listener{z.ln, z.side}
	z.mu.Unlock()
	for _, ln := range doors {
		if ln != nil {
			ln.Close()
		}
	}
	if state == napWaking && p == nil && z.halt != nil { // a service on its way up: let the start finish, then stop it
		select {
		case <-turn:
		case <-time.After(15 * time.Second):
		}
	}
	if state == napAwake || state == napWaking {
		z.stop(p)
	}
}

// enter lets a request in while the server is up, and counts it. Otherwise it
// says what to wait for — the wake under way, which it starts if nothing has —
// or why there is no point.
func (z *nap) enter() (next http.Handler, turn chan struct{}, err error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.closed {
		return nil, nil, errClosing
	}
	switch z.state {
	case napAwake:
		z.busy++
		return z.next, nil, nil
	case napAsleep:
		if z.err != nil && time.Since(z.failed) < napRetry {
			return nil, nil, z.err
		}
		return nil, z.wake(), nil
	}
	return nil, z.turn, nil
}

func (z *nap) leave() {
	z.mu.Lock()
	if z.busy--; z.busy == 0 {
		z.settle()
	}
	z.mu.Unlock()
}

// where is the address the server listens on now: nil while it is asleep.
func (z *nap) where() *url.URL {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.at
}

// running is its process, while it has one.
func (z *nap) running() *serverProc {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.proc
}

// peek is the way in for a stranger at a front door: through while the server
// is up, without waking it and without counting as somebody being there.
func (z *nap) peek() http.Handler {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.state != napAwake {
		return nil
	}
	return z.next
}

// nudge starts a wake without waiting for it: the room's page has been
// opened, so the room should be on its way up by the time they join.
func (z *nap) nudge() {
	z.mu.Lock()
	if !z.closed && z.state == napAsleep && (z.err == nil || time.Since(z.failed) >= napRetry) {
		z.wake()
	}
	if z.state == napAwake {
		z.settle()
	}
	z.mu.Unlock()
}

// wantsPage: a browser going to a page, which can be shown the loading bar.
// Whatever else asks (a script's fetch, a media element, an app) can't.
func wantsPage(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "", "document", "iframe":
		return true
	}
	return false
}

func (z *nap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	asking := r.Header.Get(wakeHeader) != ""
	page := !asking && wantsPage(r)
	var limit <-chan time.Time // starts with the first wait: a request to a server that is up needs none
	for {
		next, turn, err := z.enter()
		switch {
		case next != nil:
			defer z.leave()
			if asking {
				z.tell(w, "awake")
			} else {
				next.ServeHTTP(w, r)
			}
			return
		case err != nil && asking:
			z.tell(w, "failed")
			return
		case err != nil:
			z.sorry(w, r)
			return
		}
		if limit == nil {
			t := time.NewTimer(z.patience(asking, page))
			defer t.Stop()
			limit = t.C
		}
		select {
		case <-turn:
		case <-r.Context().Done():
			return
		case <-limit:
			switch {
			case asking:
				z.tell(w, "waking")
			case page:
				z.page(w)
			default:
				w.Header().Set("Retry-After", "5")
				http.Error(w, "503 "+z.name+" is still starting", http.StatusServiceUnavailable)
			}
			return
		}
	}
}

// patience is how long a request waits for the server before it gets another
// answer. For a browser that is the loading page, at once — unless the wake
// should be over within a glance: then it is given twice that long, and the
// visitor only sees a page that took a moment.
func (z *nap) patience(asking, page bool) time.Duration {
	switch {
	case asking:
		return napAsk
	case !page:
		return napHold
	}
	elapsed, expect := z.timing()
	if left := expect - elapsed; left > 0 && left <= napGlance {
		return 2 * left
	}
	return 0
}

// timing is how far the wake under way has got, and how long one takes.
func (z *nap) timing() (elapsed, expect time.Duration) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.state == napWaking {
		elapsed = time.Since(z.since)
	}
	return elapsed, z.expect
}

func (z *nap) tell(w http.ResponseWriter, state string) {
	elapsed, expect := z.timing()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{
		"state": state, "elapsed": elapsed.Milliseconds(), "expect": expect.Milliseconds(),
	})
}

// sorry is the answer when it didn't start. What went wrong stays with the
// owner (the log, the terminal): a server's last words can hold anything.
func (z *nap) sorry(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "10")
	w.Header().Set("Cache-Control", "no-store")
	if !wantsPage(r) {
		http.Error(w, "503 "+z.name+" didn't start", http.StatusServiceUnavailable)
		return
	}
	z.write(w, "", "failed", 0, 0)
}

// page is the loading page: a bar that runs for as long as a start takes.
func (z *nap) page(w http.ResponseWriter) {
	elapsed, expect := z.timing()
	left := expect - elapsed
	if expect == 0 {
		left = guessStart
	}
	h := w.Header()
	h.Set("Retry-After", fmt.Sprint(max(1, int(left.Round(time.Second)/time.Second))))
	h.Set("Cache-Control", "no-store")
	refresh := `<noscript><meta http-equiv="refresh" content="3"></noscript>`
	z.write(w, refresh, "waking", expect.Milliseconds(), elapsed.Milliseconds())
}

// write sends the page. 503, not 200: nothing (a proxy, an app's service
// worker) may keep it as if it were the app's own.
func (z *nap) write(w http.ResponseWriter, refresh, state string, expect, elapsed int64) {
	nonce := randToken(16)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+
		"'; connect-src 'self'; base-uri 'none'; form-action 'none'")
	w.WriteHeader(http.StatusServiceUnavailable)
	fmt.Fprintf(w, napPage, html.EscapeString(z.name), refresh, state, expect, elapsed, nonce)
}

// napPage takes: the name, the no-script refresh, the state it opens in
// (waking, failed), the expected start in ms (0: never timed), how many of
// them have passed, and the script's nonce.
const napPage = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Waking %[1]s…</title>%[2]s
<style>
:root{color-scheme:dark light}
body{font:15px/1.6 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:460px;margin:0 auto;padding:20vh 20px 40px;text-align:center}
.z{font-size:46px;line-height:1;animation:bob 2.4s ease-in-out infinite}
h1{font-size:19px;font-weight:650;margin:16px 0 2px}
p{margin:0;color:#888}
.bar{height:12px;border-radius:8px;background:#8883;overflow:hidden;margin:28px 0 10px}
.bar>i{display:block;position:relative;overflow:hidden;height:100%%;width:0;border-radius:8px;background:linear-gradient(90deg,#4f63ff,#9a5cff)}
.bar>i::after{content:"";position:absolute;inset:0;background:linear-gradient(90deg,transparent,#fff7,transparent);transform:translateX(-100%%);animation:sheen 1.5s linear infinite}
.row{display:flex;justify-content:space-between;font-size:13px;color:#888;font-variant-numeric:tabular-nums}
.row b{font-weight:650;color:CanvasText}
button{font:inherit;margin-top:22px;padding:8px 18px;border-radius:9px;border:1px solid #8886;background:none;color:inherit;cursor:pointer}
.failed .bar,.failed .row{display:none}
.failed .z{animation:none}
body:not(.failed) button{display:none}
@keyframes sheen{to{transform:translateX(100%%)}}
@keyframes bob{50%%{transform:translateY(-7px)}}
@media (prefers-reduced-motion:reduce){.z,.bar>i::after{animation:none}}
</style></head><body class="%[3]s">
<div class="z" id="z">💤</div>
<h1 id="t" data-failed="%[1]s didn’t start">Waking %[1]s…</h1>
<p id="s">It sleeps while nobody is here, to save memory and power.</p>
<div class="bar" id="b" role="progressbar" aria-label="starting" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><i id="f"></i></div>
<div class="row"><b id="p">0%%</b><span id="e"></span></div>
<button id="r" type="button">Try again</button>
<script nonce="%[6]s">
(function(){
var E=%[4]d,T0=Date.now()-%[5]d,timed=E>0,over=false;
var $=function(i){return document.getElementById(i)};
var f=$('f'),b=$('b'),p=$('p'),e=$('e'),t=$('t'),s=$('s'),z=$('z');
$('r').onclick=function(){location.reload()};
function fail(){over=true;document.body.className='failed';z.textContent='⚠️';
  t.textContent=t.getAttribute('data-failed');s.textContent='Its owner can see why. Try again in a moment.'}
if(document.body.className==='failed'){fail();return}
if(!timed)E=8000;
// the bar reaches 90%% when a start usually ends, then creeps: it never claims to be done before it is
function frac(ms){return ms<=E?0.9*ms/E:0.9+0.09*(1-Math.exp((E-ms)/E))}
function show(x){var n=Math.floor(x*100);f.style.width=(x*100).toFixed(1)+'%%';p.textContent=n+'%%';b.setAttribute('aria-valuenow',n)}
function tick(){if(over)return;var ms=Date.now()-T0,left=Math.ceil((E-ms)/1000);show(frac(ms));
  e.textContent=!timed?'first start: timing it for next time':left>0?'about '+left+' s':'a little longer than usual…';
  setTimeout(tick,100)}
tick();
function ask(){
  fetch(location.href,{headers:{'X-Tshare-Wake':'1'},cache:'no-store',credentials:'same-origin'})
  .then(function(r){return r.json()}).then(function(j){
    // no pause for the bar to fill: this page stays on the screen until the app's own is there
    if(j.state==='awake'){over=true;f.style.transition='width .25s';show(1);z.textContent='✨';e.textContent='ready';location.reload()}
    else if(j.state==='failed')fail();
    else{if(j.expect>0&&!timed){E=j.expect;timed=true}ask()}
  }).catch(function(){if(!over)setTimeout(ask,1500)})
}
ask();
})();
</script></body></html>
`

// ---------------------------------------------------------------------------
// the front door: an app Tailscale mounts directly — a MiroTalk room sits at
// the root of the node — has no secret path in front of it, and a public
// address is found by scanners within the hour. So there, only somebody who
// came through the secret link wakes the server or keeps it awake: they carry
// a cookie from then on. Anyone else is let through while it happens to be up,
// as before, and finds nothing there while it is asleep.

// door opens the front door and returns its port. On a LAN-only share
// visitors reach it directly; otherwise only Tailscale does.
func (z *nap) door(lan bool) (int, error) {
	addr := "127.0.0.1:0"
	if lan {
		addr = ":0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return 0, err
	}
	z.mu.Lock()
	z.ln = ln
	z.mu.Unlock()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if z.known(r) {
			z.admit(w, r)
			z.ServeHTTP(w, r)
			return
		}
		if next := z.peek(); next != nil {
			next.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (z *nap) cookieName() string { return "tshare-d-" + z.s.id }

// known: they hold the cookie, or what they ask for is as good as the secret
// link itself.
func (z *nap) known(r *http.Request) bool {
	if c, err := r.Cookie(z.cookieName()); err == nil && c.Value == z.secret {
		return true
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.opened[r.URL.RequestURI()]
}

// admit makes a visitor known: called where they have shown the secret link.
func (z *nap) admit(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(z.cookieName()); err == nil && c.Value == z.secret {
		return
	}
	https := strings.HasPrefix(z.s.baseURL, "https://") && remoteIsLoopback(r.RemoteAddr) && !z.s.cfg.Local
	http.SetCookie(w, &http.Cookie{Name: z.cookieName(), Value: z.secret, Path: "/",
		MaxAge: int(knownFor / time.Second), HttpOnly: true, Secure: https, SameSite: http.SameSiteLaxMode})
}

// open makes a link as good as the secret one: a room's join link, which is
// what people pass on.
func (z *nap) open(link string) {
	u, err := url.Parse(link)
	if err != nil {
		return
	}
	z.mu.Lock()
	if z.opened == nil {
		z.opened = map[string]bool{}
	}
	z.opened[u.RequestURI()] = true
	z.mu.Unlock()
}

// ---------------------------------------------------------------------------
// the side door: a second link to the same server. One share runs an app, and
// another points at its port (tshare -s http://localhost:8096/music/). Left to
// itself, that one can't tell a server that is asleep from one that isn't
// there, and the first never hears of its visitors: the server would be
// stopped while they use it, and their link would be dead until somebody
// opened the other. So a server that sleeps has a side door, a socket beside
// its share's control socket, where it is what the share's own visitors get:
// woken, waited for and counted. That is where -s goes for it.

func sideDoorOf(id string) string { return filepath.Join(ctlDir(), id+".door") }

type sideDoorKey struct{}

// bySideDoor: the request came in there. It is passed on as it is, and so is
// the answer: the share it comes from has seen to its Host, and will see to
// where a redirect leads.
func bySideDoor(r *http.Request) bool { return r.Context().Value(sideDoorKey{}) != nil }

func (z *nap) sideDoor() {
	path := sideDoorOf(z.s.id)
	os.Remove(path) // left by a crash
	ln, err := net.Listen("unix", path)
	if err != nil {
		z.say("  ⚠ no side door to %s: another share's -s to it won't wake it (%v)", z.name, err)
		return
	}
	z.mu.Lock()
	z.side = ln
	z.mu.Unlock()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		z.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sideDoorKey{}, true)))
	}))
}

// keeperOf is the share here whose on-demand server has this port: up on it
// now or, failing that, last seen on it.
func keeperOf(port int) (keeper stateRec, up, ok bool) {
	for _, r := range loadStates() {
		if port <= 0 || r.ServerPort != port || !recAlive(r) {
			continue
		}
		if r.Demand != "asleep" || len(r.Procs) > 0 { // (still stopping: it isn't gone yet)
			return r, true, true
		}
		keeper, ok = r, true
	}
	return keeper, false, ok
}

// serverTransport is how -s reaches its server. The way is chosen whenever a
// connection is made, so it doesn't matter which share was there first: in by
// the side door if another share keeps that server, else straight to the port.
func serverTransport(u *url.URL) *http.Transport {
	if u.Scheme != "http" || !isLocalServerURL(u.String()) {
		return proxyTransport
	}
	port, t := portOf(u), proxyTransport.Clone()
	straight := t.DialContext
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		keeper, up, ok := keeperOf(port)
		if ok && !up { // asleep, so what answers there is something else — or it, woken since
			if conn, err := straight(ctx, network, addr); err == nil {
				if _, up, _ = keeperOf(port); !up {
					return conn, nil
				}
				conn.Close()
			}
		}
		if ok {
			if conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sideDoorOf(keeper.ID)); err == nil {
				return conn, nil
			}
		}
		return straight(ctx, network, addr)
	}
	return t
}

// portOf is a URL's port, its scheme's own where it names none.
func portOf(u *url.URL) int {
	_, p, _ := net.SplitHostPort(hostPort(u))
	n, _ := strconv.Atoi(p)
	return n
}

// ---------------------------------------------------------------------------
// the share's side

// napOn is the nap of the server on a port, if it has one.
func (s *share) napOn(port int) *nap {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	for _, z := range s.naps {
		if z.port == port && port > 0 {
			return z
		}
	}
	return nil
}

func (s *share) napList() []*nap {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return append([]*nap(nil), s.naps...)
}

func (s *share) closeNaps() {
	for _, z := range s.napList() {
		z.close()
	}
}

// knock is somebody at the secret link of a share whose server has a front
// door: they are known from here on, and the server starts waking.
func (s *share) knock(w http.ResponseWriter, r *http.Request) {
	for _, z := range s.napList() {
		z.mu.Lock()
		door := z.ln != nil
		z.mu.Unlock()
		if door {
			z.admit(w, r)
			z.nudge()
		}
	}
}

// demandLocked is what the share's record says about on demand: asleep,
// waking or awake ("" for a share with nothing that sleeps), how long a start
// takes, and the port its side door stands in for (0: there is none). The
// caller holds stateMu.
func (s *share) demandLocked() (state string, start time.Duration, port int) {
	if len(s.naps) == 0 {
		return "", 0, 0
	}
	z := s.naps[0]
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.side != nil {
		port = z.last
	}
	return [...]string{"asleep", "waking", "awake", "asleep"}[z.state], z.expect, port
}

// demandRow is the line about it in the block a share prints when it starts.
func (s *share) demandRow() string {
	naps := s.napList()
	if len(naps) == 0 {
		return ""
	}
	z := naps[0]
	z.mu.Lock()
	state, expect, idle := z.state, z.expect, z.idle
	z.mu.Unlock()
	row := "💤 " + z.name + " is asleep until the link is opened"
	switch state {
	case napAwake:
		row = "🟢 " + z.name + " is up"
	case napWaking:
		row = "⏰ " + z.name + " is starting"
	}
	if expect > 0 {
		row += " · starts in " + spanOf(expect)
	}
	row += " · stops after " + spanOf(idle) + " idle"
	if !z.asked { // nobody asked for it: say how it is turned off
		row += " (-d never: stays up)"
	}
	return row
}

// demandNote is the same for a line of text: " · 💤 asleep".
func demandNote(state string) string {
	switch state {
	case "asleep":
		return " · 💤 asleep"
	case "waking":
		return " · ⏰ waking"
	case "awake":
		return " · 🟢 awake"
	}
	return ""
}

// recordLocked puts what changed on the share's record at once, so `tshare ls`
// says asleep the moment it is. Before the share has a record there is
// nothing to do: it is still being set up. The caller holds stateMu.
func (s *share) recordLocked() {
	if !s.lastStateWrite.IsZero() {
		s.stateDirty = true
		s.flushStateLocked()
	}
}

// disown drops a server that was stopped while its share goes on (nil: there
// was none), and records how things stand.
func (s *share) disown(p *serverProc) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.procs = slices.DeleteFunc(s.procs, func(q *serverProc) bool { return q == p })
	s.recordLocked()
}

// owned is the servers the share has running now.
func (s *share) owned() []*serverProc {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return append([]*serverProc(nil), s.procs...)
}

// demandFits vets the on-demand flags against what is being shared.
func (s *share) demandFits() error {
	c := s.cfg
	if c.demandOff() {
		if c.DStart != "" || c.DStop != "" {
			return errNeverWithCommands
		}
		return nil
	}
	if _, err := c.idleFor(); err != nil {
		return err
	}
	if (c.DStart != "" || c.DStop != "") && (s.mode != "server" || len(c.RunCmd) > 0 || s.cfg.Ollama) {
		return errors.New("--d-start and --d-stop are for a server tshare doesn't run itself: " +
			"tshare -s <url> -d --d-start '<cmd>' --d-stop '<cmd>'")
	}
	return nil
}

// demandNotes says so when -d was asked for and nothing sleeps, or when what
// sleeps can be woken by anyone. Where nobody asked, there is nothing to say.
func (s *share) demandNotes() {
	c := s.cfg
	if !c.demandAsked() || c.Quiet {
		return
	}
	if len(s.napList()) == 0 {
		switch {
		case s.kuma:
			log.Printf("  ⚠ -d: Uptime Kuma stays up — asleep, it would watch nothing")
		case s.mode == "room" && !s.roomLocal:
			log.Printf("  ⚠ -d: that MiroTalk runs elsewhere (--mirotalk-url): there is nothing here to put to sleep")
		case s.mode == "room":
			// said where it was found running
		case s.keptBy != "":
			log.Printf("  ℹ -d: share %s runs that server, and says how long it may sit idle", s.keptBy)
		case s.mode == "server" && !c.Ollama:
			log.Printf("  ⚠ -d: tshare didn't start that server, so it can't stop it — say how (--d-start, --d-stop),")
			log.Printf("     or let tshare run it: tshare run -d -- <command>")
		default:
			log.Printf("  ℹ -d: nothing here sleeps — it is for a server tshare starts (run, host, a folder's copyparty, a --room)")
		}
		return
	}
	if c.Root && !c.Local && s.getPassword() == "" && !c.locked() {
		log.Printf("  ⚠ -d with --root: there is no secret link here, so anything that finds this address wakes it — add -p or --k-lock")
	}
}

// ---------------------------------------------------------------------------
// a service tshare is told how to start and stop: -s <url> -d --d-start … --d-stop …

type service struct {
	c    *config
	at   *url.URL
	mu   sync.Mutex
	held *exec.Cmd // --d-start itself, if it stays in the foreground as the server
	gone chan struct{}
}

func (v *service) up() bool {
	conn, err := net.DialTimeout("tcp", hostPort(v.at), 800*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (v *service) start() error {
	if v.up() {
		return nil
	}
	lf, err := os.OpenFile(v.logPath(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command("sh", "-c", v.c.DStart)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.Env = withoutEnv(os.Environ(), daemonEnv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		lf.Close()
		return fmt.Errorf("--d-start: %w", err)
	}
	gone := make(chan struct{})
	var runErr error
	go func() { runErr = cmd.Wait(); lf.Close(); close(gone) }()
	for began := time.Now(); ; {
		looked := time.Now()
		if v.up() {
			select {
			case <-gone:
			default: // the command is the server: it is stopped with it
				v.mu.Lock()
				v.held, v.gone = cmd, gone
				v.mu.Unlock()
			}
			return nil
		}
		select {
		case <-gone:
			if runErr != nil {
				return fmt.Errorf("--d-start (%s) failed: %v%s", v.c.DStart, runErr, logTail(v.logPath(), 400))
			}
		default:
		}
		if time.Since(began) > 2*time.Minute {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			return fmt.Errorf("nothing answered at %s within 2m of --d-start (%s)", v.at, v.c.DStart)
		}
		time.Sleep(nextLook(began, looked))
	}
}

func (v *service) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "sh", "-c", v.c.DStop).CombinedOutput(); err != nil && !v.c.Quiet {
		log.Printf("  ⚠ --d-stop (%s) failed: %v %s", v.c.DStop, err, strings.TrimSpace(string(out)))
	}
	v.mu.Lock()
	held, gone := v.held, v.gone
	v.held, v.gone = nil, nil
	v.mu.Unlock()
	if held != nil {
		syscall.Kill(-held.Process.Pid, syscall.SIGTERM)
		select {
		case <-gone:
		case <-time.After(8 * time.Second):
			syscall.Kill(-held.Process.Pid, syscall.SIGKILL)
		}
	}
	for began := time.Now(); v.up() && time.Since(began) < 20*time.Second; { // it is asleep once the port is closed
		time.Sleep(nextLook(began, time.Now()))
	}
}

func (v *service) logPath() string {
	dir := filepath.Join(filepath.Dir(stateDir()), "logs")
	os.MkdirAll(dir, 0o700)
	return filepath.Join(dir, "srv-start-"+strings.NewReplacer(":", "-", "/", "-").Replace(v.at.Host)+".log")
}

// serviceNap is the nap of a server at a URL that these commands start and stop.
func serviceNap(c *config, at *url.URL) napSpec {
	v := &service{c: c, at: at}
	return napSpec{
		name: demandName(shellSplit(c.DStart), at.Host, true), key: "service " + c.DStart,
		launch: func(func(*serverProc)) (*serverProc, *url.URL, error) { return nil, at, v.start() },
		proxy:  func(u *url.URL) http.Handler { return newProxy(u, c, "upstream", false) },
		halt:   func(*serverProc) { v.stop() },
		up: func() *url.URL {
			if v.up() {
				return at
			}
			return nil
		},
	}
}

// launchers are commands that start something else: the name a visitor reads
// is taken from what they start, not from them.
var launchers = map[string]bool{
	"npm": true, "npx": true, "pnpm": true, "yarn": true, "bun": true, "deno": true, "node": true,
	"python": true, "python3": true, "uv": true, "ruby": true, "php": true, "java": true, "go": true,
	"sh": true, "bash": true, "zsh": true, "env": true, "sudo": true, "ssh": true, "docker": true, "podman": true,
	"brew": true, "systemctl": true, "launchctl": true, "service": true, "open": true,
}

// demandName is what the loading page calls the server: the command, unless
// that is only a launcher — then the last word if it names something (docker
// start jellyfin), else what the caller knows it by.
func demandName(argv []string, fallback string, lastWord bool) string {
	if len(argv) == 0 {
		return fallback
	}
	if first := filepath.Base(argv[0]); !launchers[first] {
		return strings.TrimSuffix(first, filepath.Ext(first))
	}
	if last := argv[len(argv)-1]; lastWord && len(argv) > 1 && !strings.HasPrefix(last, "-") && !strings.ContainsAny(last, "/=: ") {
		return strings.TrimSuffix(last, filepath.Ext(last))
	}
	return fallback
}

// ---------------------------------------------------------------------------
// startup times (~/.tshare/startup.json): how long each server took to start,
// which is how long its loading bar runs.

type startTime struct {
	Name  string    `json:"name"`
	First int64     `json:"first_ms"` // its first start: the first setup
	Est   int64     `json:"ms"`       // what a start is expected to take now
	Last  int64     `json:"last_ms"`
	Port  int       `json:"port,omitempty"` // where it listened
	N     int       `json:"starts"`
	At    time.Time `json:"at"`
}

func (t startTime) expected() time.Duration {
	d := time.Duration(t.Est) * time.Millisecond
	if t.N > 0 && d < 300*time.Millisecond {
		d = 300 * time.Millisecond // a bar needs a moment to be seen
	}
	return d
}

var startTimesMu sync.Mutex

func startTimesFile() string { return filepath.Join(filepath.Dir(stateDir()), "startup.json") }

func loadStartTimes() map[string]startTime {
	all := map[string]startTime{}
	if b, err := os.ReadFile(startTimesFile()); err == nil {
		json.Unmarshal(b, &all)
	}
	return all
}

func startTimeOf(key string) (startTime, bool) {
	startTimesMu.Lock()
	defer startTimesMu.Unlock()
	t, ok := loadStartTimes()[key]
	return t, ok && t.N > 0
}

// learnStartTime files a start. The first is the bar's length as it stands;
// each one after pulls it halfway to what was just seen, so one slow morning
// doesn't set it and a server that got faster isn't waited for.
func learnStartTime(key, name string, port int, took time.Duration) startTime {
	startTimesMu.Lock()
	defer startTimesMu.Unlock()
	all := loadStartTimes()
	t, ms := all[key], max(1, took.Milliseconds())
	if t.N == 0 {
		t.First, t.Est = ms, ms
	} else {
		t.Est = (t.Est + ms) / 2
	}
	t.Name, t.Port, t.Last, t.N, t.At = name, port, ms, t.N+1, time.Now().UTC()
	all[key] = t
	os.MkdirAll(filepath.Dir(startTimesFile()), 0o700)
	writeJSON(startTimesFile(), all)
	return t
}

// spanOf writes a short time the way it is said: 0.4s, 8.4s, 45s, 10m, 2h30m.
func spanOf(d time.Duration) string {
	switch {
	case d < 2*time.Minute && d%time.Second == 0:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < 2*time.Minute:
		return fmt.Sprintf("%.0fs", d.Seconds())
	case d < time.Hour && d%time.Minute == 0:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	s := d.Round(time.Second).String() // 2h30m0s
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
