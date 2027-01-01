//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// standIn is a server that sleeps: it takes `takes` to start, counts its
// starts and stops, and can be told to fail.
type standIn struct {
	t      *testing.T
	takes  time.Duration
	mu     sync.Mutex
	srv    *httptest.Server
	starts int
	stops  int
	fail   error
	slow   chan struct{} // a request to /slow waits for this
	loads  time.Duration // for this long after it is up, only its front page works
	asked  atomic.Int32  // how often it had to say so
}

func (f *standIn) spec(name string) napSpec {
	return napSpec{
		name: name, key: "test " + name,
		launch: func(func(*serverProc)) (*serverProc, *url.URL, error) {
			time.Sleep(f.takes)
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.fail != nil {
				return nil, nil, f.fail
			}
			f.starts++
			ready := time.Now().Add(f.loads)
			f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" && time.Now().Before(ready) {
					f.asked.Add(1)
					http.Error(w, "still loading", http.StatusServiceUnavailable)
					return
				}
				if r.URL.Path == "/slow" {
					<-f.slow
				}
				io.WriteString(w, "app says hello at "+r.URL.Path)
			}))
			u, _ := url.Parse(f.srv.URL)
			return nil, u, nil
		},
		proxy: func(u *url.URL) http.Handler { return newProxy(u, &config{Quiet: true}, "upstream", false) },
		halt: func(*serverProc) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.srv != nil {
				f.srv.Close()
				f.srv = nil
				f.stops++
			}
		},
	}
}

// addr is where the stand-in listens now ("" while it is stopped).
func (f *standIn) addr() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.srv == nil {
		return ""
	}
	return strings.TrimPrefix(f.srv.URL, "http://")
}

func (f *standIn) counts() (starts, stops int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts, f.stops
}

// napRig is a share with one stand-in server on demand, in a home of its own.
func napRig(t *testing.T, takes time.Duration, idle string) (*share, *nap, *standIn) {
	t.Helper()
	return napRigIn(t, takes, idle, false)
}

func napRigIn(t *testing.T, takes time.Duration, idle string, keepHome bool) (*share, *nap, *standIn) {
	t.Helper()
	if !keepHome {
		t.Setenv("HOME", t.TempDir()) // nothing has been timed here
	}
	c := defaultConfig()
	c.Quiet, c.OnDemand = true, idle
	s := &share{cfg: c, id: "", mode: "server", token: "tok", shutdown: make(chan string, 1)}
	f := &standIn{t: t, takes: takes, slow: make(chan struct{})}
	z, err := s.onDemand(f.spec("jellyfin"))
	if err != nil {
		t.Fatalf("onDemand: %v", err)
	}
	t.Cleanup(func() { s.closeNaps(); f.spec("").halt(nil) })
	return s, z, f
}

func (z *nap) idleIs(d time.Duration) {
	z.mu.Lock()
	z.idle = d
	z.settle() // as if somebody had just been there
	z.mu.Unlock()
}

// startsIn sets how long the next start is expected to take.
func (z *nap) startsIn(d time.Duration) {
	z.mu.Lock()
	z.expect = d
	z.mu.Unlock()
}

func (z *nap) stateNow() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.state
}

func waitFor(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func napGet(z http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	z.ServeHTTP(w, r)
	return w
}

// The first setup starts the server, to time it; left alone it is stopped; a
// browser that comes then gets the loading page, timed by that first start,
// and the app once it is up.
func TestOnDemandSleepsAndWakes(t *testing.T) {
	_, z, f := napRig(t, 120*time.Millisecond, "1s")
	if starts, _ := f.counts(); starts != 1 || z.stateNow() != napAwake {
		t.Fatalf("the first setup should start it once: %d starts, state %d", starts, z.stateNow())
	}
	st, ok := startTimeOf("test jellyfin")
	if !ok || st.First < 120 || st.First > 2000 || st.Est != st.First {
		t.Fatalf("the first start should be timed and filed: %+v %v", st, ok)
	}
	if w := napGet(z, "/a"); w.Code != 200 || w.Body.String() != "app says hello at /a" {
		t.Fatalf("awake, a request goes through: %d %q", w.Code, w.Body)
	}

	z.idleIs(150 * time.Millisecond)
	waitFor(t, "it to fall asleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	if _, stops := f.counts(); stops != 1 {
		t.Fatalf("asleep means stopped: %d stops", stops)
	}
	z.idleIs(time.Minute)
	z.startsIn(3 * time.Second)

	// a browser: the loading page, at once, with the bar's length
	w := napGet(z, "/web/", "Accept", "text/html,application/xhtml+xml", "Sec-Fetch-Dest", "document")
	page := w.Body.String()
	if w.Code != 503 || w.Header().Get("Retry-After") == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("the loading page is a 503 nobody keeps: %d %v", w.Code, w.Header())
	}
	for _, want := range []string{"Waking jellyfin…", `role="progressbar"`, "var E=3000,", "X-Tshare-Wake", "location.reload()"} {
		if !strings.Contains(page, want) {
			t.Errorf("the loading page should hold %q", want)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'nonce-") || !strings.Contains(page, `<script nonce="`) {
		t.Errorf("only the page's own script may run: %q", csp)
	}
	// the page asks, and is answered when the server is up
	ask := napGet(z, "/web/", wakeHeader, "1")
	var told struct {
		State  string
		Expect int64
	}
	if json.Unmarshal(ask.Body.Bytes(), &told) != nil || told.State != "awake" || told.Expect <= 0 {
		t.Fatalf("the page's question should be answered once it is up: %s", ask.Body)
	}
	if w := napGet(z, "/web/", "Accept", "text/html"); w.Code != 200 || !strings.Contains(w.Body.String(), "/web/") {
		t.Errorf("then the browser gets the app: %d %q", w.Code, w.Body)
	}
	if starts, _ := f.counts(); starts != 2 {
		t.Errorf("one visit is one start: %d", starts)
	}
	if now, _ := startTimeOf("test jellyfin"); now.N != 2 || now.First != st.First {
		t.Errorf("every start is filed, the first one kept: %+v", now)
	}
}

// Whatever isn't a browser going to a page — an app, a script, curl — is held
// until the server is up: it only sees a slow first reply.
func TestOnDemandHoldsWhatIsNotABrowser(t *testing.T) {
	_, z, f := napRig(t, 100*time.Millisecond, "1s")
	z.idleIs(50 * time.Millisecond)
	waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	z.idleIs(time.Minute)
	began := time.Now()
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes { // a client that opens several connections at once wakes it once
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			hdr := []string{"Accept", "application/json"}
			if i == 0 {
				hdr = []string{"Accept", "text/html", "Sec-Fetch-Dest", "empty"} // a page's own fetch
			}
			codes[i] = napGet(z, "/System/Info", hdr...).Code
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Errorf("request %d should have been held and then served: %d", i, c)
		}
	}
	if took := time.Since(began); took < 100*time.Millisecond {
		t.Errorf("they can't have been served before it started: %s", took)
	}
	if starts, _ := f.counts(); starts != 2 {
		t.Errorf("six requests, one wake: %d starts", starts)
	}
}

// A request in flight — a stream, a download, an open socket — is somebody
// being there: the server isn't stopped under it, however long the idle time.
func TestOnDemandStaysUpWhileInUse(t *testing.T) {
	_, z, f := napRig(t, 10*time.Millisecond, "1s")
	z.idleIs(40 * time.Millisecond)
	done := make(chan int)
	go func() { done <- napGet(z, "/slow").Code }()
	time.Sleep(300 * time.Millisecond) // several times the idle time
	if z.stateNow() != napAwake {
		t.Fatal("it was stopped under a request in flight")
	}
	close(f.slow)
	if code := <-done; code != 200 {
		t.Fatalf("the long request: %d", code)
	}
	waitFor(t, "sleep once it is over", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
}

// It is stopped when the idle time is over: not before, not a while after, and
// counted from the last request.
func TestOnDemandSleepsOnTime(t *testing.T) {
	_, z, _ := napRig(t, 10*time.Millisecond, "1s")
	z.idleIs(400 * time.Millisecond)
	time.Sleep(250 * time.Millisecond)
	napGet(z, "/")
	last := time.Now()
	waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	if after := time.Since(last); after < 400*time.Millisecond || after > 900*time.Millisecond {
		t.Errorf("stopped %s after the last request, want 400ms", after.Round(time.Millisecond))
	}
}

// A start that takes under a second is waited out: a browser gets the app, not
// a loading page that would be gone before it was read. One that then takes
// longer after all gets the page.
func TestOnDemandAShortStartHasNoLoadingPage(t *testing.T) {
	_, z, f := napRig(t, 150*time.Millisecond, "1s")
	nap := func() {
		z.idleIs(20 * time.Millisecond)
		waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
		z.idleIs(time.Minute)
	}
	nap()
	z.startsIn(300 * time.Millisecond)
	if w := napGet(z, "/a", "Accept", "text/html", "Sec-Fetch-Dest", "document"); w.Code != 200 || w.Body.String() != "app says hello at /a" {
		t.Errorf("a short start should be waited out: %d %.80q", w.Code, w.Body)
	}
	nap()
	z.startsIn(100 * time.Millisecond)
	f.takes = 700 * time.Millisecond // asleep: nothing reads it now
	began := time.Now()
	w := napGet(z, "/a", "Accept", "text/html")
	if took := time.Since(began); w.Code != 503 || !strings.Contains(w.Body.String(), "Waking jellyfin…") || took < 200*time.Millisecond {
		t.Errorf("twice the time it should take, and then the loading page: %d after %s", w.Code, took.Round(time.Millisecond))
	}
	// and what isn't a browser is held for as long as it takes
	if w := napGet(z, "/a"); w.Code != 200 {
		t.Errorf("a held request: %d", w.Code)
	}
}

// Somebody who comes while the server is being stopped waits for that, and
// then wakes it: nobody is sent to a server on its way down.
func TestOnDemandAVisitorWhileItStops(t *testing.T) {
	_, z, f := napRig(t, 10*time.Millisecond, "1s")
	halt := z.halt
	z.mu.Lock()
	z.halt = func(p *serverProc) { time.Sleep(200 * time.Millisecond); halt(p) }
	z.mu.Unlock()
	z.idleIs(20 * time.Millisecond)
	waitFor(t, "it to be stopping", 3*time.Second, func() bool { return z.stateNow() == napStopping })
	z.idleIs(time.Minute)
	if w := napGet(z, "/late"); w.Code != 200 || !strings.Contains(w.Body.String(), "/late") {
		t.Errorf("held through the stop and the start: %d %q", w.Code, w.Body)
	}
	if starts, stops := f.counts(); starts != 2 || stops != 1 {
		t.Errorf("one stop, then one start: %d starts, %d stops", starts, stops)
	}
}

// A server that stops on its own is asleep the moment it does, whatever the
// idle time, and is off the share's record; the next visitor starts it again.
// Jellyfin's front page answers seconds before its API does: whoever asks for
// that in between waits a little longer, and doesn't get "503 … is loading".
func TestOnDemandAFrontPageBeforeTheRest(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := defaultConfig()
	c.Quiet = true
	s := &share{cfg: c, mode: "server", token: "tok"}
	f := &standIn{t: t, loads: 400 * time.Millisecond}
	sp, p := f.spec("jellyfin"), &serverProc{name: "jellyfin", done: make(chan struct{})}
	listen := sp.launch
	sp.launch = func(func(*serverProc)) (*serverProc, *url.URL, error) { _, at, err := listen(nil); return p, at, err }
	z, err := s.onDemand(sp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.closeNaps(); f.spec("").halt(nil) })
	r := httptest.NewRequest("POST", "/api", strings.NewReader("a body"))
	w := httptest.NewRecorder()
	if z.ServeHTTP(w, r); w.Code != 503 || f.asked.Load() != 1 {
		t.Errorf("what has a body goes through once, as it is: %d, asked %d times", w.Code, f.asked.Load())
	}
	began := time.Now()
	if w := napGet(z, "/"); w.Code != 200 || time.Since(began) > 200*time.Millisecond {
		t.Errorf("what works already isn't held: %d after %s", w.Code, time.Since(began))
	}
	if w := napGet(z, "/api"); w.Code != 200 || w.Body.String() != "app says hello at /api" || f.asked.Load() < 3 {
		t.Errorf("an early call should wait for its answer: %d %q, asked %d times", w.Code, w.Body, f.asked.Load())
	}

	// once that time is over a 503 is the server's own answer, and one that has died isn't waited for
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer busy.Close()
	ask := func(at string, p *serverProc, left time.Duration) (code int, took time.Duration) {
		u, _ := url.Parse(at)
		px := newProxy(u, &config{Quiet: true}, "upstream", false)
		px.Transport = &warming{px.Transport, p, time.Now(), time.Now().Add(left)}
		began := time.Now()
		return napGet(px, "/api").Code, time.Since(began)
	}
	if code, took := ask(busy.URL, nil, -time.Second); code != 503 || took > 200*time.Millisecond {
		t.Errorf("later, a 503 goes through: %d after %s", code, took)
	}
	if code, took := ask(busy.URL, nil, 300*time.Millisecond); code != 503 || took < 300*time.Millisecond || took > 2*time.Second {
		t.Errorf("a server that only says 503 is given its time: %d after %s", code, took)
	}
	close(p.done)
	gone := httptest.NewServer(nil)
	gone.Close()
	if code, took := ask(gone.URL, p, time.Minute); code != 502 || took > 2*time.Second {
		t.Errorf("one that died: %d after %s", code, took)
	}
}

// …and before that it says 503 from a small server of its own, for as long as
// it takes, and closes the port to hand it over: it isn't up in between.
func TestOnDemandAPortThatClosesOnceMore(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := &url.URL{Scheme: "http", Host: ln.Addr().String()}
	starting := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })}
	go starting.Serve(ln)
	var real atomic.Bool
	go func() {
		time.Sleep(napSilent + 200*time.Millisecond)
		starting.Close()
		time.Sleep(400 * time.Millisecond)
		ln, err := net.Listen("tcp", at.Host)
		if err != nil {
			t.Errorf("the port again: %v", err)
			return
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { real.Store(true) })}
		t.Cleanup(func() { srv.Close() })
		srv.Serve(ln)
	}()
	if answering(at, nil, napAnswer); !real.Load() {
		t.Error("it was taken to be up while its port was closed")
	}
}

func TestOnDemandAServerThatDies(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := defaultConfig()
	c.Quiet = true
	s := &share{cfg: c, mode: "server", token: "tok"}
	f := &standIn{t: t}
	sp := f.spec("crasher")
	listen := sp.launch
	var last *serverProc
	sp.launch = func(born func(*serverProc)) (*serverProc, *url.URL, error) {
		last = &serverProc{name: "crasher", done: make(chan struct{})}
		born(last)
		_, at, err := listen(nil)
		return last, at, err
	}
	z, err := s.onDemand(sp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.closeNaps(); f.spec("").halt(nil) })
	if len(s.owned()) != 1 {
		t.Fatalf("the share should own it: %d", len(s.owned()))
	}
	close(last.done)
	waitFor(t, "it to be seen to have stopped", time.Second, func() bool { return z.stateNow() == napAsleep && len(s.owned()) == 0 })
	if w := napGet(z, "/again"); w.Code != 200 {
		t.Errorf("the next visitor starts it again: %d", w.Code)
	}
	if len(s.owned()) != 1 {
		t.Errorf("and the share owns the new one: %d", len(s.owned()))
	}
}

// How soon to look again: often at first, and never so rarely that it adds
// more than a fiftieth to the start, or a quarter of a second.
func TestNextLook(t *testing.T) {
	for waited, want := range map[time.Duration]time.Duration{
		0: 5 * time.Millisecond, 100 * time.Millisecond: 5 * time.Millisecond,
		time.Second: 20 * time.Millisecond, 5 * time.Second: 100 * time.Millisecond, time.Minute: 250 * time.Millisecond,
	} {
		now := time.Now()
		if got := nextLook(now.Add(-waited), now); got < want || got > want+2*time.Millisecond {
			t.Errorf("after %s: %s, want %s", waited, got, want)
		}
	}
	now := time.Now() // a look that took 80ms isn't repeated 5ms later
	if got := nextLook(now.Add(-time.Second), now.Add(-80*time.Millisecond)); got < 80*time.Millisecond || got > 90*time.Millisecond {
		t.Errorf("after a slow look: %s, want what it took", got)
	}
}

// A folder's link is out before its copyparty is up. A visitor who is quicker
// is held until it is; one who leaves is not served at all; and if it never
// starts, tshare's own pages answer.
func TestFolderEngineHoldsTheFirstVisitor(t *testing.T) {
	s, _ := listingShare(t, 1)
	get := func(ctx context.Context) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/tok/file%200.txt", nil).WithContext(ctx))
		return w
	}
	s.engine = &folderEngine{done: make(chan struct{})}
	gone, leave := context.WithCancel(context.Background())
	leave()
	if w := get(gone); w.Body.Len() != 0 || s.dl.Load() != 0 {
		t.Errorf("a visitor who left before it was up is no download: %d bytes, %d downloads", w.Body.Len(), s.dl.Load())
	}
	time.AfterFunc(120*time.Millisecond, func() {
		s.engine.serve = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "engine at "+r.URL.Path) })
		close(s.engine.done)
	})
	began := time.Now()
	if w := get(context.Background()); w.Body.String() != "engine at /tok/file 0.txt" || time.Since(began) < 100*time.Millisecond {
		t.Errorf("held, then served by the engine: %q after %s", w.Body, time.Since(began))
	}
	s.engine = &folderEngine{done: make(chan struct{}), err: errors.New("no")}
	if s.engine.failed() {
		t.Error("a start that isn't over hasn't failed")
	}
	close(s.engine.done)
	if w := get(context.Background()); !s.engine.failed() || w.Body.String() != "hello" {
		t.Errorf("without an engine tshare serves the folder itself: %d %q", w.Code, w.Body)
	}
}

// A busy page doesn't use up the machine's ports: connections to the server
// behind a share are kept between requests, not made anew for most of them.
// An app redirects to the address it was asked by, which is its own port here
// (Jellyfin: /web to http://127.0.0.1:8096/web/). A visitor stays in the link.
func TestProxyRedirectsStayInTheLink(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", "web/")
			w.WriteHeader(http.StatusFound)
		case "/web", "/a/b/c":
			http.Redirect(w, r, "http://"+r.Host+"/web/?q=a%20b#top", http.StatusMovedPermanently)
		case "/out":
			http.Redirect(w, r, "https://example.com/web/", http.StatusFound)
		default:
			io.WriteString(w, "app at "+r.URL.RequestURI())
		}
	}))
	defer app.Close()
	c := defaultConfig()
	c.Quiet = true
	for _, base := range []string{"", "/sub"} { // -s http://host:port, and http://host:port/sub
		u, _ := url.Parse(app.URL)
		if base != "" {
			sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/sub/a/b" {
					http.Redirect(w, r, "http://"+r.Host+"/sub/web/?q=a%20b", http.StatusFound)
					return
				}
				io.WriteString(w, "app at "+strings.TrimPrefix(r.URL.RequestURI(), base))
			}))
			defer sub.Close()
			u, _ = url.Parse(sub.URL + base)
		}
		s := &share{cfg: c, mode: "server", token: "tok", srvProxy: newProxy(u, c, "upstream", false)}
		link := httptest.NewServer(s)
		defer link.Close()
		want := map[string]string{"/tok/": "/tok/web/", "/tok/web": "/tok/web/?q=a%20b", "/tok/web/": "/tok/web/", "/tok/a/b/c": "/tok/web/?q=a%20b", "/tok/x/y": "/tok/x/y"}
		if base != "" {
			want = map[string]string{"/tok/a/b": "/tok/web/?q=a%20b", "/tok/x/": "/tok/x/"}
		}
		for ask, end := range want {
			resp, err := http.Get(link.URL + ask)
			if err != nil {
				t.Errorf("%s%s: %v", base, ask, err)
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if got := resp.Request.URL; "http://"+got.Host != link.URL || got.RequestURI() != end || string(body) != "app at "+strings.TrimPrefix(end, "/tok") {
				t.Errorf("%s%s ended at %s with %q, want %s in the link", base, ask, got, body, end)
			}
		}
		cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if resp, err := cl.Get(link.URL + "/tok/out"); base == "" && (err != nil || resp.Header.Get("Location") != "https://example.com/web/") {
			t.Errorf("a redirect to somewhere else is the app's business: %v %v", resp, err)
		}
	}
}

func TestProxyKeepsItsConnections(t *testing.T) {
	var made atomic.Int32
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "" {
			w.Header().Set("X-Asked", r.Header.Get("Accept-Encoding"))
		}
		time.Sleep(time.Millisecond)
		io.WriteString(w, "ok")
	}))
	up.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			made.Add(1)
		}
	}
	up.Start()
	defer up.Close()
	u, _ := url.Parse(up.URL)
	p := newProxy(u, &config{Quiet: true}, "upstream", false)
	const visitors, each = 40, 25
	var wg sync.WaitGroup
	for i := 0; i < visitors; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				w := httptest.NewRecorder()
				p.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
				if w.Code != 200 || w.Header().Get("X-Asked") != "" {
					t.Errorf("%d, asked for %q on the visitor's behalf", w.Code, w.Header().Get("X-Asked"))
				}
			}
		}()
	}
	wg.Wait()
	if n := made.Load(); n > 2*visitors {
		t.Errorf("%d requests, %d at a time, made %d connections", visitors*each, visitors, n)
	}
}

// A start that fails says so — to the page, to the held request — without
// the server's last words, and the next try waits a moment.
func TestOnDemandAStartThatFails(t *testing.T) {
	_, z, f := napRig(t, 10*time.Millisecond, "1s")
	z.idleIs(30 * time.Millisecond)
	waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	z.idleIs(time.Minute)
	f.mu.Lock()
	f.fail = errors.New("exited during startup: DB_PASSWORD=hunter2 is wrong")
	f.mu.Unlock()

	held := napGet(z, "/api")
	if held.Code != 503 || strings.Contains(held.Body.String(), "hunter2") {
		t.Errorf("a held request is told it didn't start, and no more: %d %q", held.Code, held.Body)
	}
	page := napGet(z, "/", "Accept", "text/html")
	if page.Code != 503 || !strings.Contains(page.Body.String(), `class="failed"`) || strings.Contains(page.Body.String(), "hunter2") {
		t.Errorf("a browser gets the page saying so, and no more: %d", page.Code)
	}
	if ask := napGet(z, "/", wakeHeader, "1"); !strings.Contains(ask.Body.String(), `"failed"`) {
		t.Errorf("the page's question: %s", ask.Body)
	}
	// fixed: after the pause, the next visitor starts it
	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	z.mu.Lock()
	z.failed = time.Now().Add(-napRetry)
	z.mu.Unlock()
	if w := napGet(z, "/api"); w.Code != 200 {
		t.Errorf("once it starts again, it serves: %d", w.Code)
	}
}

// What has been timed before starts asleep: the share is up at once, and the
// first visitor gets the bar at the length that was learnt.
func TestOnDemandKnownServersStartAsleep(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	learnStartTime("test jellyfin", "jellyfin", 0, 4*time.Second)
	learnStartTime("test jellyfin", "jellyfin", 0, 2*time.Second) // a faster start pulls it halfway
	began := time.Now()
	s, z, f := napRigIn(t, 300*time.Millisecond, "10m", true)
	if starts, _ := f.counts(); starts != 0 || z.stateNow() != napAsleep || time.Since(began) > 250*time.Millisecond {
		t.Fatalf("a server timed before shouldn't be started at setup: %d starts, state %d", starts, z.stateNow())
	}
	s.stateMu.Lock()
	state, start, _ := s.demandLocked()
	s.stateMu.Unlock()
	if state != "asleep" || start != 3*time.Second {
		t.Errorf("the record: %q, a start of %s (want asleep, 3s)", state, start)
	}
	if row := s.demandRow(); !strings.Contains(row, "jellyfin is asleep") || !strings.Contains(row, "starts in 3s") || !strings.Contains(row, "stops after 10m idle") {
		t.Errorf("the share's block: %q", row)
	}
	if page := napGet(z, "/", "Accept", "text/html").Body.String(); !strings.Contains(page, "var E=3000,") {
		t.Error("the bar should run for the 3s that were learnt")
	}
	if b, err := os.ReadFile(filepath.Join(os.Getenv("HOME"), ".tshare", "startup.json")); err != nil || !strings.Contains(string(b), `"first_ms": 4000`) {
		t.Errorf("startup.json keeps the first start: %s %v", b, err)
	}
}

// With no -d a server is still behind the door: it starts with its share, as
// it always did — timed before or not — and is stopped after 90 minutes with
// nobody there. The next visitor starts it again. -d never is the old way.
func TestOnDemandIsTheDefault(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	learnStartTime("test jellyfin", "jellyfin", 0, 2*time.Second) // timed before: with -d it would start asleep
	s, z, f := napRigIn(t, 10*time.Millisecond, "", true)
	if starts, _ := f.counts(); starts != 1 || z.stateNow() != napAwake || z.asked {
		t.Fatalf("with no -d the server starts with its share: %d starts, state %d", starts, z.stateNow())
	}
	if z.idle != 90*time.Minute {
		t.Errorf("it may sit idle for 90 minutes, not %s", z.idle)
	}
	if at := z.where(); at == nil || at.Host != f.addr() {
		t.Errorf("where it is up: %v, want %s", at, f.addr())
	}
	row := s.demandRow()
	for _, want := range []string{"jellyfin is up", "stops after 1h30m idle", "-d never"} {
		if !strings.Contains(row, want) {
			t.Errorf("the share's block should say %q: %q", want, row)
		}
	}
	if rec := napGet(z, "/"); rec.Code != 200 {
		t.Fatalf("up, it answers: %d", rec.Code)
	}
	// nobody for the idle time: stopped, as with -d
	z.idleIs(40 * time.Millisecond)
	waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	if _, stops := f.counts(); stops != 1 || z.stateNow() != napAsleep {
		t.Fatalf("left alone it should be stopped: %d stops, state %d", stops, z.stateNow())
	}
	if z.where() != nil {
		t.Error("asleep, it is nowhere")
	}
	// and the next visitor starts it again, behind the loading page
	z.idleIs(time.Hour)
	z.startsIn(5 * time.Second)
	if rec := napGet(z, "/", "Accept", "text/html"); rec.Code != 503 || !strings.Contains(rec.Body.String(), "jellyfin") {
		t.Errorf("a browser should get the loading page: %d", rec.Code)
	}
	waitFor(t, "the server to be up again", 3*time.Second, func() bool { starts, _ := f.counts(); return starts == 2 && z.stateNow() == napAwake })

	// -d never: nothing is put behind a door at all
	c := defaultConfig()
	for _, word := range []string{"never", "off", "Never"} {
		if c.OnDemand = word; c.onDemand() || c.demandAsked() || !c.demandOff() {
			t.Errorf("-d %s should keep servers up", word)
		}
	}
	if c.OnDemand = "30m"; !c.onDemand() || !c.demandAsked() || c.demandOff() {
		t.Error("-d 30m is asked for")
	}
}

// A share that closes stops what is up, and what is on its way up; nothing
// wakes after that.
func TestOnDemandClosesWithItsShare(t *testing.T) {
	s, z, f := napRig(t, 10*time.Millisecond, "10m")
	s.closeNaps()
	if _, stops := f.counts(); stops != 1 {
		t.Errorf("closing stops the server: %d stops", stops)
	}
	if w := napGet(z, "/"); w.Code != 503 {
		t.Errorf("a closed share wakes nothing: %d", w.Code)
	}
	if starts, _ := f.counts(); starts != 1 {
		t.Errorf("…and starts nothing: %d", starts)
	}
}

// An app at the root of the node has no secret path in front: there, only
// somebody who came through the secret link gets in, wakes it or keeps it up.
// Anybody else gets no answer, whether it is up or asleep.
func TestOnDemandFrontDoor(t *testing.T) {
	bouncer = visitors{}
	s, z, f := napRig(t, 10*time.Millisecond, "1s")
	s.id, s.mode, s.roomName, s.mirotalkJWTKey = "abc123", "room", "standup", "k"
	d, err := s.openDoor(z, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.closeDoors)
	base := "http://127.0.0.1:" + strconv.Itoa(d.port())
	from := "203.0.113.7"
	get := func(path string, cookie *http.Cookie) (int, string, []*http.Cookie) {
		req, _ := http.NewRequest("GET", base+path, nil)
		req.Header.Set("X-Forwarded-For", from) // as Tailscale hands it over
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", nil
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return 0, "", nil // broken off: what Tailscale passes on is nothing
		}
		return resp.StatusCode, string(b), resp.Cookies()
	}
	if code, body, _ := get("/", nil); code != 0 {
		t.Fatalf("a stranger gets no answer while it is up: %d %q", code, body)
	}
	// …and doesn't keep it up
	z.idleIs(150 * time.Millisecond)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				get("/", nil)
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	waitFor(t, "sleep under a scanner's traffic", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	close(stop)
	z.idleIs(time.Minute)
	if code, _, _ := get("/", nil); code != 0 {
		t.Errorf("asleep, a stranger gets no answer: %d", code)
	}
	if starts, _ := f.counts(); starts != 1 || z.stateNow() != napAsleep {
		t.Errorf("a stranger must not wake it: %d starts", starts)
	}
	// the secret link was opened: a cookie, and the wake is under way
	w := httptest.NewRecorder()
	s.knock(w, httptest.NewRequest("GET", "/tok/", nil))
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "tshare-d-abc123" || !cookies[0].HttpOnly || cookies[0].Path != "/" {
		t.Fatalf("opening the secret link should make the visitor known: %+v", cookies)
	}
	waitFor(t, "the knock to wake it", 3*time.Second, func() bool { return z.stateNow() == napAwake })
	from = "203.0.113.8"
	if code, body, _ := get("/lobby", cookies[0]); code != 200 || !strings.Contains(body, "/lobby") {
		t.Errorf("a known visitor gets in: %d %q", code, body)
	}
	if code, _, _ := get("/app.webmanifest", nil); code != 200 {
		t.Errorf("…and so do the requests their browser sends without the cookie: %d", code)
	}
	// a join link is as good, whoever's name is in it: it wakes the room, and
	// makes its holder known
	z.idleIs(50 * time.Millisecond)
	waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	z.idleIs(time.Minute)
	from = "203.0.113.9"
	forged, _ := (&share{roomName: "standup", mirotalkJWTKey: "guessed"}).joinURL("")
	other, _ := (&share{roomName: "elsewhere", mirotalkJWTKey: "k"}).joinURL("")
	for _, link := range []string{forged, other, "/join?room=standup", "/join?token=", "/join"} {
		if code, _, _ := get(link, nil); code != 0 {
			t.Errorf("%s isn't a join link of this room: %d", link, code)
		}
	}
	link, _ := s.joinURL("Ann")
	if code, _, cookies := get(link, nil); code != 200 || len(cookies) != 1 {
		t.Errorf("the join link wakes the room and makes its holder known: %d %v", code, cookies)
	}
	// a MiroTalk that doesn't read sealed links is joined by the room's name
	s.mirotalkJWTKey, from = "", "203.0.113.10"
	if code, _, _ := get("/join?room=other", nil); code != 0 {
		t.Errorf("another room: %d", code)
	}
	if code, _, _ := get("/join?room=standup&name=Bo", nil); code != 200 {
		t.Errorf("the room by its name: %d", code)
	}
}

// Another share's -s to the port of a server that sleeps goes in by the side
// door: its visitors are waited for and counted like the first share's own.
func TestOnDemandASecondLink(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "tsdoor-") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("HOME", home)

	// the first share: an app with a port of its own
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	at := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port)}
	var starts atomic.Int32
	var app *http.Server
	hold := make(chan struct{})
	c := defaultConfig()
	c.Quiet, c.OnDemand = true, "1h"
	first := &share{cfg: c, id: "keeper", mode: "server", token: "one", createdAt: time.Now(), lastStateWrite: time.Now()}
	z, err := first.onDemand(napSpec{
		name: "notes", key: "test notes", port: port,
		launch: func(func(*serverProc)) (*serverProc, *url.URL, error) {
			ln, err := net.Listen("tcp", at.Host)
			if err != nil {
				return nil, nil, err
			}
			starts.Add(1)
			app = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/s/old":
					http.Redirect(w, r, "http://"+r.Host+"/s/new?x=1", http.StatusFound)
				case "/s/stream":
					w.(http.Flusher).Flush()
					<-hold
				}
				io.WriteString(w, "notes at "+r.URL.RequestURI())
			})}
			go app.Serve(ln)
			return nil, at, nil
		},
		proxy: func(u *url.URL) http.Handler { return newProxy(u, c, "upstream", false) },
		halt:  func(*serverProc) { app.Close() },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer first.closeNaps()
	record := func() (rec stateRec) {
		b, _ := os.ReadFile(stateFile("keeper"))
		json.Unmarshal(b, &rec)
		return rec
	}
	put := func(state string) { // to sleep, now
		t.Helper()
		z.idleIs(time.Millisecond)
		waitFor(t, "the app to be "+state, 5*time.Second, func() bool { return record().Demand == state })
		z.idleIs(time.Hour)
	}

	// the second: -s to a part of the same app, by another name for this machine
	second := func() (*share, *httptest.Server) {
		c2 := defaultConfig()
		c2.Quiet, c2.Server, c2.Paths = true, true, []string{"http://localhost:" + strconv.Itoa(port) + "/s/"}
		s := &share{cfg: c2, id: "second", token: "two"}
		if err := setupServer(c2, s); err != nil {
			t.Fatal(err)
		}
		link := httptest.NewServer(s)
		t.Cleanup(link.Close)
		return s, link
	}
	get := func(link *httptest.Server, path string) (string, string) {
		t.Helper()
		resp, err := http.Get(link.URL + "/two" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Request.URL.RequestURI()
	}
	put("asleep")
	if rec := record(); rec.ServerPort != port {
		t.Fatalf("the record says where the server was: %+v", rec)
	}
	s2, link := second()
	if s2.keptBy != "keeper" || len(s2.napList()) != 0 {
		t.Errorf("the second share should know whose server it is (%q), and not sleep itself", s2.keptBy)
	}
	if body, _ := get(link, "/a?q=1"); body != "notes at /s/a?q=1" || starts.Load() != 2 {
		t.Errorf("the second link wakes the app: %q, %d starts", body, starts.Load())
	}
	// its redirects stay in the link they were followed from
	if body, end := get(link, "/old"); body != "notes at /s/new?x=1" || end != "/two/new?x=1" {
		t.Errorf("a redirect ended at %s with %q", end, body)
	}

	// used by the second link only, it stays up past its idle time; left alone, it doesn't
	z.idleIs(300 * time.Millisecond)
	for i := 0; i < 10; i++ {
		get(link, "/x")
		time.Sleep(80 * time.Millisecond)
	}
	stream, err := http.Get(link.URL + "/two/stream") // and an open stream is somebody
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	if z.stateNow() != napAwake || starts.Load() != 2 {
		t.Errorf("in use through the second link, it should stay up: state %d, %d starts", z.stateNow(), starts.Load())
	}
	close(hold)
	io.Copy(io.Discard, stream.Body)
	stream.Body.Close()
	waitFor(t, "it to sleep once the second link is left alone", 5*time.Second, func() bool { return record().Demand == "asleep" })

	// something else has taken the port meanwhile: that is what -s means then
	other, err := net.Listen("tcp", at.Host)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "something else") })}
	go srv.Serve(other)
	_, fresh := second()
	if body, _ := get(fresh, "/x"); body != "something else" || starts.Load() != 2 {
		t.Errorf("with something else on the port: %q, %d starts", body, starts.Load())
	}
	srv.Close()

	// the first share is over: the port is just a port, and its side door is gone
	first.closeNaps()
	if _, err := os.Stat(sideDoorOf("keeper")); !os.IsNotExist(err) {
		t.Errorf("the side door should go with its share: %v", err)
	}
	if body, _ := get(fresh, "/x"); body != "502 upstream not reachable\n" {
		t.Errorf("with nothing there: %q", body)
	}
}

func TestOnDemandFlags(t *testing.T) {
	// -d may come without its time: what follows is the time only if it reads as one
	for _, tc := range []struct{ in, want string }{
		{"-d ~/Music", "--d=90m ~/Music"},
		{"-d 1h ~/Music", "-d 1h ~/Music"},
		{"-d never ~/Music", "-d never ~/Music"},
		{"-d off", "-d off"},
		{"--on-demand", "--on-demand=90m"},
		{"run -d -- jellyfin -d", "run --d=90m -- jellyfin -d"},
		{"-d 0 x", "--d=90m 0 x"},
		{"-d=90s x", "-d=90s x"},
	} {
		if got := strings.Join(optionalLimits(strings.Fields(tc.in)), " "); got != tc.want {
			t.Errorf("%q → %q, want %q", tc.in, got, tc.want)
		}
	}
	c := defaultConfig()
	if !c.onDemand() || c.demandAsked() {
		t.Error("with no flag: on, and not asked for")
	}
	if d, err := c.idleFor(); err != nil || d != 90*time.Minute {
		t.Errorf("with no flag a server may sit idle for 90m: %s %v", d, err)
	}
	if err := parseArgs(optionalLimits([]string{"-d", "x"}), c); err != nil || !c.onDemand() || !c.demandAsked() {
		t.Fatalf("-d: %v", err)
	}
	if d, err := c.idleFor(); err != nil || d != 90*time.Minute {
		t.Errorf("-d alone is 90m: %s %v", d, err)
	}
	never := defaultConfig()
	if err := parseArgs(optionalLimits([]string{"-d", "never", "x"}), never); err != nil || never.onDemand() || len(never.Paths) != 1 {
		t.Fatalf("-d never: %v, on demand %v, paths %v", err, never.onDemand(), never.Paths)
	}
	never.DStart, never.DStop = "docker start x", "docker stop x"
	if err := (&share{cfg: never, mode: "server"}).demandFits(); err == nil || !strings.Contains(err.Error(), "-d never") {
		t.Errorf("--d-start with -d never: %v", err)
	}
	c.OnDemand = "soon"
	if _, err := c.idleFor(); err == nil || !strings.Contains(err.Error(), "-d takes the time") {
		t.Errorf("a bad idle time should say what -d takes: %v", err)
	}
	// the commands are for a server tshare doesn't run
	s := &share{cfg: &config{DStart: "docker start x", DStop: "docker stop x"}, mode: "file"}
	if err := s.demandFits(); err == nil || !strings.Contains(err.Error(), "-s <url>") {
		t.Errorf("--d-start with a file: %v", err)
	}
	s.mode = "server"
	if err := s.demandFits(); err != nil {
		t.Errorf("--d-start with -s: %v", err)
	}
	// what a visitor reads
	for _, tc := range []struct {
		argv     string
		last     bool
		fallback string
		want     string
	}{
		{"jellyfin", false, "media", "jellyfin"},
		{"/opt/jellyfin/jellyfin.sh --nowebclient", false, "media", "jellyfin"},
		{"npm start", false, "myapp", "myapp"},
		{"docker start jellyfin", true, "localhost:8096", "jellyfin"},
		{"systemctl --user start jellyfin.service", true, "localhost:8096", "jellyfin"},
		{"sh -c ./up", true, "localhost:8096", "localhost:8096"},
	} {
		if got := demandName(strings.Fields(tc.argv), tc.fallback, tc.last); got != tc.want {
			t.Errorf("demandName(%q) = %q, want %q", tc.argv, got, tc.want)
		}
	}
	for d, want := range map[time.Duration]string{400 * time.Millisecond: "0.4s", 8400 * time.Millisecond: "8.4s",
		4 * time.Second: "4s", 45 * time.Second: "45s", 10 * time.Minute: "10m", 150 * time.Minute: "2h30m"} {
		if got := spanOf(d); got != want {
			t.Errorf("spanOf(%s) = %q, want %q", d, got, want)
		}
	}
}
