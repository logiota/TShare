//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"io"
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
			f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	z.idleIs(150 * time.Millisecond) // (the watcher looks every 250ms of the 1s it was made with)
	waitFor(t, "it to fall asleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	if _, stops := f.counts(); stops != 1 {
		t.Fatalf("asleep means stopped: %d stops", stops)
	}
	z.idleIs(time.Minute)

	// a browser: the loading page, at once, with the bar's length
	w := napGet(z, "/web/", "Accept", "text/html,application/xhtml+xml", "Sec-Fetch-Dest", "document")
	page := w.Body.String()
	if w.Code != 503 || w.Header().Get("Retry-After") == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("the loading page is a 503 nobody keeps: %d %v", w.Code, w.Header())
	}
	for _, want := range []string{"Waking jellyfin…", `role="progressbar"`, "var E=" + strconv.FormatInt(st.expected().Milliseconds(), 10) + ",", "X-Tshare-Wake", "location.reload()"} {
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
	time.Sleep(700 * time.Millisecond) // several looks of the watcher
	if z.stateNow() != napAwake {
		t.Fatal("it was stopped under a request in flight")
	}
	close(f.slow)
	if code := <-done; code != 200 {
		t.Fatalf("the long request: %d", code)
	}
	waitFor(t, "sleep once it is over", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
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
	learnStartTime("test jellyfin", "jellyfin", 4*time.Second)
	learnStartTime("test jellyfin", "jellyfin", 2*time.Second) // a faster start pulls it halfway
	began := time.Now()
	s, z, f := napRigIn(t, 300*time.Millisecond, "10m", true)
	if starts, _ := f.counts(); starts != 0 || z.stateNow() != napAsleep || time.Since(began) > 250*time.Millisecond {
		t.Fatalf("a server timed before shouldn't be started at setup: %d starts, state %d", starts, z.stateNow())
	}
	s.stateMu.Lock()
	state, start := s.demandLocked()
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
	learnStartTime("test jellyfin", "jellyfin", 2*time.Second) // timed before: with -d it would start asleep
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
	time.Sleep(60 * time.Millisecond)
	z.check() // what its watcher does, a few times a minute
	if _, stops := f.counts(); stops != 1 || z.stateNow() != napAsleep {
		t.Fatalf("left alone it should be stopped: %d stops, state %d", stops, z.stateNow())
	}
	if z.where() != nil {
		t.Error("asleep, it is nowhere")
	}
	// and the next visitor starts it again, behind the loading page
	z.idleIs(time.Hour)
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

// An app Tailscale mounts itself has no secret path in front: there, only
// somebody who came through the secret link wakes it or keeps it up.
func TestOnDemandFrontDoor(t *testing.T) {
	s, z, f := napRig(t, 10*time.Millisecond, "1s")
	s.id = "abc123"
	port, err := z.door(false)
	if err != nil {
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	get := func(path string, cookie *http.Cookie) (*http.Response, string) {
		req, _ := http.NewRequest("GET", base+path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	// up: a stranger is let through, as when Tailscale mounts the app itself
	if resp, body := get("/", nil); resp.StatusCode != 200 || !strings.Contains(body, "app says hello") {
		t.Fatalf("while it is up anyone gets through: %d %q", resp.StatusCode, body)
	}
	// …but doesn't keep it up
	z.idleIs(150 * time.Millisecond)
	var strangers atomic.Int32
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				get("/", nil)
				strangers.Add(1)
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	waitFor(t, "sleep under a scanner's traffic", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	close(stop)
	z.idleIs(time.Minute)
	// asleep: a stranger finds nothing, and wakes nothing
	if resp, _ := get("/", nil); resp.StatusCode != 404 {
		t.Errorf("asleep, a stranger finds nothing: %d", resp.StatusCode)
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
	if resp, body := get("/join", cookies[0]); resp.StatusCode != 200 || !strings.Contains(body, "/join") {
		t.Errorf("a known visitor gets in: %d %q", resp.StatusCode, body)
	}
	// a link that was opened (a room's join link) is as good, and makes its holder known
	z.idleIs(50 * time.Millisecond)
	waitFor(t, "sleep", 3*time.Second, func() bool { return z.stateNow() == napAsleep })
	z.idleIs(time.Minute)
	z.open("https://node.example.ts.net/join?token=abc")
	resp, _ := get("/join?token=abc", nil)
	if resp.StatusCode != 200 || len(resp.Cookies()) != 1 {
		t.Errorf("the join link wakes the room and makes its holder known: %d %v", resp.StatusCode, resp.Cookies())
	}
	if resp, _ := get("/join?token=wrong", nil); resp.StatusCode != 200 { // it is up now: through, as a stranger
		t.Errorf("up again, anyone gets through: %d", resp.StatusCode)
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
