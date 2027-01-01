//go:build unix

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var quietLog = log.New(io.Discard, "", 0)

// likeTailscale is what stands between a visitor and a share: tailscaled ends
// the TLS, and hands requests on with Go's reverse proxy, saying who they are
// from (ipn/ipnlocal/serve.go). to picks where a request goes, nil for its 404.
func likeTailscale(t *testing.T, h2 bool, to func(r *http.Request) (target *url.URL, strip string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target, strip := to(r)
		if target == nil {
			http.NotFound(w, r)
			return
		}
		from := r.Header.Get("Test-From") // the address they come from
		p := &httputil.ReverseProxy{ErrorLog: quietLog, Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Del("Test-From")
			pr.Out.Header.Del("Tailscale-User-Login")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-For", from)
			if who := pr.In.Header.Get("Test-Login"); who != "" {
				pr.Out.Header.Set("Tailscale-User-Login", who)
			}
		}}
		http.StripPrefix(strip, p).ServeHTTP(w, r)
	}))
	srv.EnableHTTP2 = h2
	srv.Config.ErrorLog = quietLog
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// rawAsk sends one HTTP/1.1 request and returns every byte that comes back.
func rawAsk(t *testing.T, addr string, secure bool, method, path, from string, wait time.Duration) (got string, closed bool) {
	t.Helper()
	var c net.Conn
	var err error
	if secure {
		c, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	} else {
		c, err = net.Dial("tcp", addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body := ""
	if method == "POST" || method == "PUT" {
		body = "Content-Length: 4\r\n"
	}
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: node.example.ts.net\r\nTest-From: %s\r\n%s\r\n", method, path, from, body)
	if body != "" {
		io.WriteString(c, "a=1&")
	}
	c.SetReadDeadline(time.Now().Add(wait))
	b, err := io.ReadAll(c)
	ne, late := err.(net.Error)
	return string(b), !(late && ne.Timeout())
}

func TestStrangersGetNoAnswer(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	bouncer = visitors{}
	c := defaultConfig()
	c.Quiet, c.NoNotify = true, true
	g := &guard{s: &share{cfg: c, id: "x"}}
	behind := httptest.NewServer(http.HandlerFunc(g.stranger))
	defer behind.Close()
	at, _ := url.Parse(behind.URL)
	root := func(*http.Request) (*url.URL, string) { return at, "" }

	for _, h2 := range []bool{false, true} {
		front := likeTailscale(t, h2, root)
		for i, method := range []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PROPFIND"} {
			for _, path := range []string{"/", "/wp-login.php", "/.env", "/favicon.ico"} {
				from := fmt.Sprintf("203.0.113.%d", i+1)
				if !h2 {
					if got, closed := rawAsk(t, front.Listener.Addr().String(), true, method, path, from, 5*time.Second); got != "" || !closed {
						t.Errorf("%s %s: a stranger got %q (closed: %v), want nothing", method, path, got, closed)
					}
					continue
				}
				req, _ := http.NewRequest(method, front.URL+path, nil)
				req.Header.Set("Test-From", from)
				if resp, err := front.Client().Do(req); err == nil {
					t.Errorf("HTTP/2 %s %s: a stranger got %s", method, path, resp.Status)
				}
			}
		}
		// HEAD has no body that could break off: it waits, and nothing comes
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, "HEAD", front.URL+"/", nil)
		req.Header.Set("Test-From", "203.0.113.77")
		if resp, err := front.Client().Do(req); err == nil {
			t.Errorf("HEAD (h2 %v): a stranger got %s", h2, resp.Status)
		}
		cancel()
		waitFor(t, "a HEAD whose visitor left to be let go", 3*time.Second, func() bool { return len(held) == 0 })
	}

	// what Tailscale says when nothing is mounted there: that is the lead
	none := likeTailscale(t, false, func(*http.Request) (*url.URL, string) { return nil, "" })
	if got, _ := rawAsk(t, none.Listener.Addr().String(), true, "GET", "/x", "203.0.113.1", 2*time.Second); got == "" {
		t.Error("the stand-in should answer a wrong address, as Tailscale does")
	}
}

// What a share itself answers, and to whom, on the LAN and through Tailscale.
func TestAShareGivesNothingAway(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	bouncer = visitors{}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("in a.txt"), 0o644)
	os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET"), 0o644)
	dir, _ = filepath.EvalSymlinks(dir)
	newDir := func(change func(*config)) *share {
		c := defaultConfig()
		c.Quiet, c.NoNotify = true, true
		change(c)
		return &share{cfg: c, id: "x", mode: "dir", token: "tok", password: c.Password, shutdown: make(chan string, 1),
			roots: []rootEnt{{Name: "dir", Abs: dir, IsDir: true}}}
	}
	plain := newDir(func(*config) {})
	idOnly := newDir(func(c *config) { c.RequireID = true })
	expired := newDir(func(*config) {})
	expired.expiresAt = time.Now().Add(-time.Minute)
	const lan, loop = "192.168.7.7:5000", "127.0.0.1:5000"
	ask := func(s *share, from, path string, hdr ...string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = from
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := answerTo(s, req)
		if rec.Code == 0 && strings.Contains(rec.Body.String(), "SECRET") {
			t.Errorf("%s leaked", path)
		}
		return rec.Code
	}
	xff := []string{"X-Forwarded-For", "203.0.113.50"}
	for _, c := range []struct {
		what string
		got  int
		want int
	}{
		{"LAN, the link", ask(plain, lan, "/tok/a.txt"), 200},
		{"LAN, no secret path", ask(plain, lan, "/a.txt"), 0},
		{"LAN, a wrong one", ask(plain, lan, "/tol/a.txt"), 0},
		{"LAN, a header only Tailscale may set", ask(plain, lan, "/a.txt", xff...), 0},
		{"an expired share, without the link", ask(expired, lan, "/nope"), 0},
		{"an expired share, with it", ask(expired, lan, "/tok/"), 410},
		{"the link, a file that isn't there", ask(plain, lan, "/tok/b.txt"), 404},
		{"the link, a scanner's address", ask(plain, lan, "/tok/wp-login.php"), 0},
		{"the link, a dotfile that is there", ask(plain, lan, "/tok/.env"), 0},
		{"Tailscale, the link", ask(plain, loop, "/a.txt", xff...), 200},
		{"tailnet logins only: a public visitor", ask(idOnly, loop, "/a.txt", xff...), 0},
		{"tailnet logins only: one of the tailnet", ask(idOnly, loop, "/a.txt", append(xff, "Tailscale-User-Login", "ann@example.com")...), 200},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d, want %d (0 is no answer)", c.what, c.got, c.want)
		}
	}
}

func TestProbing(t *testing.T) {
	for p, want := range map[string]bool{
		"/.env": true, "/.env.local": true, "/.git/config": true, "/api/.git/HEAD": true, "/wp-login.php": true,
		"/blog/wp-includes/x.xml": true, "/index.PHP": true, "/cgi-bin/luci": true, "/.aws/credentials": true, "/../etc/passwd": true,
		"/": false, "": false, "/photos/a.jpg": false, "/.well-known/acme-challenge/x": false, "/.cpr/w.hash.js": false,
		"/node_modules/.vite/deps/x.js": false, "/php-notes.txt": false, "/wp.html": false, "/a//b": false,
	} {
		if got := probing(p); got != want {
			t.Errorf("probing(%q) = %v, want %v", p, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// bans

func bansRig(t *testing.T) *share {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	bouncer = visitors{}
	t.Cleanup(func() { bouncer = visitors{} })
	c := defaultConfig()
	c.Quiet, c.NoNotify, c.Password = true, true, "right"
	return &share{cfg: c, id: "x", mode: "file", token: "tok", password: "right", shutdown: make(chan string, 1)}
}

func TestGuessersAreBanned(t *testing.T) {
	s := bansRig(t)
	on := func(a string) bool { bouncer.looked.Store(0); return bouncer.banned(netip.MustParseAddr(a)) }
	guess := func(a string, kind guessKind, what ...string) {
		for _, w := range what {
			s.guess(netip.MustParseAddr(a), kind, w, false)
		}
	}
	// a page that reloads asks for the same thing over and over: one guess
	for i := 0; i < 50; i++ {
		guess("203.0.113.1", guessAddress, "old-link")
		guess("203.0.113.1", guessPassword, "Right")
	}
	if on("203.0.113.1") {
		t.Error("the same wrong link again isn't guessing")
	}
	guess("203.0.113.2", guessAddress, "a", "b", "c", "d")
	if on("203.0.113.2") {
		t.Error("four guesses are not yet too many")
	}
	guess("203.0.113.2", guessAddress, "e")
	if !on("203.0.113.2") || on("203.0.113.3") {
		t.Error("the fifth different one bans that address, and no other")
	}
	if b := loadBans(); len(b) != 1 || !b[0].Auto || time.Until(b[0].Until) < 23*time.Hour || strings.Contains(b[0].Why, "e") && !strings.Contains(b[0].Why, "5 addresses") {
		t.Errorf("the list: %+v", b)
	}
	// somebody who holds a link and asks for things beside it isn't guessing at
	// addresses — but may not guess at passwords either
	bouncer.welcome(netip.MustParseAddr("203.0.113.130"))
	guess("203.0.113.130", guessAddress, "a", "b", "c", "d", "e", "f")
	if on("203.0.113.130") {
		t.Error("a visitor with a link asks for /style.css and the like beside it")
	}
	guess("203.0.113.130", guessPassword, "1", "2", "3", "4", "5")
	if !on("203.0.113.130") {
		t.Error("five wrong passwords ban whoever it is")
	}
	// this machine, its networks and the tailnet are never locked out by counting
	for _, a := range []string{"127.0.0.1", "::1", "100.101.102.103", "fd7a:115c:a1e0::5"} {
		if guess(a, guessPassword, "1", "2", "3", "4", "5", "6"); on(a) {
			t.Errorf("%s was banned", a)
		}
	}
	if own := addrOf(lanIP()); !own.IsLoopback() {
		if guess(own.String(), guessPassword, "1", "2", "3", "4", "5", "6"); on(own.String()) {
			t.Errorf("this machine's own address was banned")
		}
	}
	// --ban never
	s.cfg.Ban = "never"
	if guess("198.51.100.9", guessPassword, "1", "2", "3", "4", "5", "6"); on("198.51.100.9") {
		t.Error("--ban never still banned")
	}
}

func TestBannedNeighboursMakeARange(t *testing.T) {
	s := bansRig(t)
	on := func(a string) bool { bouncer.looked.Store(0); return bouncer.banned(netip.MustParseAddr(a)) }
	ban5 := func(a string) {
		for _, w := range []string{"1", "2", "3", "4", "5"} {
			s.guess(netip.MustParseAddr(a), guessPassword, w, false)
		}
	}
	ban5("203.0.113.1")
	ban5("203.0.113.2")
	if on("203.0.113.200") {
		t.Error("two neighbours don't make a range")
	}
	ban5("203.0.113.3")
	if !on("203.0.113.200") || on("203.0.114.1") {
		t.Error("the third bans the whole /24, and only that")
	}
	if b := loadBans(); len(b) != 1 || b[0].Range.String() != "203.0.113.0/24" {
		t.Errorf("one range in place of its addresses: %+v", b)
	}
	// IPv6: one customer has a /64
	ban5("2001:db8:1:1::5")
	if !on("2001:db8:1:1:ffff::9") || on("2001:db8:1:2::1") {
		t.Error("an IPv6 address stands for its /64")
	}
	ban5("2001:db8:1:2::1")
	ban5("2001:db8:1:3::1")
	if !on("2001:db8:1:ffff::1") || on("2001:db8:2::1") {
		t.Error("three of them for their /48")
	}
	// a home network is never banned as a whole
	for _, a := range []string{"10.9.8.1", "10.9.8.2", "10.9.8.3", "10.9.8.4"} {
		ban5(a)
	}
	if !on("10.9.8.4") || on("10.9.8.5") {
		t.Error("private addresses are banned one by one")
	}
	// a ban by hand outlives the counted ones, and lifting takes what is inside
	hand := ban{Range: netip.MustParsePrefix("198.51.100.0/24"), Why: "by hand"}
	changeBans(func(l []ban) []ban { return mergeBans(l, []ban{hand, hand}) })
	if !on("198.51.100.77") {
		t.Error("a range banned by hand")
	}
	gone, kept := liftBans(loadBans(), []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("198.51.100.7/32")}, false)
	if len(gone) != 4 || len(kept) != 3 {
		t.Errorf("10.0.0.0/8 lifts the four in it, one address doesn't lift a range: gone %v, kept %v", gone, kept)
	}
	// bans that are over are nobody's
	changeBans(func([]ban) []ban {
		return []ban{{Range: hand.Range, Until: time.Now().Add(-time.Second)}}
	})
	if on("198.51.100.77") || len(loadBans()) != 0 {
		t.Error("a ban that is over")
	}
}

func TestParseRange(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7/32", "203.0.113.7/24": "203.0.113.0/24", "2001:db8::1": "2001:db8::/64",
		"2001:db8::1/128": "2001:db8::1/128", "::ffff:203.0.113.7": "203.0.113.7/32", "::ffff:203.0.113.0/120": "203.0.113.0/24",
		"nonsense": "", "203.0.113.7/33": "", "": "",
	} {
		p, err := parseRange(in)
		if got := p.String(); err == nil && got != want || err != nil && want != "" {
			t.Errorf("parseRange(%q) = %s, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "127.0.0.1", "0.0.0.0/1", "::1/128"} {
		if p, err := parseRange(bad); err == nil && checkBan(p) == nil {
			t.Errorf("%s should be refused: it is everybody, or this computer", bad)
		}
	}
}

// A banned visitor gets no answer anywhere: not at the right link with the
// right password, not at an app's door. And it takes no more than a second
// for a ban made elsewhere, or lifted, to count here.
func TestBannedVisitorsGetNoAnswer(t *testing.T) {
	s := bansRig(t)
	f := filepath.Join(t.TempDir(), "f.txt")
	os.WriteFile(f, []byte("the file"), 0o644)
	s.roots = []rootEnt{{Name: "f.txt", Abs: f}}
	ask := func(from, pw string) int {
		req := httptest.NewRequest("GET", "/f.txt?raw=1", nil)
		req.RemoteAddr = "127.0.0.1:9"
		req.Header.Set("X-Forwarded-For", from)
		if pw != "" {
			req.SetBasicAuth("", pw)
		}
		return answerTo(s, req).Code
	}
	for i, want := range []int{401, 401, 401, 401, 401, 0} {
		if got := ask("203.0.113.7", fmt.Sprintf("wrong%d", i)); got != want {
			t.Errorf("wrong password %d: %d, want %d", i+1, got, want)
		}
	}
	if got := ask("203.0.113.7", "right"); got != 0 {
		t.Errorf("banned, the right password gets no answer: %d", got)
	}
	if got := ask("203.0.113.8", "right"); got != 200 {
		t.Errorf("somebody else gets in: %d", got)
	}
	d := &door{s: s, next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "app") }), secret: "c"}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:9"
	req.AddCookie(&http.Cookie{Name: d.cookieName(), Value: "c"})
	for from, want := range map[string]int{"203.0.113.7": 0, "203.0.113.8": 200} {
		req.Header.Set("X-Forwarded-For", from)
		if got := answerTo(d, req).Code; got != want {
			t.Errorf("an app's door, for %s: %d, want %d", from, got, want)
		}
	}
	changeBans(func([]ban) []ban { return nil }) // as `tshare unban --all` does, in a process of its own
	waitFor(t, "a lifted ban to count", 3*time.Second, func() bool { return ask("203.0.113.7", "right") == 200 })
}

func TestVisitorsAreForgotten(t *testing.T) {
	var v visitors
	for i := 0; i < 3*seenMost; i++ {
		v.guessed(netip.AddrFrom4([4]byte{203, byte(i >> 16), byte(i >> 8), byte(i)}), "x")
	}
	if n := len(v.seen); n > seenMost {
		t.Errorf("%d visitors remembered, at most %d", n, seenMost)
	}
}

func BenchmarkBannedCheck(b *testing.B) {
	b.Setenv("HOME", b.TempDir())
	bouncer = visitors{}
	var list []ban
	for i := 0; i < 2000; i++ {
		list = append(list, ban{Range: unitOf(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}))})
	}
	list = append(list, ban{Range: netip.MustParsePrefix("203.0.113.0/24")}, ban{Range: netip.MustParsePrefix("100.0.0.0/12")})
	changeBans(func([]ban) []ban { return list })
	a := netip.MustParseAddr("192.0.2.1")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if bouncer.banned(a) {
			b.Fatal("not on the list")
		}
	}
}
