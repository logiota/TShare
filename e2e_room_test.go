//go:build unix && e2e

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeMirotalk answers the way the real one does, as it comes (a room is
// joined with /join?room=…, and a token it can't read is refused) or, where
// its server.js reads "decoded.room", as changed to take sealed links only.
func fakeMirotalk() int {
	src, _ := os.ReadFile("app/src/server.js")
	sealed := strings.Contains(string(src), "decoded.room")
	key := os.Getenv("JWT_KEY") // what is in the environment goes before .env
	if key == "" {
		key = envValue(".env", "JWT_KEY")
	}
	var mu sync.Mutex
	armed := map[string]bool{}
	err := http.ListenAndServe(os.Getenv("FAKE_HOST")+":"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/stats":
			fmt.Fprintf(w, "stats %s", os.Getenv("STATS_ENABLED"))
		case r.URL.Path == "/join" && !sealed && q.Get("room") == "":
			http.Error(w, `{"message":"Direct Room Join: Missing mandatory room parameter!"}`, http.StatusUnauthorized)
		case r.URL.Path == "/join" && !sealed, r.URL.Path == "/join/params" && armed[q.Get("room")]:
			fmt.Fprintf(w, "in room %s as %q", q.Get("room"), q.Get("name"))
		case r.URL.Path == "/join" && strings.Count(q.Get("token"), ".") == 2:
			signed, sig := q.Get("token")[:strings.LastIndex(q.Get("token"), ".")], q.Get("token")[strings.LastIndex(q.Get("token"), ".")+1:]
			mac := hmac.New(sha256.New, []byte(key))
			mac.Write([]byte(signed))
			var c struct{ Room, Name string }
			b, _ := base64.RawURLEncoding.DecodeString(strings.Split(signed, ".")[1])
			if json.Unmarshal(b, &c); sig != base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) || c.Room == "" {
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			armed[c.Room] = true
			http.Redirect(w, r, "/join/params?"+url.Values{"room": {c.Room}, "name": {c.Name}}.Encode(), http.StatusFound)
		case r.URL.Path == "/":
			fmt.Fprint(w, "MiroTalk's front page")
		default:
			http.Redirect(w, r, "/", http.StatusFound)
		}
	}))
	fmt.Fprintln(os.Stderr, err)
	return 1
}

// mirotalkIn makes a checkout: as it comes, or one that takes sealed links.
func mirotalkIn(e *env, name string, sealed bool, key string) string {
	dir := filepath.Join(e.work, name)
	os.MkdirAll(filepath.Join(dir, "app", "src"), 0o755)
	src := "const room = req.query.room;"
	if sealed {
		src = "const room = decoded.room || '';"
	}
	for file, text := range map[string]string{"package.json": "{}", "app/src/server.js": src,
		".env.template": "PORT=3000\nJWT_KEY=example_key # change me\n", ".env": "PORT=3000\nJWT_KEY=" + key + " # mine\n"} {
		os.WriteFile(filepath.Join(dir, file), []byte(text), 0o644)
	}
	return dir
}

func aPort(t *testing.T) string {
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(port)
}

// The join link ends in the room, whichever MiroTalk is installed, with
// nothing to set up — and a key everybody can read opens nothing.
func TestE2ERoomJoinLink(t *testing.T) {
	e := newEnv(t)
	jar, _ := cookiejar.New(nil)
	visitor := &http.Client{Jar: jar, Timeout: 20 * time.Second} // follows links and keeps cookies, as a browser does
	open := func(link string) (int, string) {
		resp, err := visitor.Get(link)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	enter := func(what, link, who string) {
		t.Helper()
		code, body := open(link)
		if want := fmt.Sprintf("in room standup as %q", who); code != 200 || body != want {
			t.Errorf("%s: the link should end in the room: %d %q, want %q\n  %s", what, code, body, want, link)
		}
	}
	for _, c := range []struct {
		what   string
		sealed bool
		key    string
		args   []string
	}{
		{"as it comes", false, "example_key", nil},
		{"as it comes, with a key given", false, "example_key", []string{"--mirotalk-jwt-key", "given"}},
		{"sealed links, the example key", true, "example_key", nil},
		{"sealed links, a key in .env", true, "its-own-key", nil},
		{"sealed links, a key given", true, "its-own-key", []string{"--mirotalk-jwt-key", "given"}},
		{"asleep until the link is opened", true, "example_key", []string{"-d", "3s"}},
	} {
		port := aPort(t)
		dir := mirotalkIn(e, strings.ReplaceAll(c.what, " ", "-"), c.sealed, c.key)
		r := e.share(append([]string{"-l", "--room", "standup", "--mirotalk-dir", dir, "--mirotalk-port", port}, c.args...)...)
		enter(c.what, r.URL+"?go=1", "")
		resp, err := visitor.Post(r.URL, "application/json", strings.NewReader(`{"name":"Ann & Bo"}`))
		var named struct{ URL string }
		if err != nil || json.NewDecoder(resp.Body).Decode(&named) != nil {
			t.Fatalf("%s: a link with a name: %v", c.what, err)
		}
		resp.Body.Close()
		enter(c.what+", with a name", named.URL, "Ann & Bo")
		if hidden := !strings.Contains(named.URL, "standup") && !strings.Contains(named.URL, "Ann"); hidden != c.sealed {
			t.Errorf("%s: sealed %v, and the link is %s", c.what, c.sealed, named.URL)
		}
		here := "http://127.0.0.1:" + port
		if c.sealed {
			forged, _ := (&share{roomName: "x", mirotalkJWTKey: "example_key", roomOrigin: here}).joinURL("")
			if _, body := open(forged); body != "MiroTalk's front page" {
				t.Errorf("%s: a link made with the example key opened %q", c.what, body)
			}
		}
		if _, body := httpGet(here + "/stats"); body != "stats false" {
			t.Errorf("%s: MiroTalk's analytics should be off: %q", c.what, body)
		}
		e.ok("rm", r.ID)
	}
	if fi, err := os.Stat(filepath.Join(e.home, ".tshare", "mirotalk.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key is this user's to read: %v %v", fi, err)
	}

	// one started by hand is joined with the key it has, and its owner told what that is worth
	port, dir := aPort(t), mirotalkIn(e, "by-hand", true, "example_key")
	p := e.startBin("/bin/sh", "-c", "cd '"+dir+"' && PORT="+port+" exec npm start") // on every interface, as the real one
	eventually(t, "the MiroTalk started by hand", 10*time.Second, func() bool { code, _ := httpGet("http://127.0.0.1:" + port); return code == 200 })
	r := e.share("-l", "--room", "standup", "--mirotalk-dir", dir, "--mirotalk-port", port)
	enter("started by hand", r.URL+"?go=1", "")
	if log := e.shareLog(r.ID); !strings.Contains(log, "signs with its example key") {
		t.Errorf("the example key should be pointed out:\n%s", log)
	}
	e.ok("rm", r.ID)
	p.kill()
}

// A mount at the root replaces what is there: something else's stays.
func TestE2ERootIsNotTakenFromSomethingElse(t *testing.T) {
	e := newEnv(t)
	mounts := filepath.Join(e.fakes, "mounts")
	site := filepath.Join(e.work, "site")
	os.MkdirAll(site, 0o755)
	os.WriteFile(filepath.Join(site, "index.html"), []byte("hi"), 0o644)
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	theirs := "funnel 443 / " + other.URL
	dir := mirotalkIn(e, "mirotalk", false, "example_key")
	for _, args := range [][]string{{"--root", site}, {"--room", "--mirotalk-dir", dir, "--mirotalk-port", aPort(t)}} {
		os.WriteFile(mounts, []byte(theirs+"\n"), 0o600)
		if _, out, code := e.tryShare(nil, args...); code == 0 || !strings.Contains(out, "already in use, and not by tshare: it serves "+other.URL) {
			t.Errorf("%v should be refused: exit %d\n%s", args, code, out)
		}
		if b, _ := os.ReadFile(mounts); strings.TrimSpace(string(b)) != theirs {
			t.Errorf("%v: the other mount should be as it was: %q", args, b)
		}
	}
	// theirs for the tailnet only: Funnel there would publish it, so tshare goes elsewhere
	private := "serve 443 / " + other.URL
	os.WriteFile(mounts, []byte(private+"\n"), 0o600)
	p := e.share("--root", site)
	if b, _ := os.ReadFile(mounts); p.HTTPSPort != 8443 || !strings.HasPrefix(string(b), private+"\n") {
		t.Errorf("a public root beside their private one: port %d %q", p.HTTPSPort, b)
	}
	e.ok("rm", p.ID)
	os.WriteFile(mounts, []byte(theirs+"\n"), 0o600)
	other.Close() // nothing behind it any more: left from a crash, as far as anybody can tell
	r := e.share("--root", site)
	if b, _ := os.ReadFile(mounts); !strings.Contains(string(b), "funnel 443 / ") {
		t.Errorf("a dead mount may be replaced: %q", b)
	}
	e.ok("rm", r.ID)
}
