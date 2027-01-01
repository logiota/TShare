//go:build unix && e2e && !nokeys

package main

// Passkeys, end to end: the real binary behind a stand-in Tailscale, and a
// software authenticator doing what a phone's browser does on the trust and
// sign-in pages.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const fakeOrigin = "https://" + fakeHost

// keyClient is one device: its passkey, and the cookies it holds.
type keyClient struct {
	t    *testing.T
	key  *softKey
	base string // the share as tailscaled delivers it: http://127.0.0.1:<port>/
	sess string
}

func (c *keyClient) post(path string, body any) (int, map[string]any, string) {
	c.t.Helper()
	b, _ := json.Marshal(body)
	code, text, h := fetch("POST", c.base+"__k/"+path, string(b), "Content-Type", "application/json")
	var m map[string]any
	json.Unmarshal([]byte(text), &m)
	cookie, _, _ := strings.Cut(h.Get("Set-Cookie"), ";")
	return code, m, cookie
}

// enroll opens the trust link and makes a passkey, as the page's script does.
func (c *keyClient) enroll(code, name string) (int, map[string]any) {
	c.t.Helper()
	_, ch, _ := c.post("challenge", map[string]string{"code": code})
	challenge, _ := ch["challenge"].(string)
	st, m, cookie := c.post("register", c.key.create(code, name, challenge, fakeOrigin, fakeHost))
	if st == 200 {
		c.sess = cookie
	}
	return st, m
}

func (c *keyClient) signIn() (int, map[string]any) {
	c.t.Helper()
	_, ch, _ := c.post("challenge", nil)
	challenge, _ := ch["challenge"].(string)
	st, m, cookie := c.post("login", c.key.get(challenge, fakeOrigin, fakeHost))
	if st == 200 {
		c.sess = cookie
	}
	return st, m
}

func (c *keyClient) get(path string) (int, string) {
	if c.sess == "" {
		return httpGet(c.base + path)
	}
	return httpGet(c.base+path, "Cookie", c.sess)
}

func TestE2EPasskeys(t *testing.T) {
	e := newEnv(t)
	f := e.file("secret.txt", "secret")
	device := func(r stateRec) *keyClient {
		return &keyClient{t: t, key: newSoftKey(), base: fmt.Sprintf("http://127.0.0.1:%d/", r.Port)}
	}

	// a file locked with a passkey, and a trust link good for two devices
	r := e.share("--no-lan", "--k-trust", "2x", "--k-name", "alice", f)
	if !r.Locked || !strings.HasPrefix(r.Trust, fakeOrigin+"/"+r.Token+"/__k/t/") {
		t.Fatalf("the share should be locked and say its trust link: %+v", r)
	}
	code := r.Trust[strings.LastIndex(r.Trust, "/")+1:]
	phone := device(r)
	if st, _ := phone.get("secret.txt"); st != 401 {
		t.Fatalf("locked: a request with no passkey got %d", st)
	}
	if st, body := httpGet(phone.base+"secret.txt", "Accept", "text/html"); st != 200 || !strings.Contains(body, "Sign in with your passkey") || strings.Contains(body, "secret</") {
		t.Fatalf("a browser should get the sign-in page: %d %.120s", st, body)
	}
	if st, body := httpGet(phone.base+"__k/t/"+code, "Accept", "text/html"); st != 200 || !strings.Contains(body, `value="alice" readonly`) {
		t.Fatalf("the trust page: %d %.200s", st, body)
	}
	if st, m := phone.enroll(code, ""); st != 200 || m["name"] != "alice" {
		t.Fatalf("enroll: %d %v", st, m)
	}
	expect(t, "the file, signed in", status(phone.get("secret.txt")), "200 secret")
	if out := e.ok("k", "trusted"); !strings.Contains(out, "alice") || !strings.Contains(out, fakeHost) {
		t.Errorf("tshare k trusted should list alice:\n%s", out)
	}
	if out := e.ok("ls"); !strings.Contains(out, "trust link: "+r.Trust) {
		t.Errorf("tshare ls should still show the trust link (one use left):\n%s", out)
	}
	// the second use closes the link; a third device is too late
	tablet, late := device(r), device(r)
	if st, m := tablet.enroll(code, ""); st != 200 || m["name"] != "alice-2" {
		t.Fatalf("second enroll: %d %v", st, m)
	}
	if st, m := late.enroll(code, ""); st != 410 {
		t.Errorf("a used-up trust link: %d %v", st, m)
	}
	eventually(t, "the used-up trust link to leave tshare ls", 5*time.Second, func() bool { return !strings.Contains(e.ok("ls"), "trust link") })

	// the passkey is this host's, not that share's: it opens any locked share,
	// in front of an app as well as a file
	app := e.share("run", "--no-lan", "--k-lock", "--", "webapp")
	onApp := &keyClient{t: t, key: phone.key, base: fmt.Sprintf("http://127.0.0.1:%d/", app.Port)}
	if st, _ := onApp.get("x/y"); st != 401 {
		t.Fatalf("the app is locked: %d", st)
	}
	if st, m := onApp.signIn(); st != 200 || m["name"] != "alice" {
		t.Fatalf("sign in to the app's share: %d %v", st, m)
	}
	expect(t, "the app, signed in", status(onApp.get("x/y")), "200 hello from webapp /x/y")
	stranger := &keyClient{t: t, key: newSoftKey(), base: onApp.base}
	if st, m := stranger.signIn(); st != 403 || !strings.Contains(fmt.Sprint(m["error"]), "doesn't trust that passkey") {
		t.Errorf("a passkey nobody trusted: %d %v", st, m)
	}

	// the Jellyfin shape: a server that's already running, published at the
	// root of the node — locked all the same, and it never sees the session
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "media %s cookie=%q", r.URL.Path, r.Header.Get("Cookie"))
	}))
	defer up.Close()
	root := e.share("--no-lan", "-s", up.URL, "--root", "--k-lock")
	onRoot := &keyClient{t: t, key: phone.key, base: fmt.Sprintf("http://127.0.0.1:%d/", root.Port)}
	if st, body := onRoot.get("web/index.html"); st != 401 || strings.Contains(body, "media") {
		t.Fatalf("the server at the root is locked: %d %s", st, body)
	}
	if st, m := onRoot.signIn(); st != 200 || m["name"] != "alice" {
		t.Fatalf("sign in at the root: %d %v", st, m)
	}
	if !strings.Contains(onRoot.sess, "tk_") {
		t.Fatalf("a session cookie should come back: %q", onRoot.sess)
	}
	expect(t, "the server at the root, signed in", status(onRoot.get("web/index.html")), `200 media /web/index.html cookie=""`)
	e.ok("rm", root.ID)

	// --k-only: trusted here, but not on this share's list
	only := e.share("--no-lan", "--k-only", "bob", f)
	onOnly := &keyClient{t: t, key: phone.key, base: fmt.Sprintf("http://127.0.0.1:%d/", only.Port)}
	if st, m := onOnly.signIn(); st != 403 || !strings.Contains(fmt.Sprint(m["error"]), "isn't on this share's list") {
		t.Errorf("--k-only bob should keep alice out: %d %v", st, m)
	}

	// untrust: the session a running share gave stops working
	e.ok("k", "untrust", "alice")
	eventually(t, "alice's session to end", 5*time.Second, func() bool { st, _ := onApp.get("x/y"); return st == 401 })
	expect(t, "alice-2 is someone else", status(tablet.get("secret.txt")), "200 secret")

	// --k-trust on its own, with not even a limit: it adds a trusted device
	// and shares nothing. What it prints is the trust link and nothing of a share.
	out, errs, st := e.run("-b", "--no-lan", "--no-qr", "--no-copy", "--no-notify", "--k-trust")
	if st != 0 || !strings.Contains(out, "trust link open in the background") || !strings.Contains(out, "/__k/t/") ||
		!strings.Contains(out, "good for 1 use · 10m") || strings.Contains(out, "sharing in background") {
		t.Fatalf("tshare --k-trust on its own: exit %d\n%s%s", st, out, errs)
	}
	var live []stateRec
	json.Unmarshal([]byte(e.ok("ls", "--json")), &live)
	var alone stateRec
	for _, r := range live {
		if r.Mode == "trust" {
			alone = r
		}
	}
	if alone.Trust == "" || alone.URL != alone.Trust {
		t.Fatalf("a trust link on its own is the share's only link: %+v", alone)
	}
	if listed := e.ok("ls"); !strings.Contains(listed, alone.Trust) || strings.Contains(listed, "🔑 trust link") {
		t.Errorf("tshare ls should show the trust link once, as the link:\n%s", listed)
	}
	e.ok("rm", alone.ID)

	// with a limit, and gone once it's used
	bare := e.share("--no-lan", "--k-trust", "1x")
	if bare.Mode != "trust" || bare.Trust == "" {
		t.Fatalf("tshare --k-trust 1x: %+v", bare)
	}
	laptop := device(bare)
	if st, m := laptop.enroll(bare.Trust[strings.LastIndex(bare.Trust, "/")+1:], "Carol's laptop"); st != 200 || m["name"] != "carols-laptop" {
		t.Fatalf("enroll through a bare trust link: %d %v", st, m)
	}
	eventually(t, "the bare trust share to end once used", 10*time.Second, func() bool { return !strings.Contains(e.ok("ls"), bare.ID) })
	// and tshare k trust is the same thing, with the limit as its argument
	out, errs, st = e.run("k", "trust", "5x,1d", "--name", "dave", "-b", "--json", "--no-lan", "--no-qr", "--no-copy", "--no-notify", "--no-open")
	var kt stateRec
	if json.Unmarshal([]byte(out[max(0, strings.IndexByte(out, '{')):]), &kt); st != 0 || kt.Mode != "trust" || kt.Trust == "" {
		t.Fatalf("tshare k trust: exit %d %+v\n%s", st, kt, errs)
	}
	if st, body := httpGet(fmt.Sprintf("http://127.0.0.1:%d/__k/t/%s", kt.Port, kt.Trust[strings.LastIndex(kt.Trust, "/")+1:]), "Accept", "text/html"); st != 200 || !strings.Contains(body, `value="dave" readonly`) {
		t.Errorf("tshare k trust --name dave: %d %.200s", st, body)
	}

	// what can't work says so
	if _, errs, st := e.run("--k-lock"); st == 0 || !strings.Contains(errs, "go with something to share") {
		t.Errorf("--k-lock alone: exit %d %s", st, errs)
	}
	if _, errs, st := e.run("--k-trust=soon", f); st == 0 || !strings.Contains(errs, "a limit is") {
		t.Errorf("a bad limit: exit %d %s", st, errs)
	}
	// what follows --k-trust is its limit only if it reads as one: this is a
	// locked share of a file that isn't there
	if _, errs, st := e.run("--no-lan", "--k-trust", "soon.txt"); st == 0 || strings.Contains(errs, "a limit is") || !strings.Contains(errs, "soon.txt") {
		t.Errorf("--k-trust <path>: exit %d %s", st, errs)
	}
	withFile := e.share("--no-lan", "--k-trust", f) // no limit, then the target
	if withFile.Mode != "file" || !withFile.Locked || withFile.Trust == "" || withFile.URL == withFile.Trust {
		t.Errorf("--k-trust <file> should lock the file and offer a trust link: %+v", withFile)
	}
	e.ok("rm", withFile.ID)
	// the old names of the secret link's flags still work
	old := e.share("--no-lan", "--name", "blog", f)
	expect(t, "--name is --s-name", old.URL, fakeOrigin+"/blog/secret.txt")
	e.ok("rm", old.ID)
	named := e.share("--no-lan", "--s-name", "blog", "--s-len", "8", f)
	expect(t, "--s-name", named.URL, fakeOrigin+"/blog/secret.txt")
}
