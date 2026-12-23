//go:build unix && !nokeys

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// softKey is an authenticator in software: what a phone's passkey does, for
// tests. It signs exactly what a real one signs.
type softKey struct {
	priv   *ecdsa.PrivateKey
	id     []byte
	count  uint32
	synced bool // a synced passkey's counter stays 0
}

func newSoftKey() *softKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 20)
	rand.Read(id)
	return &softKey{priv: k, id: id}
}

func (a *softKey) authData(rpID string, attest bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	flags := byte(authUserPresent | 0x04)
	if attest {
		flags |= authAttested
	}
	if !a.synced {
		a.count++
	}
	ad := append(append([]byte{}, h[:]...), flags)
	ad = binary.BigEndian.AppendUint32(ad, a.count)
	if attest {
		ad = append(ad, make([]byte, 16)...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.id)))
		ad = append(append(ad, a.id...), 0xa0) // where the COSE key goes; the gate never reads it
	}
	return ad
}

func softClientData(ceremony, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": ceremony, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create.
func (a *softKey) create(code, name, challenge, origin, rpID string) keyReq {
	spki, _ := x509.MarshalPKIXPublicKey(&a.priv.PublicKey)
	return keyReq{Code: code, Name: name, ID: b64u.EncodeToString(a.id),
		Client: b64u.EncodeToString(softClientData("webauthn.create", challenge, origin)),
		Auth:   b64u.EncodeToString(a.authData(rpID, true)), Pub: b64u.EncodeToString(spki)}
}

// get answers navigator.credentials.get.
func (a *softKey) get(challenge, origin, rpID string) keyReq {
	cdj, ad := softClientData("webauthn.get", challenge, origin), a.authData(rpID, false)
	ch := sha256.Sum256(cdj)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	return keyReq{ID: b64u.EncodeToString(a.id), Client: b64u.EncodeToString(cdj),
		Auth: b64u.EncodeToString(ad), Sig: b64u.EncodeToString(sig)}
}

func TestTrustLimit(t *testing.T) {
	for in, want := range map[string]string{
		"1x": "1 use", "5x": "5 uses", "10m": "10m", "1d,5x": "5 uses · 1d", "5x 2h": "5 uses · 2h", "1X": "1 use",
		"90s": "1m30s", "1.5d": "1d12h",
	} {
		l, err := parseTrustLimit(in)
		if err != nil || l.String() != want {
			t.Errorf("parseTrustLimit(%q) = %q, %v; want %q", in, l.String(), err, want)
		}
	}
	for _, bad := range []string{"", "x", "0x", "-1x", "never", "1x,2x", "1h,2h", "soon", "3"} {
		if l, err := parseTrustLimit(bad); err == nil {
			t.Errorf("parseTrustLimit(%q) = %+v, want an error", bad, l)
		}
	}
}

func TestTrustOffer(t *testing.T) {
	ended := make(chan string, 2)
	o := newTrustOffer(trustLimit{uses: 2}, func(why string) { ended <- why })
	if !o.take() || !o.open() {
		t.Fatal("the first of two uses should leave it open")
	}
	if !o.take() || o.open() || o.take() {
		t.Fatal("the second use is the last")
	}
	if why := <-ended; why != "it has been used" {
		t.Errorf("ended because %q", why)
	}
	o = newTrustOffer(trustLimit{dur: 30 * time.Millisecond}, func(why string) { ended <- why })
	if !o.take() || !o.take() {
		t.Fatal("a time limit alone takes any number of uses")
	}
	select {
	case why := <-ended:
		if why != "its time is up" || o.open() || o.take() {
			t.Errorf("after its time: %q open=%v", why, o.open())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the offer never ran out")
	}
	var none *trustOffer
	if none.open() || none.take() {
		t.Error("no offer is a closed one")
	}
}

// keyRig is a locked share's gate, reached as tailscaled would reach it.
type keyRig struct {
	t *testing.T
	g *keyGate
}

const (
	rigOrigin = "https://node.example.ts.net"
	rigRP     = "node.example.ts.net"
)

func newKeyRig(t *testing.T, set func(c *config)) *keyRig {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	c := defaultConfig()
	c.NoNotify, c.Quiet = true, true
	set(c)
	if err := checkKeyFlags(c); err != nil {
		t.Fatal(err)
	}
	s := &share{cfg: c, mode: "file", token: "tok", baseURL: rigOrigin + "/tok", shutdown: make(chan string, 1)}
	if err := setupKeys(c, s); err != nil {
		t.Fatal(err)
	}
	v, _ := keyGates.Load(s)
	return &keyRig{t: t, g: v.(*keyGate)}
}

// do makes a request under the share; body is sent as JSON when not nil.
func (k *keyRig) do(method, rel string, body any, cookie *http.Cookie, hdr ...string) (*httptest.ResponseRecorder, bool) {
	var rd bytes.Buffer
	if body != nil {
		json.NewEncoder(&rd).Encode(body)
	}
	r := httptest.NewRequest(method, "/"+rel, &rd)
	r.RemoteAddr = "127.0.0.1:50000"
	r.Header.Set("Accept", "text/html")
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	handled := k.g.serve(w, r, rel, false)
	return w, handled
}

func (k *keyRig) json(w *httptest.ResponseRecorder) map[string]any {
	var m map[string]any
	json.Unmarshal(w.Body.Bytes(), &m)
	return m
}

func (k *keyRig) challenge(code string) (string, map[string]any) {
	k.t.Helper()
	w, _ := k.do("POST", "__k/challenge", map[string]string{"code": code}, nil)
	m := k.json(w)
	ch, _ := m["challenge"].(string)
	if w.Code != 200 || ch == "" || m["rpId"] != rigRP {
		k.t.Fatalf("challenge: %d %s", w.Code, w.Body)
	}
	return ch, m
}

func sessionOf(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, "tk_") {
			return c
		}
	}
	return nil
}

func (k *keyRig) enroll(a *softKey, name string) (*httptest.ResponseRecorder, *http.Cookie) {
	k.t.Helper()
	ch, m := k.challenge(k.g.code)
	if m["userId"] == nil {
		k.t.Fatal("a challenge for the trust link should carry a user id")
	}
	w, _ := k.do("POST", "__k/register", a.create(k.g.code, name, ch, rigOrigin, rigRP), nil)
	return w, sessionOf(w)
}

func (k *keyRig) signIn(a *softKey) (*httptest.ResponseRecorder, *http.Cookie) {
	k.t.Helper()
	ch, _ := k.challenge("")
	w, _ := k.do("POST", "__k/login", a.get(ch, rigOrigin, rigRP), nil)
	return w, sessionOf(w)
}

func TestPasskeyGate(t *testing.T) {
	k := newKeyRig(t, func(c *config) { c.KTrust = "2x" })
	phone, laptop, stranger := newSoftKey(), newSoftKey(), newSoftKey()

	// nobody is trusted yet: a browser gets the sign-in page, anything else a 401
	w, handled := k.do("GET", "report.pdf", nil, nil)
	if !handled || w.Code != 200 || !strings.Contains(w.Body.String(), "Sign in with your passkey") || !strings.Contains(w.Body.String(), `"/tok/__k/"`) {
		t.Fatalf("a browser should get the sign-in page: %d %.200s", w.Code, w.Body)
	}
	if w, handled := k.do("GET", "report.pdf", nil, nil, "Accept", "*/*"); !handled || w.Code != 401 {
		t.Errorf("curl should get a 401, got %d", w.Code)
	}
	if w, _ := k.do("POST", "__upload", nil, nil); w.Code != 401 {
		t.Errorf("a POST without a session: %d", w.Code)
	}

	// the trust link enrolls a passkey, and signs that device in at once
	link := k.g.trustLink()
	if !strings.HasPrefix(link, rigOrigin+"/tok/__k/t/") {
		t.Fatalf("trust link %q", link)
	}
	if w, _ := k.do("GET", "__k/t/"+k.g.code, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Make this device trusted") {
		t.Fatalf("the trust page: %d %.200s", w.Code, w.Body)
	}
	if w, _ := k.do("GET", "__k/t/wrong", nil, nil); w.Code != 410 {
		t.Errorf("a wrong code should be a closed link: %d", w.Code)
	}
	w, session := k.enroll(phone, "Alice Phone")
	if w.Code != 200 || k.json(w)["name"] != "alice-phone" || session == nil {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	if !session.HttpOnly || !session.Secure || session.Path != "/tok" {
		t.Errorf("the session cookie should be HttpOnly, Secure and scoped to the share: %+v", session)
	}
	r := httptest.NewRequest("GET", "/report.pdf", nil)
	r.RemoteAddr = "127.0.0.1:50000"
	r.AddCookie(session)
	r.AddCookie(&http.Cookie{Name: "app", Value: "1"})
	if k.g.serve(httptest.NewRecorder(), r, "report.pdf", false) {
		t.Fatal("a signed-in visitor should be let through")
	}
	if c := r.Header.Get("Cookie"); c != "app=1" {
		t.Errorf("the app behind the gate should not see the session cookie: %q", c)
	}

	// a second device, then the link is used up
	if w, _ := k.enroll(laptop, "alice-phone"); w.Code != 200 || k.json(w)["name"] != "alice-phone-2" {
		t.Fatalf("second enroll: %d %s", w.Code, w.Body)
	}
	if k.g.trustLink() != "" {
		t.Error("the trust link should be gone after its two uses")
	}
	if w, _ := k.do("POST", "__k/challenge", map[string]string{"code": k.g.code}, nil); w.Code != 410 {
		t.Errorf("a used-up link should say so: %d %s", w.Code, w.Body)
	}
	if w, _ := k.do("GET", "__k/t/"+k.g.code, nil, nil); w.Code != 410 {
		t.Errorf("the used-up trust page: %d", w.Code)
	}

	// signing in later, on a device without the cookie
	w, session = k.signIn(phone)
	if w.Code != 200 || session == nil || k.json(w)["name"] != "alice-phone" {
		t.Fatalf("sign in: %d %s", w.Code, w.Body)
	}
	if keys := loadKeys(); len(keys) != 2 || keys[0].Used.IsZero() || keys[0].Count != phone.count || keys[0].RP != rigRP || keys[0].Alg != -7 {
		t.Errorf("stored keys: %+v", keys)
	}

	// what must not work
	if w, _ := k.signIn(stranger); w.Code != 403 || !strings.Contains(w.Body.String(), "doesn't trust that passkey") {
		t.Errorf("an unknown passkey: %d %s", w.Code, w.Body)
	}
	ch, _ := k.challenge("")
	if w, _ := k.do("POST", "__k/login", phone.get(ch, "https://evil.example", rigRP), nil); w.Code != 403 {
		t.Errorf("a passkey used on another site's page: %d %s", w.Code, w.Body)
	}
	ch, _ = k.challenge("")
	if w, _ := k.do("POST", "__k/login", phone.get(ch, rigOrigin, "evil.example"), nil); w.Code != 403 {
		t.Errorf("an assertion for another RP: %d %s", w.Code, w.Body)
	}
	ch, _ = k.challenge("")
	good := phone.get(ch, rigOrigin, rigRP)
	if w, _ := k.do("POST", "__k/login", good, nil); w.Code != 200 {
		t.Fatalf("sign in again: %d %s", w.Code, w.Body)
	}
	if w, _ := k.do("POST", "__k/login", good, nil); w.Code != 403 {
		t.Errorf("a replayed sign-in: %d %s", w.Code, w.Body)
	}
	if w, _ := k.do("POST", "__k/login", phone.get("made-up-challenge", rigOrigin, rigRP), nil); w.Code != 403 {
		t.Errorf("a challenge we never gave: %d %s", w.Code, w.Body)
	}
	ch, _ = k.challenge("")
	forged := phone.get(ch, rigOrigin, rigRP)
	forged.Sig = stranger.get(ch, rigOrigin, rigRP).Sig
	if w, _ := k.do("POST", "__k/login", forged, nil); w.Code != 403 || !strings.Contains(w.Body.String(), "signature") {
		t.Errorf("another key's signature: %d %s", w.Code, w.Body)
	}
	phone.count -= 5 // a copy of the authenticator, behind the real one
	if w, _ := k.signIn(phone); w.Code != 403 || !strings.Contains(w.Body.String(), "counter") {
		t.Errorf("a counter that went backwards: %d %s", w.Code, w.Body)
	}
	bad := *session
	bad.Value = strings.Replace(bad.Value, ".", "x.", 1)
	if _, handled := k.do("GET", "report.pdf", nil, &bad); !handled {
		t.Error("a tampered session should not get in")
	}

	// a request that didn't come through Tailscale can't use a passkey at all
	r = httptest.NewRequest("GET", "/tok/report.pdf", nil)
	r.RemoteAddr = "192.168.1.20:50000"
	r.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	if !k.g.serve(rec, r, "report.pdf", false) || !strings.Contains(rec.Body.String(), "Open the https link") {
		t.Errorf("a LAN visitor should be sent to the https link: %.200s", rec.Body)
	}

	// untrusting ends the session it had
	_, session = k.signIn(laptop)
	if _, handled := k.do("GET", "report.pdf", nil, session); handled {
		t.Fatal("the laptop should be in")
	}
	updateKeys(func(keys []passkey) ([]passkey, error) { return keys[:1], nil })
	k.g.forget()
	if _, handled := k.do("GET", "report.pdf", nil, session); !handled {
		t.Error("an untrusted passkey's session should stop working")
	}
}

func TestPasskeyOnlyAndNames(t *testing.T) {
	k := newKeyRig(t, func(c *config) { c.KTrust, c.KName, c.KOnly = "10m", "bob", "bob" })
	bob, other := newSoftKey(), newSoftKey()
	other.synced = true
	if w, _ := k.do("GET", "__k/t/"+k.g.code, nil, nil); !strings.Contains(w.Body.String(), `value="bob" readonly`) {
		t.Errorf("--k-name should fix the name on the page: %.300s", w.Body)
	}
	if w, c := k.enroll(bob, "whoever"); w.Code != 200 || k.json(w)["name"] != "bob" || c == nil {
		t.Fatalf("enroll with --k-name: %d %s", w.Code, w.Body)
	}
	// a second device through the same link is bob too: the list names bob
	if w, _ := k.enroll(other, ""); w.Code != 200 || k.json(w)["name"] != "bob" {
		t.Fatalf("second device: %d %s", w.Code, w.Body)
	}
	// a synced passkey's counter stays 0, and that is not a rollback
	for i := 0; i < 2; i++ {
		if w, _ := k.signIn(other); w.Code != 200 {
			t.Fatalf("synced passkey sign-in %d: %d %s", i, w.Code, w.Body)
		}
	}
	// someone trusted on this machine, but not on this share's list
	updateKeys(func(keys []passkey) ([]passkey, error) { keys[0].Name = "carol"; return keys, nil })
	if w, _ := k.signIn(bob); w.Code != 403 || !strings.Contains(w.Body.String(), "isn't on this share's list") {
		t.Errorf("--k-only should keep carol out: %d %s", w.Code, w.Body)
	}
	if err := checkKeyFlags(&config{KName: "x"}); err == nil {
		t.Error("--k-name without --k-trust should be refused")
	}
	if err := checkKeyFlags(&config{KTrust: "soon"}); err == nil {
		t.Error("a bad --k-trust limit should be refused")
	}
}

// A trust link with nothing else to share is a share of its own, and stops
// when the link is used.
func TestPasskeyTrustShare(t *testing.T) {
	k := newKeyRig(t, func(c *config) { c.KTrust = "1x" })
	s := k.g.s
	if claimed, err := trustShare(s.cfg, s); !claimed || err != nil || s.mode != "trust" {
		t.Fatalf("trustShare: %v %v %q", claimed, err, s.mode)
	}
	if claimed, err := trustShare(&config{KLock: true}, &share{}); !claimed || err == nil {
		t.Error("--k-lock with nothing to share should be an error")
	}
	if claimed, _ := trustShare(&config{KLock: true, Paths: []string{"x"}}, &share{}); claimed {
		t.Error("a locked file share is a file share")
	}
	_, session := k.enroll(newSoftKey(), "")
	if w, handled := k.do("GET", "", nil, session); !handled || !strings.Contains(w.Body.String(), "This device is trusted") || !strings.Contains(w.Body.String(), "guest") {
		t.Errorf("after enrolling: %.200s", w.Body)
	}
	select {
	case why := <-s.shutdown:
		if !strings.Contains(why, "trust link closed") {
			t.Errorf("stopped because %q", why)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a used-up trust link should end its share")
	}
}

func TestPasskeyKeyKinds(t *testing.T) {
	cdj, rp := softClientData("webauthn.get", "c", rigOrigin), sha256.Sum256([]byte(rigRP))
	ad := append(append([]byte{}, rp[:]...), authUserPresent, 0, 0, 0, 1)
	ch := sha256.Sum256(cdj)
	signed := append(append([]byte{}, ad...), ch[:]...)
	digest := sha256.Sum256(signed)

	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaSig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	for name, c := range map[string]struct {
		pub any
		alg int
		sig []byte
	}{"EdDSA": {edPub, -8, ed25519.Sign(edPriv, signed)}, "RS256": {&rsaKey.PublicKey, -257, rsaSig}} {
		spki, err := x509.MarshalPKIXPublicKey(c.pub)
		if err != nil {
			t.Fatal(err)
		}
		if _, alg, err := parsePasskeyPub(spki); err != nil || alg != c.alg {
			t.Errorf("%s: alg %d, %v", name, alg, err)
		}
		k := passkey{Pub: base64.StdEncoding.EncodeToString(spki)}
		if err := verifyPasskey(k, ad, cdj, c.sig); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		c.sig[len(c.sig)-1] ^= 1
		if verifyPasskey(k, ad, cdj, c.sig) == nil {
			t.Errorf("%s: a damaged signature verified", name)
		}
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if _, _, err := parsePasskeyPub(spki); err == nil {
		t.Error("a P-384 key should be refused")
	}
	if _, _, err := checkAuthData(ad[:36], rigRP); err == nil {
		t.Error("short authenticator data should be refused")
	}
	noUP := append([]byte{}, ad...)
	noUP[32] = 0
	if _, _, err := checkAuthData(noUP, rigRP); err == nil {
		t.Error("an assertion without user presence should be refused")
	}
}

// An app Tailscale would reach directly (the local MiroTalk, Uptime Kuma) is
// reached through the gate instead when the share is locked.
func TestPasskeyFront(t *testing.T) {
	k := newKeyRig(t, func(c *config) { c.KTrust, c.Room = "1x", true })
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("the app at " + r.URL.Path + " cookies=" + r.Header.Get("Cookie")))
	}))
	defer app.Close()
	k.g.s.mode = "kuma"
	port, err := k.g.s.frontPort(app.Listener.Addr().(*net.TCPAddr).Port, false)
	if err != nil || port == app.Listener.Addr().(*net.TCPAddr).Port {
		t.Fatalf("a locked share's app should get a gate of its own: %d %v", port, err)
	}
	if p, err := (&share{cfg: &config{}}).frontPort(4321, true); p != 4321 || err != nil {
		t.Errorf("on the LAN an app that is always up is reached directly: %d %v", p, err)
	}
	rec := httptest.NewRecorder() // they have the secret link: the door knows them, the gate doesn't yet
	k.g.s.knock(rec, httptest.NewRequest("GET", "/", nil))
	known := rec.Result().Cookies()[0]
	front := "http://127.0.0.1:" + strconv.Itoa(port)
	call := func(method, path string, body any, cookie *http.Cookie) (int, string, *http.Cookie) {
		t.Helper()
		var rd bytes.Buffer
		if body != nil {
			json.NewEncoder(&rd).Encode(body)
		}
		req, _ := http.NewRequest(method, front+path, &rd)
		req.AddCookie(known)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var session *http.Cookie
		for _, c := range resp.Cookies() {
			if strings.HasPrefix(c.Name, "tk_") {
				session = c
			}
		}
		return resp.StatusCode, string(b), session
	}
	if code, body, _ := call("GET", "/join/room1", nil, nil); code != 401 || strings.Contains(body, "the app") {
		t.Fatalf("the app must not be reachable without a passkey: %d %q", code, body)
	}
	_, body, _ := call("POST", "/__k/challenge", map[string]string{"code": k.g.code}, nil)
	var ch map[string]string
	json.Unmarshal([]byte(body), &ch)
	code, body, session := call("POST", "/__k/register", newSoftKey().create(k.g.code, "tv", ch["challenge"], rigOrigin, rigRP), nil)
	if code != 200 || session == nil || session.Path != "/" {
		t.Fatalf("enroll at the front: %d %s %+v", code, body, session)
	}
	if code, body, _ := call("GET", "/join/room1", nil, session); code != 200 || body != "the app at /join/room1 cookies=" {
		t.Errorf("signed in, the app answers, and never sees the session: %d %q", code, body)
	}
	// the same session opens the share's own page: one sign-in for both
	if _, handled := k.do("GET", "", nil, session); handled {
		t.Error("the front's session should open the share's landing page too")
	}
}
