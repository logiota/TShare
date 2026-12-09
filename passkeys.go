//go:build unix && !nokeys

package main

// Passkeys: a share only trusted devices get into, and the link that makes a
// device trusted. Left out with -tags nokeys.
//
// --k-lock puts a gate in front of a share — a file, a site, or an app tshare
// reverse-proxies or starts (Jellyfin, MiroTalk): a visitor signs in with a
// passkey this machine trusts, and a cookie carries them from there.
// --k-trust [limit] is how a device becomes trusted: a link, shown as a QR
// code, that enrolls a passkey with no further say-so from you, for a time
// and/or a number of uses (see trust.go). Trusted passkeys are kept in
// ~/.tshare/passkeys.json and work for every locked share on this host.
//
// The WebAuthn here is the small part a gate needs. Enrolling asks for no
// attestation (the trust link is what vouches for the device), so the browser
// hands over the new public key as DER and nothing has to read CBOR. Signing
// in is the standard check: the challenge, the origin, the RP id hash, the
// user-present flag, the signature, the counter.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() {
	register(cmdKeys, "k", "key", "keys", "passkey", "passkeys")
	keysCheck = checkKeyFlags
	shareSetup = append(shareSetup, setupKeys)
	shareKinds = append(shareKinds, trustShare)
	frontGate = keysFront
}

var b64u = base64.RawURLEncoding

// ---------------------------------------------------------------------------
// the trusted passkeys: ~/.tshare/passkeys.json

type passkey struct {
	ID    string    `json:"id"`   // the credential id, base64url
	Name  string    `json:"name"` // who it is, to you
	Alg   int       `json:"alg"`  // COSE: -7 ES256, -8 EdDSA, -257 RS256
	Pub   string    `json:"pub"`  // its public key, SubjectPublicKeyInfo, base64
	RP    string    `json:"rp"`   // the host it was made for; it works nowhere else
	Added time.Time `json:"added"`
	Used  time.Time `json:"used,omitempty"`
	Count uint32    `json:"count,omitempty"` // the authenticator's signature counter
}

func keysFile() string { return filepath.Join(filepath.Dir(stateDir()), "passkeys.json") }

func loadKeys() []passkey {
	b, err := os.ReadFile(keysFile())
	if err != nil {
		return nil
	}
	var keys []passkey
	if json.Unmarshal(b, &keys) != nil {
		return nil
	}
	return keys
}

// updateKeys changes the trusted passkeys under a file lock: several shares,
// each its own process, enroll and sign in at once.
func updateKeys(change func([]passkey) ([]passkey, error)) error {
	lock, err := os.OpenFile(keysFile()+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	keys, err := change(loadKeys())
	if err != nil {
		return err
	}
	if keys == nil {
		keys = []passkey{}
	}
	return writeJSON(keysFile(), keys)
}

// publicKey is the key a passkey signs with, and the COSE algorithm for it.
func parsePasskeyPub(spki []byte) (crypto.PublicKey, int, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, 0, errors.New("that isn't a public key")
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, 0, errors.New("only P-256 elliptic-curve passkeys are supported")
		}
		return k, -7, nil
	case ed25519.PublicKey:
		return k, -8, nil
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, 0, errors.New("that RSA key is too short")
		}
		return k, -257, nil
	}
	return nil, 0, errors.New("that kind of passkey isn't supported")
}

// ---------------------------------------------------------------------------
// WebAuthn, the part a gate needs

const (
	authUserPresent = 0x01
	authAttested    = 0x40
)

// checkClientData reads what the browser signed over: the ceremony, the
// challenge it was given, and the origin of the page that asked.
func checkClientData(cdj []byte, ceremony, origin string) (challenge string, err error) {
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if json.Unmarshal(cdj, &cd) != nil {
		return "", errors.New("the browser's reply couldn't be read")
	}
	if cd.Type != ceremony {
		return "", errors.New("the browser's reply is for something else")
	}
	if cd.Origin != origin {
		return "", fmt.Errorf("that passkey was used on %s, not here", cleanText(cd.Origin, 80))
	}
	return cd.Challenge, nil
}

// checkAuthData reads the authenticator's part: which site it believes it is
// talking to, whether a person was there, its counter, and — when enrolling —
// the id of the credential it made.
func checkAuthData(ad []byte, rpID string) (count uint32, credID []byte, err error) {
	if len(ad) < 37 {
		return 0, nil, errors.New("the authenticator's reply is too short")
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], want[:]) {
		return 0, nil, errors.New("that passkey belongs to another site")
	}
	if ad[32]&authUserPresent == 0 {
		return 0, nil, errors.New("the authenticator didn't confirm anyone was there")
	}
	count = binary.BigEndian.Uint32(ad[33:37])
	if ad[32]&authAttested != 0 {
		if len(ad) < 55 {
			return 0, nil, errors.New("the authenticator's reply is cut short")
		}
		n := int(binary.BigEndian.Uint16(ad[53:55]))
		if n == 0 || n > 1023 || len(ad) < 55+n {
			return 0, nil, errors.New("the authenticator's reply is cut short")
		}
		credID = ad[55 : 55+n]
	}
	return count, credID, nil
}

// verifyPasskey checks a sign-in's signature: over the authenticator data and
// the hash of what the browser signed.
func verifyPasskey(k passkey, ad, cdj, sig []byte) error {
	spki, err := base64.StdEncoding.DecodeString(k.Pub)
	if err != nil {
		return errors.New("the stored key is damaged")
	}
	pub, _, err := parsePasskeyPub(spki)
	if err != nil {
		return err
	}
	ch := sha256.Sum256(cdj)
	signed := append(append([]byte{}, ad...), ch[:]...)
	digest := sha256.Sum256(signed)
	ok := false
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(p, digest[:], sig)
	case ed25519.PublicKey:
		ok = ed25519.Verify(p, signed, sig)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(p, crypto.SHA256, digest[:], sig) == nil
	}
	if !ok {
		return errors.New("the signature doesn't match that passkey")
	}
	return nil
}

// ---------------------------------------------------------------------------
// the gate

const (
	keySessionTTL  = 7 * 24 * time.Hour
	keyChallengeOK = 5 * time.Minute
)

type keyGate struct {
	s       *share
	only    map[string]bool // --k-only: just these names (nil: every trusted passkey)
	offer   *trustOffer     // --k-trust: nil when no link was asked for
	code    string          // the secret in the trust link
	name    string          // --k-name
	fronted bool            // an app mounted at the host's root goes through this gate too
	secret  []byte          // signs sessions; new with every start

	mu    sync.Mutex
	chal  map[string]time.Time // challenges handed out; each is good once
	keys  []passkey
	keysT time.Time // when keys was read, and the file's mtime then
	keysM time.Time
}

var keyGates sync.Map // *share → *keyGate

func checkKeyFlags(c *config) error {
	if c.KTrust != "" {
		if _, err := parseTrustLimit(c.KTrust); err != nil {
			return fmt.Errorf("--k-trust: %v", err)
		}
	}
	if c.KName != "" {
		if c.KTrust == "" {
			return errors.New("--k-name names whoever enrolls through a trust link: add --k-trust")
		}
		if trustName(c.KName) == "" {
			return errors.New("--k-name may contain letters, digits, dot, dash and underscore")
		}
	}
	for _, n := range trustNames(c.KOnly) {
		if trustName(n) == "" {
			return fmt.Errorf("--k-only: %q isn't a name", n)
		}
	}
	if c.locked() && (c.Room || c.Kuma) && c.Local {
		return errors.New("a passkey needs the https link: --k-lock doesn't go with --local here")
	}
	return nil
}

// setupKeys gives a locked share its gate.
func setupKeys(c *config, s *share) error {
	if !c.locked() {
		return nil
	}
	g := &keyGate{s: s, secret: make([]byte, 32), chal: map[string]time.Time{}, name: trustName(c.KName)}
	rand.Read(g.secret)
	for _, n := range trustNames(c.KOnly) {
		if g.only == nil {
			g.only = map[string]bool{}
		}
		g.only[trustName(n)] = true
	}
	if c.KTrust != "" {
		l, err := parseTrustLimit(c.KTrust)
		if err != nil {
			return err
		}
		g.code = randToken(22)
		g.offer = newTrustOffer(l, g.offerEnded)
	}
	s.gate = func(w http.ResponseWriter, r *http.Request, rel string) bool { return g.serve(w, r, rel, c.Root) }
	s.trustLink, s.trustRows = g.trustLink, g.rows
	keyGates.Store(s, g)
	return nil
}

// trustShare is `tshare --k-trust` on its own: nothing is shared, a device
// is made trusted. The "share" is the trust link, and it ends when the link
// does.
func trustShare(c *config, s *share) (bool, error) {
	if !c.locked() || len(c.Paths) > 0 || len(c.RunCmd) > 0 || c.Upload || c.Blackhole || c.Room ||
		c.Call || c.Hub || c.Kuma || c.Dashboard || c.Ollama {
		return false, nil
	}
	if c.KTrust == "" {
		return true, errors.New("--k-lock and --k-only go with something to share; alone, --k-trust makes a device trusted")
	}
	s.mode = "trust"
	s.roots = []rootEnt{{Name: "passkeys", Abs: "a link that makes a device trusted"}}
	return true, nil
}

// rows is what a locked share adds to the block it prints when it starts.
func (g *keyGate) rows() [][2]string {
	who := "every passkey this machine trusts (tshare k trusted)"
	if g.only != nil {
		var names []string
		for n := range g.only {
			names = append(names, n)
		}
		sort.Strings(names)
		who = "only " + strings.Join(names, ", ")
	}
	if g.s.mode == "trust" { // --k-trust on its own: nothing is locked, a device is added
		rows := [][2]string{
			{"link", g.trustLink()},
			{"", "↑ show this in person: whoever opens it makes a passkey on their device,"},
			{"", "  and that device is trusted from then on, on every --k-lock share here."},
		}
		if g.name != "" {
			rows = append(rows, [2]string{"named", g.name})
		}
		return append(rows, [2]string{"good for", g.offer.limit.String()})
	}
	rows := [][2]string{{"locked", who + " gets in"}}
	if t := g.trustLink(); t != "" {
		rows = append(rows,
			[2]string{"trust", t},
			[2]string{"", "↑ show this in person: whoever opens it makes a passkey, and that device is trusted from then on"},
			[2]string{"good for", g.offer.limit.String()})
	}
	return rows
}

func (g *keyGate) trustLink() string {
	if !g.offer.open() {
		return ""
	}
	base := g.s.baseURL
	// under --local there is no https link, and a passkey works over plain
	// http only on localhost: say the one address it can be tried at
	if u, err := url.Parse(base); err == nil && u.Scheme == "http" && u.Port() != "" {
		u.Host = "localhost:" + u.Port()
		base = u.String()
	}
	return base + "/__k/t/" + g.code
}

func (g *keyGate) offerEnded(reason string) {
	s := g.s
	if !s.cfg.Quiet {
		log.Printf("  the trust link is closed: %s", reason)
	}
	s.updateState()
	if s.mode == "trust" { // nothing else to serve: let the last reply leave, then stop
		time.AfterFunc(1500*time.Millisecond, func() { s.trigger("trust link closed: " + reason) })
	}
}

// keysFront puts the gate in front of an app that Tailscale would otherwise
// reach directly (the local MiroTalk, Uptime Kuma), and returns the port to
// mount in its place.
func keysFront(s *share, upstreamPort int) (int, error) {
	v, ok := keyGates.Load(s)
	if !ok {
		return upstreamPort, nil
	}
	g := v.(*keyGate)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	up := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(upstreamPort))})
	g.fronted = true
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.Trim(r.URL.Path, "/")
		if !g.serve(w, r, rel, true) {
			up.ServeHTTP(w, r)
		}
	}))
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// trusted is the passkeys that get into this share, re-read when the file
// changes: `tshare k untrust` takes effect on a running share.
func (g *keyGate) trusted() []passkey {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.keysT) < time.Second {
		return g.keys
	}
	g.keysT = time.Now()
	fi, err := os.Stat(keysFile())
	if err != nil {
		g.keys, g.keysM = nil, time.Time{}
		return nil
	}
	if !fi.ModTime().Equal(g.keysM) {
		g.keys, g.keysM = loadKeys(), fi.ModTime()
	}
	return g.keys
}

func (g *keyGate) forget() { g.mu.Lock(); g.keysT = time.Time{}; g.mu.Unlock() }

func (g *keyGate) find(id, rpID string) *passkey {
	for _, k := range g.trusted() {
		if k.ID == id && k.RP == rpID {
			k := k
			return &k
		}
	}
	return nil
}

// where says which site a request is on: the share's https origin for one
// that came through Tailscale, http://localhost for one from this machine
// under --local. Anything else (a LAN address) can't use a passkey at all.
func (g *keyGate) where(r *http.Request) (origin, rpID string, ok bool) {
	c := g.s.cfg
	loop := remoteIsLoopback(r.RemoteAddr)
	if u, err := url.Parse(g.s.baseURL); err == nil && u.Scheme == "https" && loop && !c.Local {
		return "https://" + u.Host, u.Hostname(), true
	}
	if c.Local && loop {
		if _, port, err := net.SplitHostPort(r.Host); err == nil {
			return "http://localhost:" + port, "localhost", true
		}
	}
	return "", "", false
}

func (g *keyGate) cookieName() string { return "tk_" + g.s.id }

func (g *keyGate) cookiePath(root bool) string {
	if root || g.fronted {
		return "/"
	}
	return "/" + g.s.token
}

func (g *keyGate) sign(msg string) string {
	m := hmac.New(sha256.New, g.secret)
	m.Write([]byte(msg))
	return b64u.EncodeToString(m.Sum(nil))
}

func (g *keyGate) setSession(w http.ResponseWriter, r *http.Request, k *passkey, root bool) {
	msg := k.ID + "." + strconv.FormatInt(time.Now().Add(keySessionTTL).Unix(), 10)
	origin, _, _ := g.where(r)
	http.SetCookie(w, &http.Cookie{Name: g.cookieName(), Value: msg + "." + g.sign(msg), Path: g.cookiePath(root),
		MaxAge: int(keySessionTTL / time.Second), HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(origin, "https://")})
}

// session is the trusted passkey a request is signed in with, if any: a
// cookie this process signed, not yet expired, for a passkey still trusted.
func (g *keyGate) session(r *http.Request) *passkey {
	c, err := r.Cookie(g.cookieName())
	if err != nil {
		return nil
	}
	i := strings.LastIndexByte(c.Value, '.')
	if i < 0 || subtle.ConstantTimeCompare([]byte(g.sign(c.Value[:i])), []byte(c.Value[i+1:])) != 1 {
		return nil
	}
	id, exp, _ := strings.Cut(c.Value[:i], ".")
	if t, err := strconv.ParseInt(exp, 10, 64); err != nil || time.Now().Unix() > t {
		return nil
	}
	_, rpID, ok := g.where(r)
	if !ok {
		return nil
	}
	k := g.find(id, rpID)
	if k == nil || !g.allowed(k) {
		return nil
	}
	return k
}

func (g *keyGate) allowed(k *passkey) bool { return g.only == nil || g.only[k.Name] }

// dropCookie takes the session cookie off a request before an app behind the
// gate sees it: the app has no business replaying it.
func (g *keyGate) dropCookie(r *http.Request) {
	cs := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cs {
		if !strings.HasPrefix(c.Name, "tk_") {
			r.AddCookie(c)
		}
	}
}

// serve answers a request to a locked share, or reports false to let a
// signed-in visitor through. root: the share is at the host's root.
func (g *keyGate) serve(w http.ResponseWriter, r *http.Request, rel string, root bool) bool {
	if rel == "__k" || strings.HasPrefix(rel, "__k/") {
		g.endpoint(w, r, strings.Trim(strings.TrimPrefix(rel, "__k"), "/"), root)
		return true
	}
	if k := g.session(r); k != nil {
		g.dropCookie(r)
		if g.s.mode == "trust" {
			g.page(w, r, root, http.StatusOK, keyPage{Heading: "This device is trusted", Sub: "Signed in as " + k.Name + ". Locked shares on this host will let it in."})
			return true
		}
		return false
	}
	if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
		g.signInPage(w, r, root)
		return true
	}
	http.Error(w, "401 a passkey is needed: open this link in a browser to sign in", http.StatusUnauthorized)
	return true
}

func (g *keyGate) prefix(root bool) string {
	if root {
		return "/"
	}
	return "/" + g.s.token + "/"
}

type keyPage struct {
	Heading, Sub, Action, Mode, K, Code, Name, Next string
	NameFixed                                       bool
}

func (g *keyGate) page(w http.ResponseWriter, r *http.Request, root bool, status int, p keyPage) {
	p.K = g.prefix(root) + "__k/"
	if p.Next == "" {
		p.Next = g.prefix(root)
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := keyTmpl.Execute(w, p); err != nil && !g.s.cfg.Quiet {
		log.Printf("template: %v", err)
	}
}

func (g *keyGate) signInPage(w http.ResponseWriter, r *http.Request, root bool) {
	if _, _, ok := g.where(r); !ok {
		g.page(w, r, root, http.StatusOK, keyPage{Heading: "Open the https link",
			Sub: "This is locked with a passkey, and a passkey only works over https. Use the link that starts with " + g.s.baseURL})
		return
	}
	p := keyPage{Heading: "Sign in with your passkey", Mode: "signin", Action: "Use a passkey",
		Sub: "Only devices its owner trusts get into " + g.s.title() + "."}
	if g.s.mode == "trust" {
		p.Sub = "This host knows its trusted devices by their passkeys."
	}
	g.page(w, r, root, http.StatusOK, p)
}

func keyJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func keyFail(w http.ResponseWriter, status int, err error) {
	keyJSON(w, status, map[string]string{"error": err.Error()})
}

type keyReq struct {
	Code   string `json:"code"`
	Name   string `json:"name"`
	ID     string `json:"id"`
	Client string `json:"clientDataJSON"`
	Auth   string `json:"authenticatorData"`
	Sig    string `json:"signature"`
	Pub    string `json:"publicKey"`
}

func (g *keyGate) codeOK(code string) bool {
	return g.offer.open() && subtle.ConstantTimeCompare([]byte(code), []byte(g.code)) == 1
}

func (g *keyGate) newChallenge() string {
	b := make([]byte, 32)
	rand.Read(b)
	c := b64u.EncodeToString(b)
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for k, t := range g.chal {
		if now.After(t) {
			delete(g.chal, k)
		}
	}
	if len(g.chal) >= 4096 { // someone asking and never answering: start over
		g.chal = map[string]time.Time{}
	}
	g.chal[c] = now.Add(keyChallengeOK)
	return c
}

// takeChallenge spends a challenge: it must be one of ours, unused, in time.
func (g *keyGate) takeChallenge(c string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.chal[c]
	delete(g.chal, c)
	return ok && time.Now().Before(t)
}

func (g *keyGate) endpoint(w http.ResponseWriter, r *http.Request, what string, root bool) {
	origin, rpID, here := g.where(r)
	if code, ok := strings.CutPrefix(what, "t/"); ok && r.Method == http.MethodGet {
		r.URL.Path = strings.TrimSuffix(r.URL.Path, code) + "…" // keep the code out of the access log
		switch {
		case !g.codeOK(code):
			g.page(w, r, root, http.StatusGone, keyPage{Heading: "This trust link is closed", Sub: "It has been used, or its time is up. Ask for a new one."})
		case !here:
			g.signInPage(w, r, root)
		default:
			g.page(w, r, root, http.StatusOK, keyPage{Heading: "Make this device trusted", Mode: "enroll", Action: "Create a passkey",
				Code: code, Name: g.name, NameFixed: g.name != "",
				Sub: "A passkey is made on this device and stays on it. From then on it signs you in here."})
		}
		return
	}
	if what == "" && r.Method == http.MethodGet {
		if k := g.session(r); k != nil {
			g.page(w, r, root, http.StatusOK, keyPage{Heading: "This device is trusted", Sub: "Signed in as " + k.Name + "."})
			return
		}
		g.signInPage(w, r, root)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if !here {
		keyFail(w, http.StatusBadRequest, errors.New("a passkey only works over the https link"))
		return
	}
	var req keyReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil && err != io.EOF {
		keyFail(w, http.StatusBadRequest, errors.New("that request couldn't be read"))
		return
	}
	switch what {
	case "challenge":
		out := map[string]string{"challenge": g.newChallenge(), "rpId": rpID}
		if req.Code != "" {
			if !g.codeOK(req.Code) {
				keyFail(w, http.StatusGone, errTrustClosed)
				return
			}
			uid := make([]byte, 16)
			rand.Read(uid)
			out["userId"] = b64u.EncodeToString(uid)
		}
		keyJSON(w, http.StatusOK, out)
	case "login":
		k, err := g.login(req, origin, rpID)
		if err != nil {
			keyFail(w, http.StatusForbidden, err)
			return
		}
		g.setSession(w, r, k, root)
		keyJSON(w, http.StatusOK, map[string]any{"ok": true, "name": k.Name})
	case "register":
		k, err := g.register(req, origin, rpID)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errTrustClosed) {
				status = http.StatusGone
			}
			keyFail(w, status, err)
			return
		}
		g.setSession(w, r, k, root)
		next := g.prefix(root)
		if g.s.mode == "trust" {
			next = ""
		}
		keyJSON(w, http.StatusOK, map[string]any{"ok": true, "name": k.Name, "next": next})
	case "out":
		http.SetCookie(w, &http.Cookie{Name: g.cookieName(), Path: g.cookiePath(root), MaxAge: -1})
		keyJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func (g *keyGate) decode(req keyReq) (id string, cdj, ad []byte, err error) {
	raw, err1 := b64u.DecodeString(req.ID)
	cdj, err2 := b64u.DecodeString(req.Client)
	ad, err3 := b64u.DecodeString(req.Auth)
	if err1 != nil || err2 != nil || err3 != nil || len(raw) == 0 {
		return "", nil, nil, errors.New("the browser's reply couldn't be read")
	}
	return b64u.EncodeToString(raw), cdj, ad, nil
}

// login checks a sign-in and returns the trusted passkey that made it.
func (g *keyGate) login(req keyReq, origin, rpID string) (*passkey, error) {
	id, cdj, ad, err := g.decode(req)
	if err != nil {
		return nil, err
	}
	sig, err := b64u.DecodeString(req.Sig)
	if err != nil {
		return nil, errors.New("the browser's reply couldn't be read")
	}
	ch, err := checkClientData(cdj, "webauthn.get", origin)
	if err != nil {
		return nil, err
	}
	if !g.takeChallenge(ch) {
		return nil, errors.New("that took too long: try again")
	}
	count, _, err := checkAuthData(ad, rpID)
	if err != nil {
		return nil, err
	}
	g.forget() // a passkey enrolled a moment ago, by another share, counts
	k := g.find(id, rpID)
	if k == nil {
		return nil, errors.New("this machine doesn't trust that passkey. Ask its owner for a trust link")
	}
	if err := verifyPasskey(*k, ad, cdj, sig); err != nil {
		return nil, err
	}
	if !g.allowed(k) {
		return nil, fmt.Errorf("%s is trusted here, but isn't on this share's list", k.Name)
	}
	var stale error
	err = updateKeys(func(keys []passkey) ([]passkey, error) {
		for i := range keys {
			if keys[i].ID == k.ID && keys[i].RP == rpID {
				// a counter that doesn't go up is a copy of the authenticator
				// (synced passkeys always say 0, and are exempt)
				if (count != 0 || keys[i].Count != 0) && count <= keys[i].Count {
					stale = errors.New("that passkey's counter went backwards: it may have been copied. Enroll it again")
					return keys, nil
				}
				keys[i].Count, keys[i].Used = count, time.Now().UTC().Truncate(time.Second)
			}
		}
		return keys, nil
	})
	if stale != nil {
		return nil, stale
	}
	if err != nil {
		return nil, err
	}
	g.forget()
	if !g.s.cfg.Quiet {
		log.Printf("  🔑 %s signed in", k.Name)
	}
	return k, nil
}

// register enrolls a passkey through the trust link: it is trusted at once.
func (g *keyGate) register(req keyReq, origin, rpID string) (*passkey, error) {
	if !g.codeOK(req.Code) {
		return nil, errTrustClosed
	}
	id, cdj, ad, err := g.decode(req)
	if err != nil {
		return nil, err
	}
	ch, err := checkClientData(cdj, "webauthn.create", origin)
	if err != nil {
		return nil, err
	}
	if !g.takeChallenge(ch) {
		return nil, errors.New("that took too long: try again")
	}
	count, credID, err := checkAuthData(ad, rpID)
	if err != nil {
		return nil, err
	}
	if credID == nil || b64u.EncodeToString(credID) != id {
		return nil, errors.New("the authenticator's reply doesn't name the passkey it made")
	}
	spki, err := b64u.DecodeString(req.Pub)
	if err != nil {
		return nil, errors.New("the browser's reply couldn't be read")
	}
	_, alg, err := parsePasskeyPub(spki)
	if err != nil {
		return nil, err
	}
	name := g.name
	if name == "" {
		name = trustName(req.Name)
	}
	if name == "" {
		name = "guest"
	}
	if !g.offer.take() {
		return nil, errTrustClosed
	}
	k := passkey{ID: id, Alg: alg, Pub: base64.StdEncoding.EncodeToString(spki), RP: rpID,
		Added: time.Now().UTC().Truncate(time.Second), Count: count}
	err = updateKeys(func(keys []passkey) ([]passkey, error) {
		taken := map[string]bool{}
		for _, o := range keys {
			if o.ID == id && o.RP == rpID {
				return nil, errors.New("that passkey is already trusted here")
			}
			taken[o.Name] = true
		}
		k.Name = name
		// a second device under one name is name-2, unless --k-only names it:
		// then it must be let in under the name on the list
		for i := 2; taken[k.Name] && !g.only[name]; i++ {
			k.Name = fmt.Sprintf("%s-%d", name, i)
		}
		return append(keys, k), nil
	})
	if err != nil {
		return nil, err
	}
	g.forget()
	if !g.s.cfg.Quiet {
		log.Printf("  ✓ trusted from now on: %s", k.Name) // as tshare r trust says it
	}
	g.s.alert("tshare — a device is now trusted", k.Name+" enrolled a passkey through the trust link", true)
	return &k, nil
}

var keyTmpl = template.Must(template.New("key").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>{{.Heading}}</title>
<style>` + pageCSS + `
.k { text-align:center; padding:22px 0; }
.k .big { font-size:46px; margin-bottom:2px; }
.k .sub { color:var(--mut); max-width:34em; margin:6px auto 18px; line-height:1.45; }
.k input.dn { width:min(320px,90%); padding:9px 12px; border:1px solid var(--line); border-radius:8px; background:var(--card); color:var(--fg); font-size:15px; margin:0 auto 14px; display:block; }
.k button.go { font-size:16px; padding:12px 26px; }
.k button.go:disabled { opacity:.5; cursor:default; }
.k .msg { min-height:1.4em; margin-top:14px; }
.k .msg.bad { color:#e5484d; }
</style></head>
<body>
<div class="k">
 <div class="big">🔑</div>
 <h1>{{.Heading}}</h1>
 <p class="sub">{{.Sub}}</p>
 {{if eq .Mode "enroll"}}<input class="dn" id="nm" placeholder="Your name" value="{{.Name}}"{{if .NameFixed}} readonly{{end}} autocomplete="nickname" maxlength="32">{{end}}
 {{if .Action}}<button class="btn go" id="go">{{.Action}}</button>{{end}}
 <div id="msg" class="msg" role="status"></div>
 <div class="foot">powered by tshare · a passkey never leaves your device, and no password is sent</div>
</div>
<script>
(function(){
 var K={{.K}},mode={{.Mode}},code={{.Code}},next={{.Next}},go=document.getElementById('go'),msg=document.getElementById('msg');
 if(!go)return;
 function say(t,bad){msg.textContent=t;msg.className='msg'+(bad?' bad':'')}
 function b64(b){var s='',a=new Uint8Array(b);for(var i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
 function bin(s){s=atob(s.replace(/-/g,'+').replace(/_/g,'/'));var a=new Uint8Array(s.length);for(var i=0;i<s.length;i++)a[i]=s.charCodeAt(i);return a}
 function post(p,o){return fetch(K+p,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(o||{})})
  .then(function(r){return r.json().then(function(j){if(!r.ok)throw new Error(j.error||('error '+r.status));return j})})}
 function fail(e){go.disabled=false;say(e&&e.name==='NotAllowedError'?(mode==='enroll'?'No passkey was made. Try again when you are ready.':'No passkey was used. If this device has none for this site, ask the owner for a trust link.'):(e&&e.message)||'That did not work.',1)}
 if(!window.PublicKeyCredential||!navigator.credentials){go.disabled=true;say('This browser has no passkeys. Try a current Safari, Chrome, Firefox or Edge.',1);return}
 function signIn(){go.disabled=true;say('Waiting for your passkey…');
  post('challenge').then(function(o){return navigator.credentials.get({publicKey:{challenge:bin(o.challenge),rpId:o.rpId,userVerification:'preferred',timeout:120000}})})
  .then(function(c){var r=c.response;return post('login',{id:b64(c.rawId),clientDataJSON:b64(r.clientDataJSON),authenticatorData:b64(r.authenticatorData),signature:b64(r.signature)})})
  .then(function(j){say('Signed in as '+j.name+'.');location.reload()}).catch(fail)}
 function enroll(){var nm=document.getElementById('nm').value.trim()||'guest';go.disabled=true;say('Creating a passkey…');
  post('challenge',{code:code}).then(function(o){return navigator.credentials.create({publicKey:{challenge:bin(o.challenge),rp:{id:o.rpId,name:'tshare on '+o.rpId},
    user:{id:bin(o.userId),name:nm,displayName:nm},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-8},{type:'public-key',alg:-257}],
    authenticatorSelection:{residentKey:'required',userVerification:'preferred'},attestation:'none',timeout:120000}})})
  .then(function(c){var r=c.response,pub=r.getPublicKey&&r.getPublicKey();
   if(!pub)throw new Error('This browser did not hand over the new key. Try a current browser.');
   return post('register',{code:code,name:nm,id:b64(c.rawId),clientDataJSON:b64(r.clientDataJSON),authenticatorData:b64(r.getAuthenticatorData()),publicKey:b64(pub)})})
  .then(function(j){go.style.display='none';say('This device is now trusted here, as '+j.name+'.');if(j.next)setTimeout(function(){location.href=j.next},1500)}).catch(fail)}
 go.addEventListener('click',mode==='enroll'?enroll:signIn);
})();
</script>
</body></html>`))

// ---------------------------------------------------------------------------
// tshare k

const keysUsage = `tshare k — passkeys: the devices this machine trusts

  tshare k                          the trusted passkeys (also: tshare k trusted)
  tshare k trust [limit]            make a device trusted: a link, and its QR code, that
                                    makes a passkey on whatever opens it. Good once, for
                                    ten minutes, unless you say: 5x, 1d, "1d,5x"  (--name alice)
                                    tshare --k-trust [limit] is the same thing.
  tshare k untrust <name|id>        stop trusting one (every device of that name)

On a share:  tshare --k-lock …              only trusted passkeys get in
             tshare --k-only alice,bob …    only those
             tshare --k-trust …             lock it, and print a trust link for it
`

func cmdKeys(args []string) {
	sub := "trusted"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "trusted", "ls", "list":
		keys := loadKeys()
		if len(keys) == 0 {
			fmt.Println("No passkey is trusted yet. Make a trust link: tshare k trust")
			return
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].Added.Before(keys[j].Added) })
		fmt.Printf("%-20s %-12s %-12s %-28s %s\n", "NAME", "TRUSTED", "LAST USED", "HOST", "ID")
		for _, k := range keys {
			used := "never"
			if !k.Used.IsZero() {
				used = k.Used.Local().Format("Jan 2 15:04")
			}
			fmt.Printf("%-20s %-12s %-12s %-28s %.10s…\n", k.Name, k.Added.Local().Format("Jan 2 15:04"), used, k.RP, k.ID)
		}
	case "trust":
		c := defaultConfig()
		applyConfig(c, args)
		fs := flag.NewFlagSet("k trust", flag.ContinueOnError)
		registerFlags(fs, c)
		pos, err := parseInterleaved(fs, args)
		if err != nil {
			os.Exit(2)
		}
		limit, name := strings.Join(pos, ","), c.KName
		if limit == "" {
			limit = trustDefault
		}
		if name == "" { // `tshare k trust --name alice`, as `tshare r trust` takes it
			name = c.Name
		}
		// It is `tshare --k-trust <limit>`, and runs as that: a share started
		// with -b starts itself again from its own command line.
		argv := []string{os.Args[0], "--k-trust", limit}
		if name != "" {
			argv = append(argv, "--k-name", name)
		}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "name", "s-name", "k-name", "k-trust":
			default:
				argv = append(argv, "--"+f.Name+"="+f.Value.String())
			}
		})
		os.Args = argv
		cmdShare(argv[1:])
	case "untrust", "rm":
		if len(args) != 1 {
			log.Fatal("usage: tshare k untrust <name|id>")
		}
		gone := 0
		err := updateKeys(func(keys []passkey) ([]passkey, error) {
			var keep []passkey
			for _, k := range keys {
				if k.Name == args[0] || (len(args[0]) >= 6 && strings.HasPrefix(k.ID, args[0])) {
					gone++
					continue
				}
				keep = append(keep, k)
			}
			return keep, nil
		})
		if err != nil {
			log.Fatalf("tshare: %v", err)
		}
		if gone == 0 {
			log.Fatalf("tshare: no trusted passkey is called %s (tshare k trusted)", args[0])
		}
		fmt.Printf("%s is no longer trusted (%d passkey(s)). Shares that are running stop letting it in within a second.\n", args[0], gone)
	case "help", "-h", "--help":
		fmt.Print(keysUsage)
	default:
		fmt.Fprint(os.Stderr, keysUsage)
		os.Exit(2)
	}
}
