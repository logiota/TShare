//go:build unix

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// share setup

type rootEnt struct {
	Name  string // public name (basename), "" never
	Abs   string // absolute path
	IsDir bool
	Size  int64
}

type share struct {
	cfg       *config
	id        string
	token     string // mount path segment (token or vanity name)
	mode      string // "file" | "dir" | "multi" | "inbox" | "site"
	roots     []rootEnt
	siteIndex string // default document for a "site" share (index.html)
	gameSid   string // --gamelink: pre-minted GIGA-NET/1-L session id baked into the printed links
	upDir     string // where uploads land
	baseURL   string // https://host[:p]/<token>  (funnel/tailnet)
	lanURL    string // http://<lan-ip>:<port>/<token>  (direct LAN, if enabled)
	maxUp     int64
	srcArg    string // the original input token in argv ("-" or a URL) for bg re-exec
	tmpRoot   string // path the bg child should serve (file or dir)
	tmpFile   string // temp file to delete on exit
	tmpDir    string // temp dir to delete on exit (yt-dlp / playlist)
	ctlPath   string // unix control socket (tshare set / info)
	createdAt time.Time

	// runtime-mutable via `tshare set` (mu guards password & expiresAt;
	// lock order: stateMu before mu — never call updateState holding mu)
	mu        sync.RWMutex
	password  string
	expiresAt time.Time
	maxDL     atomic.Int64

	dl             atomic.Int64
	upCount        atomic.Int64
	shutdown       chan string
	sig            chan os.Signal // SIGINT and SIGTERM, from the first moment (trapSignals)
	halt           chan struct{}  // closed when one arrives before the share is serving
	haltSig        os.Signal      // which one; read only after halt is closed
	serving        chan struct{}  // closed when serve has taken the signals over
	engine         *engineStart   // a folder's own server, started while Tailscale is asked for the link
	stateMu        sync.Mutex
	lastPort       int
	lastStateWrite time.Time // throttle for state-file writes
	stateDirty     bool
	stateGone      bool // the record was removed for good (dropState): nothing writes it again
	probeMu        sync.Mutex
	lastProbe      time.Time
	probeHeld      int
	reportMu       sync.Mutex // ⚑ report button: throttle owner notifications
	lastReport     time.Time

	maxBytes      int64        // #13: stop after this many bytes served (0 = ∞)
	bytesServed   atomic.Int64 // cumulative response bytes for the byte cap
	blackhole     bool         // -i: discard uploaded bytes (throughput sink, nothing on disk)
	minFree       int64        // refuse uploads when free disk bytes fall below this (0 = off)
	limiter       *rateLimiter // --max-rate: shared token bucket throttling served bytes (nil = off)
	viewers       atomic.Int64 // #61: in-flight viewers (presence)
	encKey        []byte       // #10: AES-256 key for at-rest inbox encryption
	grow          *growing     // #49: progressive/live source still being written
	ytPend        *ytPending   // yt-dlp download still running: hold visitors until ready
	afterAnnounce func()       // run once after the link/QR is printed (e.g. start the yt-dlp download)

	cpProxy http.Handler // reverse proxy to copyparty on loopback (its proc is in procs), or its nap

	// gate (passkeys.go) answers a request itself — a sign-in page, its own
	// endpoints — and reports true, or lets a trusted visitor through.
	gate      func(w http.ResponseWriter, r *http.Request, rel string) bool
	trustLink func() string      // the link that enrolls a passkey, while it's still good
	trustRows func() [][2]string // what the gate adds to the block a share prints when it starts
	mesh      [2]string          // --r-trust: the address (as lxma://) and code on offer; under mu

	srvProxy http.Handler // -s / run / host: the upstream this share fronts (a reverse proxy, or a module's gate around one)
	srvURL   string       // its target URL (for display)

	roomName       string // --room: MiroTalk room id
	roomURL        string // --room: full MiroTalk join URL (with sealed JWT token)
	roomLocal      bool   // --room: using the local MiroTalk install
	roomOrigin     string // --room: MiroTalk base URL (scheme+host+port) for generating sealed tokens
	mirotalkJWTKey string // MiroTalk JWT signing key for sealed room tokens
	kuma           bool   // --kuma: exposing Uptime Kuma at the funnel root
	kumaURL        string // the root dashboard URL
	mtRootMounted  bool   // we mounted the funnel/serve ROOT path → unmount on exit

	procs []*serverProc // managed local servers we launched (run/host/room) — stopped on exit; under stateMu once serving
	naps  []*nap        // -d: the ones that sleep until the link is opened (ondemand.go); under stateMu

	senderKey string  // --p2p: secret that authenticates the local sender tab
	hub       *rtcHub // --p2p / --call: in-memory WebRTC signaling relay
	jobs      *jobHub // --hub: web-grab job registry
}

// file is the one file a "file" share serves. s.roots is fixed once a share is
// serving — requests and the state writer read it without a lock — but a yt-dlp
// share goes live before its download exists and only learns the real name and
// size afterwards. That late answer is kept in ytPend, under its lock, and this
// is where the two are joined.
func (s *share) file() rootEnt {
	if s.ytPend != nil {
		if f, ok := s.ytPend.finished(); ok {
			return f
		}
	}
	return s.roots[0]
}

func (s *share) getPassword() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.password
}

func (s *share) getExpires() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.expiresAt
}

func (s *share) expired() bool {
	t := s.getExpires()
	return !t.IsZero() && time.Now().After(t)
}

// doExtend pushes the expiry out. An empty spec or "double" DOUBLES the time
// remaining; any other value is parsed as a duration and added to the current
// expiry. A share that never expires has nothing to extend. Returns a human
// note for the caller to surface; safe to call without holding s.mu.
func (s *share) doExtend(spec string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expiresAt.IsZero() {
		return "", errors.New("share never expires — nothing to extend")
	}
	if spec == "" || spec == "double" {
		remaining := time.Until(s.expiresAt)
		if remaining <= 0 {
			return "", errors.New("share is already expiring — extend by an explicit duration instead")
		}
		s.expiresAt = s.expiresAt.Add(remaining) // +remaining ⇒ double the time left
		return "expiry doubled → " + s.expiresAt.Format("Jan 2 15:04"), nil
	}
	d, err := parseDuration(spec)
	if err != nil || d <= 0 {
		return "", errors.New("extend needs a positive duration (e.g. 2d) or nothing to double")
	}
	s.expiresAt = s.expiresAt.Add(d) // push the existing expiry out by d
	return "expiry +" + spec + " → " + s.expiresAt.Format("Jan 2 15:04"), nil
}

// keepsResumeRecord reports whether a stop for this reason must PRESERVE the
// share's --persist record. Only a SIGTERM does: that's what the OS sends every
// process at shutdown, which is precisely the case --persist exists for. Every
// other reason is a deliberate stop, and a share stopped on purpose should stay
// stopped across the next boot.
func keepsResumeRecord(reason string) bool { return reason == "terminated" }

func init() { defaultRun = cmdShare }

// cmdShare is the bare `tshare [flags] <path…>` entry: build the config
// (defaults < config file/profile < CLI flags, #71) and run the share.
func cmdShare(args []string) {
	c := defaultConfig()
	applyConfig(c, args)
	if err := parseArgs(args, c); err != nil {
		os.Exit(2)
	}
	if len(args) == 0 && c.nothingToShare() { // tshare alone: what is shared now, and where to go from here
		overview()
		return
	}
	if c.WebWiz { // optional front end: present only when tui.go is built in
		if run := commands["webwiz"]; run != nil {
			run(args)
			return
		}
		log.Fatal("tshare: this build has no terminal UI (built with -tags notui)")
	}
	for _, bare := range bareCommands {
		if bare(c) {
			return
		}
	}
	if c.Once {
		c.MaxDL = 1
	}
	if c.Live {
		c.Progress = true // live implies progressive serving
	}
	if c.H265 { // --265: hardware HEVC to a temp file at constant quality
		c.Transcode, c.Hevc = true, true
		if c.CQ <= 0 || c.CQ > 63 {
			c.CQ = 50
		}
	}
	if err := runShare(c); err != nil {
		var h errHalted
		if errors.As(err, &h) { // stopped by a signal while it was starting: everything is undone, nothing failed
			if !c.Quiet && !c.JSON {
				log.Printf("⏹  %v", err)
			}
			code := 1
			if n, ok := h.sig.(syscall.Signal); ok {
				code = 128 + int(n)
			}
			os.Exit(code)
		}
		log.Fatalf("tshare: %v", err)
	}
}

// errHalted: SIGINT or SIGTERM arrived while the share was still starting.
type errHalted struct{ sig os.Signal }

func (e errHalted) Error() string { return "stopped (" + e.sig.String() + ") before the share was up" }

// trapSignals takes SIGINT and SIGTERM from the first moment. Left to their
// default they kill the process where it stands, and a server it had just
// launched (copyparty, an app) ran on with nobody to stop it, beside a record
// of a share that never was. Until the share is serving, a signal stops the
// stages at the next step — and a wait for a server at once — so that what
// was started is undone the usual way. From there serve reads them itself.
func (s *share) trapSignals() {
	s.sig = make(chan os.Signal, 2)
	s.halt, s.serving = make(chan struct{}), make(chan struct{})
	signal.Notify(s.sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case sg := <-s.sig:
			s.haltSig = sg
			close(s.halt)
		case <-s.serving:
		}
	}()
}

// halted reports the signal that arrived while starting, if one did.
func (s *share) halted() error {
	select {
	case <-s.halt: // nil in a share built by hand (tests): never ready
		return errHalted{s.haltSig}
	default:
		return nil
	}
}

// engineStart is a folder's own server (copyparty) being started beside the
// stages: it needs nothing from Tailscale and Tailscale nothing from it, and
// each takes a moment, so a folder's link is out after the slower of the two
// instead of after both.
type engineStart struct {
	done chan struct{}
	p    *serverProc
	err  error
}

func (s *share) startEngine() {
	if !s.useCopyparty() {
		return
	}
	e := &engineStart{done: make(chan struct{})}
	s.engine = e
	go func() {
		defer close(e.done)
		e.p, e.err = startCopyparty(s)
	}()
}

// engineUp is the folder's server, started now or — when startEngine went
// ahead — once that start is over.
func (s *share) engineUp() (*serverProc, error) {
	if e := s.engine; e != nil {
		<-e.done
		return e.p, e.err
	}
	return startCopyparty(s)
}

// runShare is the life of one share, start to finish. Each stage is a method
// below; the order matters and is the whole story:
//
//	prepareConfig   reject contradictory flags, fill in defaults and policy
//	newShare        mint the id and the secret path
//	resolveTarget   work out WHAT is shared: file, folder, site, server, room…
//	applyModifiers  options that reshape it: --rar, --p2p, --filename
//	applyLimits     caps and runtime-changeable settings
//	listen/publish  bind the port; mount it on Tailscale (or just the LAN)
//	startBackends   servers a share fronts: MiroTalk, Uptime Kuma, copyparty
//	serve           answer requests until a signal, an expiry or `stop`
//
// Everything a stage starts is undone by cleanup, however the share ends.
func runShare(c *config) error {
	if err := prepareConfig(c); err != nil {
		return err
	}
	s, err := newShare(c)
	if err != nil {
		return err
	}
	// Servers launched during setup (run/host) must not outlive a setup
	// failure; the full cleanup below takes them over once it's deferred.
	cleanupArmed := false
	defer func() {
		if !cleanupArmed {
			s.closeNaps()
			stopAll(s.owned())
		}
	}()
	if !c.Background || c.daemonChild { // the -b parent only waits for its child: Ctrl-C ends that as it always did
		s.trapSignals()
	}
	if err := s.resolveTarget(); err != nil {
		return err
	}
	if err := s.halted(); err != nil {
		return err
	}
	if err := s.demandFits(); err != nil {
		return err
	}
	if err := s.applyModifiers(); err != nil {
		return err
	}
	if err := s.applyLimits(); err != nil {
		return err
	}

	// --persist is a promise that these shares come back, and that needs
	// something to run `tshare resume` at login. Do it here, before the -b
	// hand-off, so the interactive process reports it to the terminal rather
	// than the detached child's log file.
	if c.Persist && !c.daemonChild && loginAgent != nil {
		loginAgent.ForPersist(c.Quiet)
	}

	// background: re-exec a detached child, wait for it to publish its state
	if c.Background && !c.daemonChild {
		return daemonize(s)
	}

	if err := s.halted(); err != nil {
		return err
	}
	ep, err := s.listen()
	if err != nil {
		return err
	}
	// The folder's server comes up while Tailscale is asked: two waits side by
	// side instead of one after the other. Nothing below runs until both are
	// over, so what the start sets (the proxy, the process) is read by one
	// goroutine at a time — and a mount that fails still stops what was started.
	s.startEngine()
	err = s.publish(ep)
	if s.engine != nil {
		<-s.engine.done
	}
	if err != nil {
		return err
	}
	if err := s.saveState(ep.port); err != nil {
		log.Printf("warn: %v", err)
	}
	stopReason := "" // why we stopped; decides whether the resume record survives
	defer func() { s.cleanup(stopReason) }()
	cleanupArmed = true

	// After the cleanup is armed, so a backend that fails to start can't leak.
	err = s.startBackends()
	if h := s.halted(); h != nil { // a signal while starting: as if it had come a moment later
		stopReason = h.(errHalted).sig.String()
		return h
	}
	if err != nil {
		return err
	}
	s.ctlServe() // control socket for `tshare set` / `tshare info`
	s.announce(ep.port)
	s.openLocalPages(ep.port)
	// start any deferred work that should run only after the link/QR is printed
	// (e.g. the background yt-dlp download for a single-file share)
	if s.afterAnnounce != nil {
		s.afterAnnounce()
	}
	for _, started := range shareStarted {
		started(s)
	}

	stopReason, err = s.serve(ep.ln)
	return err
}

// prepareConfig rejects contradictory flags and fills in defaults and policy.
func prepareConfig(c *config) error {
	if c.HTTPSPort != 443 && c.HTTPSPort != 8443 && c.HTTPSPort != 10000 {
		return errors.New("--https-port must be 443, 8443 or 10000")
	}
	if c.RNotify != "" || c.RSend != "" || c.RTrust != "" {
		if rnsCheck == nil {
			return errors.New("this build has no Reticulum module (built with -tags norns)")
		}
		if err := rnsCheck(c); err != nil {
			return err
		}
	}
	if c.locked() || c.KName != "" {
		if keysCheck == nil {
			return errors.New("this build has no passkey module (built with -tags nokeys)")
		}
		if err := keysCheck(c); err != nil {
			return err
		}
	}
	if c.Name != "" && !validSlug(c.Name) {
		return errors.New("--s-name may contain only letters, digits, dot, dash, underscore")
	}
	if c.Upload && c.Zip {
		return errors.New("-u and -z don't combine")
	}
	if c.Full && c.ReadOnly {
		return errors.New("--full and --ro/--read-only don't combine")
	}
	if c.ReadOnly && c.AllowUpload {
		return errors.New("--ro/--read-only and --allow-upload don't combine")
	}
	if (c.Full || c.ReadOnly) && c.Blackhole {
		return errors.New("--full/--ro don't apply to blackhole (-i)")
	}
	// links default to a 15-day lifetime so forgotten public links don't
	// live forever; any explicit -e (including "never") overrides, and a
	// running share can be changed later: tshare set <id> -e <dur|never>.
	// --gamelink is sugar: a --site --allow-upload share of the game page, plus
	// a pre-minted GIGA-NET/1-L session — the join link is printed/copied and
	// this machine auto-opens the page in host mode (#gnhost), so starting a
	// multiplayer game is one command and zero clicks.
	if c.GameLink {
		c.Site = true
		c.AllowUpload = true
	}

	// --root publishes a website, so a folder or .html given with it means
	// --site: `tshare --root ./blog` just works. (run/host/-s apps are servers.)
	if c.Root && !c.Site && len(c.RunCmd) == 0 && !c.Server && len(c.Paths) == 1 && !looksLikeURL(c.Paths[0]) {
		if fi, err := os.Stat(c.Paths[0]); err == nil &&
			(fi.IsDir() || strings.EqualFold(filepath.Ext(c.Paths[0]), ".html") || strings.EqualFold(filepath.Ext(c.Paths[0]), ".htm")) {
			c.Site = true
		}
	}

	// Websites and the hub are long-term by nature, so they default to never.
	if !c.ExpiresSet && c.Expires == 0 && !c.Site && !c.Hub {
		c.Expires = 15 * 24 * time.Hour
	}

	// optional org policy (config-file only; #186). Absent by default — only a
	// [policy] section activates caps. Applied at share-creation time.
	if !c.NoConf {
		if pol := loadPolicy(configPath()); pol.active() {
			if pol.requirePw && c.Password == "" {
				return errors.New("config policy requires a password — pass -p (or set TSHARE_PASSWORD)")
			}
			if pol.maxExpiresSet && (c.Expires == 0 || c.Expires > pol.maxExpires) {
				c.Expires, c.ExpiresSet = pol.maxExpires, true
				if !c.Quiet {
					log.Printf("  ⚖ policy: expiry capped to %s", humanDur(pol.maxExpires))
				}
			}
		}
	}
	return nil
}

// newShare mints a share's identity: its id and its secret path.
func newShare(c *config) (*share, error) {
	s := &share{cfg: c, shutdown: make(chan string, 1), createdAt: time.Now()}
	// identity (needed before stdin buffering names its temp file)
	s.id = c.daemonID
	if s.id == "" {
		s.id = randID()
	}
	switch {
	case c.tokenSeed != "":
		// resumed/re-execed share: serve the SAME secret path, so every link
		// handed out before the restart still works.
		if !validSlug(c.tokenSeed) {
			return nil, errors.New("--__token is not a valid share path")
		}
		s.token = c.tokenSeed
	case c.Name != "":
		s.token = c.Name
	default:
		s.token = randToken(c.TokenLen)
	}
	return s, nil
}

// resolveTarget works out what this share serves and sets its mode and roots.
// shareKinds lets optional modules add kinds of share. Each is offered a new
// share before the built-in kinds and reports whether it claimed it.
var shareKinds []func(c *config, s *share) (claimed bool, err error)

// shareStarted runs in the process serving a share, once its link is out;
// rnsCheck vets the Reticulum flags (both from rns.go) and keysCheck the
// passkey ones (passkeys.go). frontGate puts a locked share's passkey gate in
// front of an app that is mounted on Tailscale directly, and returns the port
// to mount instead. bareCommands are flags that do something with nothing to
// share (--r-trust alone swaps addresses): each reports whether it took over.
var (
	shareStarted []func(s *share)
	shareSetup   []func(c *config, s *share) error // before the kind is worked out, for every share
	rnsCheck     func(c *config) error
	keysCheck    func(c *config) error
	frontGate    func(s *share, upstreamPort int) (int, error)
	bareCommands []func(c *config) bool
)

// locked: only trusted passkeys get in.
func (c *config) locked() bool { return c.KLock || c.KOnly != "" || c.KTrust != "" }

// nothingToShare: no target and no mode that needs none.
func (c *config) nothingToShare() bool {
	return len(c.Paths) == 0 && len(c.RunCmd) == 0 && !c.Upload && !c.Blackhole && !c.Room && !c.Call &&
		!c.Hub && !c.Kuma && !c.Dashboard && !c.Ollama && !c.Syncthing && !c.locked()
}

// frontPort is the port to mount for an app tshare started: the app's own,
// or — when the share is locked — the gate in front of it.
func (s *share) frontPort(port int) (int, error) {
	port, err := s.doorPort(port, false)
	if err != nil || !s.cfg.locked() {
		return port, err
	}
	if frontGate == nil {
		return 0, errors.New("this build has no passkey module (built with -tags nokeys)")
	}
	return frontGate(s, port)
}

// doorPort is the port visitors of an app reach: its own, or — when it is on
// demand (-d) — the front door it sleeps behind.
func (s *share) doorPort(port int, lan bool) (int, error) {
	if z := s.napOn(port); z != nil {
		return z.door(lan)
	}
	return port, nil
}

func (s *share) resolveTarget() error {
	c := s.cfg
	for _, setup := range shareSetup {
		if err := setup(c, s); err != nil {
			return err
		}
	}
	for _, claim := range shareKinds {
		if claimed, err := claim(c, s); claimed || err != nil {
			return err
		}
	}
	if c.Ollama {
		return errors.New("this build has no Ollama module (built with -tags noollama)")
	}
	if c.Syncthing {
		return errors.New("this build has no Syncthing module (built with -tags nosyncthing)")
	}
	// resolve targets
	oneInput := !c.Upload && !c.Blackhole && !c.Room && !c.Call && !c.Hub && !c.Kuma && !c.Dashboard && len(c.RunCmd) == 0 && len(c.Paths) == 1
	// -s, or a localhost URL ("automatically if it is not a website"), means
	// reverse-proxy a running server rather than download it.
	serverMode := oneInput && looksLikeURL(c.Paths[0]) && (c.Server || isLocalServerURL(c.Paths[0]))
	fetchMode := oneInput && c.Fetch && !serverMode && looksLikeURL(c.Paths[0])
	ytMode := oneInput && !c.Fetch && !serverMode && (c.YtDlp || looksLikeURL(c.Paths[0]))
	switch {
	case len(c.RunCmd) > 0:
		if err := setupRun(c, s); err != nil {
			return err
		}
	case serverMode:
		if err := setupServer(c, s); err != nil {
			return err
		}
	case c.Site:
		root, index, err := resolveSite(c.Paths)
		if err != nil {
			return err
		}
		s.mode = "site"
		s.siteIndex = index
		s.roots = []rootEnt{{Name: filepath.Base(root), Abs: root, IsDir: true}}
		if c.AllowUpload { // --site --allow-upload: pages run as a site AND __upload works (e.g. GIGA-NET/1-L game signalling)
			s.upDir = root
		}
		if c.GameLink {
			if c.gameSidSeed != "" { // daemon child / resumed persist: keep the id already handed out
				s.gameSid = c.gameSidSeed
			} else {
				s.gameSid = randSid(8)
			}
		}
		if !c.Quiet {
			fmt.Fprintf(os.Stderr, "  🌐 serving site root %s (index: %s)\n", root, index)
		}
	case c.Progress && oneInput:
		if c.Background {
			return errors.New("--progressive/--live can't run in the background (-b)")
		}
		if err := setupProgressive(c, s); err != nil {
			return err
		}
	case fetchMode:
		roots, file, err := fetchURL(c, s.id)
		if err != nil {
			if file != "" {
				os.Remove(file)
			}
			return err
		}
		s.mode = "file"
		s.srcArg = c.Paths[0]
		s.tmpRoot = file
		s.tmpFile = file
		s.roots = roots
	case ytMode && c.Playlist:
		// Playlists become a multi-file folder share; a listing only makes sense
		// once the files exist, so keep the blocking fetch.
		roots, dir, err := ytFetch(c, s.id)
		if err != nil {
			if dir != "" {
				os.RemoveAll(dir)
			}
			return err
		}
		s.srcArg = c.Paths[0]
		s.tmpDir = dir
		s.roots = roots
		if len(roots) == 1 && !roots[0].IsDir {
			s.mode = "file"
			s.tmpRoot = roots[0].Abs
		} else {
			s.mode = "dir"
			s.tmpRoot = dir
			s.roots = []rootEnt{{Name: filepath.Base(dir), Abs: dir, IsDir: true}}
		}
	case ytMode:
		// Single-file download: bring the share online immediately (link + QR),
		// then download in the background. Resolve the eventual filename first so
		// the printed link is real and visitors can be held with a percentage
		// page until the file is ready.
		if c.Background && !c.daemonChild {
			// -b: the detached child is the one that stays up, so it does all of
			// this itself — resolve the name, go live, download. Resolving here
			// would hand it the path of a file that doesn't exist yet.
			s.mode = "file"
			s.roots = []rootEnt{{Name: "download"}}
			s.ytPend = &ytPending{}
			break
		}
		dir, err := ytMakeDir(s.id)
		if err != nil {
			return err
		}
		name, err := ytFilename(c, dir)
		if err != nil {
			os.RemoveAll(dir)
			return err
		}
		s.mode = "file"
		s.srcArg = c.Paths[0]
		s.tmpDir = dir
		s.tmpRoot = filepath.Join(dir, name)
		s.roots = []rootEnt{{Name: name, Abs: filepath.Join(dir, name)}}
		s.ytPend = &ytPending{}
		s.afterAnnounce = func() { go ytDownload(c, s) }
	case len(c.Paths) == 1 && c.Paths[0] == "-" && !c.Upload:
		p, name, err := bufferStdin(c, s.id)
		if err != nil {
			return err
		}
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if fi.Size() == 0 {
			os.Remove(p)
			return errors.New("stdin was empty — nothing to share")
		}
		fmt.Fprintf(os.Stderr, "  ⇣ buffered %s from stdin\n", humanSize(fi.Size()))
		s.mode = "file"
		s.srcArg = "-"
		s.tmpRoot = p
		s.tmpFile = p
		s.roots = []rootEnt{{Name: name, Abs: p, IsDir: false, Size: fi.Size()}}
	case c.Hub:
		// --hub: a homescreen-style 2-way remote. One folder is both an inbox
		// (upload from any phone) and a drop target for web grabs (paste a URL,
		// the host fetches it), plus a browsable/deletable file list. Add-to-
		// Home-Screen turns the token link into an app-like control panel.
		dir := "tshare-hub"
		if len(c.Paths) == 1 {
			dir = c.Paths[0]
		} else if len(c.Paths) > 1 {
			return errors.New("--hub takes at most one directory")
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return err
		}
		s.mode, s.upDir = "hub", abs
		s.jobs = newJobHub(abs)
		s.roots = []rootEnt{{Name: filepath.Base(abs), Abs: abs, IsDir: true}}
	case c.Call:
		// --call: the secret link IS a 1:1 WebRTC video call. tshare hosts the
		// page + signaling; media flows peer-to-peer. No MiroTalk needed.
		if len(c.Paths) > 0 {
			return errors.New("--call takes no path — the link itself is the call")
		}
		s.mode = "call"
		s.hub = newRTCHub()
		s.roots = []rootEnt{{Name: "call", Abs: "webrtc-call", IsDir: false}}
	case c.Dashboard:
		// --dashboard: a pathless webui listing every OTHER active share as an
		// iOS-home-screen tile grid. Password-gated (auto-minted if none given).
		if len(c.Paths) > 0 {
			return errors.New("--dashboard takes no path — it lists your active shares")
		}
		if c.Password == "" {
			c.Password = randToken(4) // ~8 hex chars
			if !c.Quiet {
				fmt.Fprintf(os.Stderr, "  🔑 dashboard password: %s   (username: anything)\n", c.Password)
			}
		}
		s.mode = "dashboard"
		s.roots = []rootEnt{{Name: "dashboard", Abs: "dashboard", IsDir: false}}
	case c.Kuma:
		// --kuma: expose Uptime Kuma at the funnel root (it can't run under a
		// subpath). Reuse a running instance or start the native install on demand;
		// resolved later so we have the funnel host for the dashboard URL.
		if len(c.Paths) > 0 {
			return errors.New("--kuma takes no path — it exposes your Uptime Kuma dashboard")
		}
		if err := kumaApp.preflight(c); err != nil { // fail before mounting anything
			return err
		}
		s.mode, s.kuma = "kuma", true
		s.roots = []rootEnt{{Name: "uptime-kuma", Abs: "uptime-kuma", IsDir: false}}
	case c.Room:
		// --room: no file at all — serve a token-gated landing page that opens a
		// MiroTalk video room. The secret link (and any -p/-e) gate who reaches the
		// join button; the call itself runs on the MiroTalk instance. With no
		// --mirotalk-url the LOCAL install is used (started on demand and exposed
		// at the funnel ROOT path — MiroTalk needs root, it breaks under /<token>/).
		name := c.RoomName
		if name == "" && len(c.Paths) == 1 {
			name = c.Paths[0]
		} else if len(c.Paths) > 1 {
			return errors.New("--room takes at most one room name")
		}
		if name == "" {
			name = "tshare-" + randToken(5) // unguessable room id
		}
		name = sanitizeRoomName(name)
		if name == "" {
			return errors.New("--room name may contain only letters, digits, dash, underscore")
		}
		s.mode = "room"
		s.roomName = name
		s.mirotalkJWTKey = c.MirotalkJWTKey
		base := strings.TrimRight(c.MirotalkURL, "/")
		switch {
		case base != "":
			if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
				return errors.New("--mirotalk-url must be an http(s) URL")
			}
			s.roomOrigin = base
			var errRoom error
			s.roomURL, errRoom = s.sealedRoomURL(base, name)
			if errRoom != nil {
				return errRoom
			}
		default:
			// local instance: resolved/started later (needs the funnel host for the
			// join URL). Verify it's locatable now so the error comes before mounting.
			if err := mirotalkApp.preflight(c); err != nil {
				return err
			}
			s.roomLocal = true
		}
		s.roots = []rootEnt{{Name: name, Abs: "mirotalk:" + name, IsDir: false}}
	case c.Blackhole:
		// -i: a write-only sink. Uploads are read, counted and notified, but the
		// bytes are streamed to io.Discard — nothing ever touches disk. upDir is a
		// sentinel so handleUpload accepts POSTs; blackhole=true makes it discard.
		if len(c.Paths) > 0 {
			return errors.New("-i (blackhole) takes no path — bytes are discarded; use -u <dir> to keep uploads")
		}
		if c.Encrypt {
			return errors.New("-i (blackhole) discards uploads; --encrypt has nothing to write")
		}
		s.mode, s.upDir = "inbox", "\x00blackhole" // sentinel; blackhole wired below
		s.roots = []rootEnt{{Name: "blackhole", Abs: "", IsDir: true}}
	case c.Upload:
		dir := "tshare-inbox"
		if len(c.Paths) == 1 {
			dir = c.Paths[0]
		} else if len(c.Paths) > 1 {
			return errors.New("inbox mode takes at most one directory")
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return err
		}
		s.roots = []rootEnt{{Name: filepath.Base(abs), Abs: abs, IsDir: true}}
		// Default -u is a write-only drop box. --full / --ro open the uploads
		// folder for browsing: full rights (copyparty A) or read-only.
		// Native fallback uses dir mode so listing works without copyparty.
		switch {
		case c.ReadOnly:
			s.mode, s.upDir = "dir", ""
		case c.Full:
			s.mode, s.upDir = "dir", abs
		default:
			s.mode, s.upDir = "inbox", abs
		}
	case len(c.Paths) == 0:
		return errors.New("nothing to share: give a file or a folder (tshare help)")
	default:
		seen := map[string]bool{}
		for _, p := range c.Paths {
			if p == "-" {
				return errors.New("stdin (-) must be the only path")
			}
			abs, err := filepath.Abs(p)
			if err != nil {
				return err
			}
			abs, err = filepath.EvalSymlinks(abs)
			if err != nil {
				return notThere(p, err)
			}
			fi, err := os.Stat(abs)
			if err != nil {
				return err
			}
			name := filepath.Base(abs)
			if seen[name] {
				return fmt.Errorf("duplicate name %q — share conflicting paths separately", name)
			}
			seen[name] = true
			s.roots = append(s.roots, rootEnt{Name: name, Abs: abs, IsDir: fi.IsDir(), Size: fi.Size()})
		}
		if len(s.roots) == 1 {
			if s.roots[0].IsDir {
				s.mode = "dir"
				if c.AllowUpload {
					s.upDir = s.roots[0].Abs
				}
			} else {
				s.mode = "file"
				if c.AllowUpload {
					return errors.New("--allow-upload needs a folder share")
				}
			}
		} else {
			s.mode = "multi"
			if c.AllowUpload {
				return errors.New("--allow-upload works with a single folder share")
			}
		}
	}
	return nil
}

// applyModifiers applies the options that reshape a resolved share.
func (s *share) applyModifiers() error {
	c := s.cfg
	// --full / --ro only apply to a single folder (incl. -u uploads dir) — and
	// --ro to a Syncthing invite: devices that join get a copy to receive.
	if (c.Full || c.ReadOnly) && s.mode != "dir" && s.mode != "inbox" && !(s.mode == "syncthing" && !c.Full) {
		return errors.New("--full/--ro apply to a folder share or -u uploads inbox")
	}
	if c.Zip && s.mode == "file" {
		c.Zip = false // zipping one file is pointless; serve as-is
	}
	// --rar: split the payload into RAR volumes and share the volume folder
	// instead — transfer chunking, not compression (-m0). The default 1400M
	// volume fits an iPhone's ~1.5 GB in-memory P2P receive, so a huge file
	// becomes parts a phone can actually take. Needs `rar` on PATH.
	if c.Rar {
		if s.mode != "file" && s.mode != "dir" || s.grow != nil || s.ytPend != nil {
			return errors.New("--rar works with a local file or folder share (fully downloaded)")
		}
		if s.tmpDir != "" {
			return errors.New("--rar doesn't combine with shares that already stage a temp folder (e.g. --playlist)")
		}
		if _, err := exec.LookPath("rar"); err != nil { // fail fast even in the daemonizing parent
			return errors.New("rar not found — install it first (brew install rar) to use --rar")
		}
		// Only the process that actually serves splits. Under -b the daemonizing
		// parent skips it (the re-exec'd child does the real split with the same
		// id → same dir), so a big file isn't split twice.
		if !c.Background || c.daemonChild {
			dir, err := rarSplit(c, s.roots[0], s.id)
			if err != nil {
				return err
			}
			s.mode = "dir"
			s.tmpDir = dir // volumes are temporary — removed when the share stops
			s.upDir = ""
			s.roots = []rootEnt{{Name: s.roots[0].Name + " (rar volumes)", Abs: dir, IsDir: true}}
		}
	}
	// --p2p: enable the direct WebRTC transfer path. A local browser tab is
	// the sender, so it needs a foreground share. Folder shares get a per-file
	// transfer list (each RAR volume rides its own DataChannel).
	if c.P2P {
		if s.mode != "file" && s.mode != "dir" {
			return errors.New("--p2p works with a single file or a folder share (e.g. --rar volumes)")
		}
		if c.Background {
			return errors.New("--p2p needs a foreground share — a local sender tab must stay open (-b won't have one)")
		}
		s.senderKey = randToken(16)
		s.hub = newRTCHub()
	}
	// --filename also renames any single-file share's public name
	if c.FileName != "" && s.mode == "file" {
		if n := sanitizeName(c.FileName); n != "" {
			s.roots[0].Name = n
		}
	}
	// discoverability: a plain .html / a folder with an index downloads or shows
	// a file browser — nudge toward --site, which renders it as a live website.
	if !c.Site && !c.daemonChild && !c.Quiet {
		if s.mode == "file" {
			if e := strings.ToLower(filepath.Ext(s.roots[0].Name)); e == ".html" || e == ".htm" {
				log.Printf("  ℹ serving this .html as a web page (scripts run) · add ?dl=1 to the link to download it instead")
			}
		} else if s.mode == "dir" && fileExists(filepath.Join(s.roots[0].Abs, "index.html")) {
			log.Printf("  ℹ folder has index.html — add --site to serve it as a live website")
		}
	}
	return nil
}

// applyLimits sets the caps and the settings `tshare set` can change later.
func (s *share) applyLimits() error {
	c := s.cfg
	var err error
	s.maxUp, err = parseSize(c.MaxUpload)
	if err != nil {
		return err
	}
	if s.maxUp == 0 {
		s.maxUp = 5 << 30
	}
	// #13: byte cap. Once served bytes reach the cap, new transfers are
	// refused; in-flight ones may run on up to a 1.5× hard ceiling, then stop.
	if s.maxBytes, err = parseSize(c.MaxBytes); err != nil {
		return err
	}

	// bandwidth throttle: a single per-share token bucket shared across all
	// connections, so `--max-rate 2M` caps total served throughput at ~2 MB/s.
	if rate, err := parseSize(c.MaxRate); err != nil {
		return err
	} else if rate > 0 {
		s.limiter = newRateLimiter(rate)
	}

	// disk guardrail: refuse uploads once free space drops below this. Only
	// meaningful for shares that accept writes; 0 disables it.
	if s.minFree, err = parseSize(c.MinFree); err != nil {
		return err
	}
	s.blackhole = c.Blackhole
	// An inbox on a nearly-full disk refuses every upload, and only the person
	// uploading is told why. Say so now, to the one who can fix it.
	if s.upDir != "" && !s.blackhole && s.minFree > 0 && !c.Quiet && !c.daemonChild {
		if free, err := diskFree(s.upDir); err == nil && free < s.minFree {
			log.Printf("  ⚠ uploads will be REFUSED: %s free here, and --min-free is %s.", humanSize(free), humanSize(s.minFree))
			log.Printf("    free up space, or lower the guard:  --min-free 1G   (0 turns it off)")
		}
	}

	// #10: at-rest encryption key for received files. Reuse the bg-inherited
	// key, else derive from the password, else generate and print one once.
	if c.Encrypt || c.encKeyHex != "" {
		if s.encKey, err = resolveEncKey(c); err != nil {
			return err
		}
	}

	// runtime-mutable settings (changeable later via `tshare set`)
	s.password = c.Password
	s.maxDL.Store(c.MaxDL)
	if c.expiresPin != "" {
		// resumed share: restore the original deadline instead of starting the
		// clock over, so a reboot can't quietly extend a share's life.
		t, err := time.Parse(time.RFC3339, c.expiresPin)
		if err != nil {
			return fmt.Errorf("bad --__expires %q: %v", c.expiresPin, err)
		}
		s.expiresAt = t
	} else if c.Expires > 0 {
		s.expiresAt = time.Now().Add(c.Expires)
	}
	return nil
}

// endpoint is where a share listens.
type endpoint struct {
	ln     net.Listener
	port   int
	scheme string // "http", or "https" with --lan-https
	lanOn  bool   // also answering directly on the LAN, not just via tailscaled
}

// listen binds the share's port.
func (s *share) listen() (*endpoint, error) {
	c := s.cfg
	// listener — bind all interfaces when we also want direct LAN reach
	// (always in --local; otherwise unless --no-lan). tailscaled still proxies
	// funnel/serve traffic via loopback, so this only ADDS a LAN path.
	if c.Root && s.mode != "site" && s.mode != "server" {
		return nil, errors.New("--root is for websites and apps (--site, tshare host, tshare run, -s);\n" +
			"  files and folders keep their secret link")
	}
	// A --root share has no secret path. Off --local it's reached only through
	// the tailscale mount, so it must not ALSO answer token-less on the LAN.
	lanOn := c.Local || (c.LAN && !c.NoLAN && !c.Root)
	bind := "127.0.0.1:"
	if lanOn {
		bind = "0.0.0.0:"
	}
	// resumed share: take back the port it had, so a --local link (which
	// carries the port) is byte-identical after a restart. Best effort — if
	// something else took it meanwhile, fall through to a fresh one.
	if c.bindPort > 0 && c.Port == 0 && !portListening(c.bindPort) {
		c.Port = c.bindPort
	}
	ln, err := net.Listen("tcp", bind+strconv.Itoa(c.Port))
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port

	// #64: self-signed TLS for LAN-only HTTPS (only meaningful in --local;
	// funnel/serve needs a plain-HTTP loopback backend for tailscaled).
	scheme := "http"
	if c.LanHTTPS {
		if !c.Local {
			return nil, errors.New("--lan-https only applies with --local (Tailscale already provides HTTPS)")
		}
		tc, err := selfSignedTLS([]string{lanIP(), "127.0.0.1", "localhost"})
		if err != nil {
			return nil, err
		}
		ln = tls.NewListener(ln, tc)
		scheme = "https"
	}
	return &endpoint{ln: ln, port: port, scheme: scheme, lanOn: lanOn}, nil
}

// publish gives the share its link: a Tailscale funnel/serve mount, or just
// the LAN address under --local.
func (s *share) publish(ep *endpoint) error {
	c := s.cfg
	port, scheme, lanOn := ep.port, ep.scheme, ep.lanOn
	// public/tailnet URL + tailscale registration
	if c.Local {
		s.baseURL = fmt.Sprintf("%s://%s:%d/%s", scheme, lanIP(), port, s.token)
		if c.Root {
			s.baseURL = fmt.Sprintf("%s://%s:%d", scheme, lanIP(), port)
		}
	} else {
		ts, err := tsStatus(c)
		if err != nil {
			return fmt.Errorf("tailscale not ready: %v\n  (try: tshare doctor, or --local for LAN-only)", err)
		}
		host := strings.TrimSuffix(ts.Self.DNSName, ".")
		if host == "" {
			return errors.New("no MagicDNS name; enable MagicDNS + HTTPS in the Tailscale admin console")
		}
		mount := s.token
		if c.Root {
			if owner := rootInUse(); owner != "" {
				return fmt.Errorf("the funnel root is already served by share %s — stop it first (tshare rm %s)", owner, owner)
			}
			mount = ""
		} else if nameInUse(s.token) {
			return fmt.Errorf("path /%s is already used by another tshare share", s.token)
		}
		if out, err := tsMount(c, mount, port); err != nil {
			// #68: Funnel not available (attribute off, etc.) — automatically
			// fall back to tailnet-only serve so the share still works, unless
			// the user explicitly asked for funnel-only behavior.
			if !c.Tailnet && funnelUnavailable(out) {
				if out2, err2 := tsMount(&config{Tailnet: true, HTTPSPort: c.HTTPSPort, TSBin: c.TSBin}, mount, port); err2 == nil {
					c.Tailnet = true
					fmt.Fprintln(os.Stderr, "  ⚠ Funnel unavailable — fell back to tailnet-only (serve).")
					fmt.Fprintln(os.Stderr, "    enable Funnel for public links: https://tailscale.com/kb/1223/funnel")
				} else {
					return fmt.Errorf("tailscale funnel failed:\n%s\n  and serve fallback failed:\n%s", strings.TrimSpace(out), strings.TrimSpace(out2))
				}
			} else {
				return fmt.Errorf("tailscale %s failed:\n%s\n  hint: run `tshare doctor` (Funnel needs the funnel node attribute and HTTPS certs: https://tailscale.com/kb/1223/funnel)", verb(c), strings.TrimSpace(out))
			}
		}
		origin := "https://" + host
		if c.HTTPSPort != 443 {
			origin = fmt.Sprintf("https://%s:%d", host, c.HTTPSPort)
		}
		s.baseURL = origin + "/" + s.token
		if c.Root {
			s.baseURL = origin
			s.mtRootMounted = true // unmounted on exit; reaped by `tshare rm`
		}
		// Warn if this "public" funnel link won't actually resolve on the public
		// internet (Tailscale hasn't published the *.ts.net DNS record) — else the
		// user hands out a link that only works inside their tailnet. Async so it
		// never delays the share coming up; the tip points at doctor for the fix.
		if !c.Tailnet && !c.Quiet {
			go func(h string) {
				if !resolvesPublicly(h) {
					fmt.Fprintf(os.Stderr, "  ⚠ %s has no PUBLIC DNS record — this link works on your tailnet\n", h)
					fmt.Fprintln(os.Stderr, "     but NOT the public internet (Funnel DNS isn't published). Fix:")
					fmt.Fprintln(os.Stderr, "       tailscale funnel reset && tailscale up   (then re-run · see: tshare doctor)")
					fmt.Fprintln(os.Stderr, "     …or use -t for an intentionally tailnet-only link.")
				}
			}(host)
		}
		// extra direct-LAN URL (plain HTTP, token required for direct hits)
		if lanOn {
			if ip := lanIP(); ip != "127.0.0.1" {
				s.lanURL = fmt.Sprintf("http://%s:%d/%s", ip, port, s.token)
			}
		}
	}
	return nil
}

// cleanup undoes everything the share set up. It runs however the share ends
// (signal, expiry, a failed backend) — but not on SIGKILL, which is what
// `tshare rm` and `tshare cleanup` cover.
func (s *share) cleanup(stopReason string) {
	c := s.cfg
	if !c.Local {
		tsUnmount(c, s.token)
	}
	s.dropState()
	if s.ctlPath != "" {
		os.Remove(s.ctlPath)
	}
	if s.tmpFile != "" {
		os.Remove(s.tmpFile)
	}
	if s.tmpDir != "" {
		os.RemoveAll(s.tmpDir)
	}
	if c.daemonTmp != "" {
		os.Remove(c.daemonTmp)
	}
	if c.daemonTmpDir != "" {
		os.RemoveAll(c.daemonTmpDir)
	}
	// Drop the resume record only when the stop was INTENTIONAL: Ctrl-C, an
	// expiry, a byte cap, an explicit `stop`. SIGTERM is what the OS sends
	// every process at shutdown (launchd and systemd both do), and cleanup
	// does run then — dropping the record there would delete exactly the
	// shares --persist exists to bring back. `tshare rm`/`panic` remove the
	// record themselves, so stopping a share on purpose still forgets it.
	if !keepsResumeRecord(stopReason) {
		os.Remove(persistFile(s.id))
	}
	if s.mtRootMounted {
		tsUnmount(c, "") // root path we mounted for local MiroTalk / Kuma
	}
	s.closeNaps()      // -d: nothing wakes from here on
	stopAll(s.owned()) // every managed server: run/host/room/kuma/copyparty
}

// startBackends starts the servers this share fronts and wires them in.
func (s *share) startBackends() error {
	c := s.cfg
	// --room with the LOCAL MiroTalk: start it (or reuse a running one), expose
	// it at the funnel/serve ROOT path, and point the join URL at that origin.
	// Runs after `defer cleanup()` so a failure can't leak the child process.
	if s.roomLocal {
		if err := mirotalkApp.start(s); err != nil {
			return err
		}
		if c.Local {
			door, err := s.doorPort(c.MirotalkPort, true)
			if err != nil {
				return err
			}
			origin := fmt.Sprintf("http://%s:%d", lanIP(), door)
			s.roomOrigin = origin
			var errRoom error
			s.roomURL, errRoom = s.sealedRoomURL(origin, s.roomName)
			if errRoom != nil {
				return errRoom
			}
			if !c.Quiet {
				log.Printf("  ⚠ --local room: browsers block cam/mic on plain HTTP except on this machine — use funnel/serve for real calls")
			}
		} else {
			if owner := rootInUse(); owner != "" {
				return fmt.Errorf("the funnel root is already served by share %s — stop it first (tshare rm %s)", owner, owner)
			}
			front, err := s.frontPort(c.MirotalkPort)
			if err != nil {
				return err
			}
			if out, err := tsMount(c, "", front); err != nil {
				return fmt.Errorf("mounting MiroTalk at the %s root failed:\n%s", verb(c), strings.TrimSpace(out))
			}
			s.mtRootMounted = true
			u, err := url.Parse(s.baseURL)
			if err != nil {
				return err
			}
			s.roomOrigin = u.Scheme + "://" + u.Host
			var errRoom error
			s.roomURL, errRoom = s.sealedRoomURL(s.roomOrigin, s.roomName)
			if errRoom != nil {
				return errRoom
			}
		}
		s.roots[0].Abs = s.roomURL
		if z := s.napOn(c.MirotalkPort); z != nil {
			z.open(s.roomURL) // the join link is what people pass on: it wakes the room too
		}
		s.updateState() // re-record: join URL + child pid + root mount now exist
	}

	// --kuma: make sure Uptime Kuma is up (reuse a running one or start the
	// native install — auto-stopped with the share), then mount it at the
	// funnel/serve ROOT and point the dashboard URL there.
	if s.kuma {
		if err := kumaApp.start(s); err != nil {
			return err
		}
		if c.Local { // LAN-only: reach Kuma directly, no funnel root mount
			s.kumaURL = fmt.Sprintf("http://%s:%d/", lanIP(), c.KumaPort)
		} else {
			if owner := rootInUse(); owner != "" {
				return fmt.Errorf("the funnel root is already served by share %s — stop it first (tshare rm %s)", owner, owner)
			}
			front, err := s.frontPort(c.KumaPort)
			if err != nil {
				return err
			}
			if out, err := tsMount(c, "", front); err != nil {
				return fmt.Errorf("mounting Uptime Kuma at the %s root failed:\n%s", verb(c), strings.TrimSpace(out))
			}
			s.mtRootMounted = true
			if u, err := url.Parse(s.baseURL); err == nil {
				s.kumaURL = u.Scheme + "://" + u.Host + "/"
			}
		}
		s.roots[0].Abs = s.kumaURL
		s.updateState()
	}

	// copyparty folder engine: for single-folder browse/upload shares, hand the
	// heavy lifting (resumable uploads, dedup, thumbnails, WebDAV) to copyparty
	// on loopback and reverse-proxy to it — tshare keeps the token gate,
	// password, expiry, byte cap, logging and probe alerts in front.
	if s.useCopyparty() {
		if p, err := s.engineUp(); err != nil {
			if s.halted() != nil { // stopped while it was starting: runShare says so
				return nil
			}
			if c.Copyparty { // explicitly requested → hard error
				return err
			}
			if !c.Quiet {
				log.Printf("  copyparty failed to start — using native folder server:\n  %v", err)
			}
		} else if !c.Quiet && p != nil {
			log.Printf("  ▷ folders served by copyparty (pid %d) behind tshare", p.pid())
		}
	} else if (s.mode == "dir" || s.mode == "inbox") && !c.NoCopyparty && s.encKey == nil && !c.Quiet {
		// folder share, auto mode, copyparty simply not detected — say so, since
		// otherwise the native fallback is silent and looks like nothing happened.
		log.Printf("  ℹ using built-in folder server (copyparty not found).")
		log.Printf("     for resumable uploads/thumbnails: pip install copyparty   (check: tshare doctor)")
	}
	s.demandNotes()
	return nil
}

// openLocalPages opens the pages that must run on THIS machine: the game
// host page (--gamelink) and the P2P sender tab (--p2p).
func (s *share) openLocalPages(port int) {
	c := s.cfg
	// --gamelink: open this machine's browser straight into host mode — the page
	// creates the WebRTC offer itself (#gnhost), so hosting needs zero clicks.
	if s.gameSid != "" && !c.daemonChild {
		_, hostURL := s.gameLinks()
		if c.NoOpen {
			fmt.Fprintf(os.Stderr, "  🎮 open this on the host machine: %s\n", hostURL)
		} else {
			fmt.Fprintf(os.Stderr, "  🎮 host page opened — send the join link (already on your clipboard)\n")
			openBrowser(hostURL)
		}
	}

	// --p2p: open the local sender tab (it streams the file into DataChannels).
	if s.senderKey != "" {
		sendURL := fmt.Sprintf("http://127.0.0.1:%d/%s/__p2p/send?k=%s", port, s.token, s.senderKey)
		if c.NoOpen {
			fmt.Fprintf(os.Stderr, "  ⚡ p2p sender page (open it and keep the tab up): %s\n", sendURL)
		} else {
			fmt.Fprintf(os.Stderr, "  ⚡ p2p sender tab opened — keep it open (re-open: %s)\n", sendURL)
			openBrowser(sendURL)
		}
	}
}

// serve answers requests until the share is told to stop, and reports why.
func (s *share) serve(ln net.Listener) (reason string, err error) {
	c := s.cfg
	// serve
	started := time.Now()
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second, // keep-alive reuse; reaps idle conns
		// (no WriteTimeout: it would abort long downloads/streams)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	// expiry watcher (polling, so `tshare set -e` changes apply live) + a
	// coalesced flusher for the throttled state file (keeps disk I/O off the
	// download hot path while still landing within a couple seconds).
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for range t.C {
			s.stateMu.Lock()
			s.flushStateLocked()
			s.stateMu.Unlock()
			if s.expired() {
				s.trigger("expired")
				return
			}
		}
	}()

	// #84: record for `tshare resume` after a reboot
	if c.Persist {
		if err := savePersist(s); err != nil && !c.Quiet {
			log.Printf("warn: could not persist for resume: %v", err)
		}
	}
	// #74: watch a shared folder and announce new files as they appear
	if c.Watch && (s.mode == "dir" || s.mode == "multi" || s.mode == "inbox") {
		go s.watchDir()
	}
	// interactive: type options into the running share to change them live
	if s.typedControls() {
		go s.repl()
	}

	sig := s.sig
	if sig == nil { // a share that didn't come through runShare
		sig = make(chan os.Signal, 2)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	} else {
		close(s.serving) // ours from here
	}

	select {
	case sg := <-sig:
		reason = sg.String()
	case <-s.halt: // it arrived in the moment before the hand-over
		reason = s.haltSig.String()
	case reason = <-s.shutdown:
	case err := <-errCh:
		return "", err // the caller's deferred cleanup runs
	}
	if !c.Quiet && s.mode != "trust" { // a trust link has said why it closed
		log.Printf("⏹  stopping (%s)…", reason)
	}
	// A server we launched (run/host) is what holds proxied streams open —
	// SSE, long polls — and those would pin the drain below for its whole 20s,
	// past `tshare rm`'s patience (it SIGKILLs us, and cleanup never runs).
	// Stop the upstream first so the drain ends at once; cleanup's stopAll is
	// then a no-op.
	if s.srvProxy != nil {
		s.closeNaps()
		stopAll(s.owned())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	if !c.Quiet && s.mode != "trust" {
		log.Printf("  done · %d download(s) · %d upload(s) · up %s",
			s.dl.Load(), s.upCount.Load(), time.Since(started).Round(time.Second))
	}
	return reason, nil
}

// typedControls: changes can be typed at this share while it runs.
func (s *share) typedControls() bool {
	c := s.cfg
	return !c.daemonChild && !c.NoREPL && s.grow == nil && isatty(os.Stdin) && !c.Quiet && s.mode != "trust"
}

// reach is who a share is open to and until when, with the limits that are
// set on it: one line of the block a share prints when it starts.
func (s *share) reach() string {
	c := s.cfg
	who := "anyone with the link"
	switch {
	case c.Local:
		who = "this network only"
	case c.Tailnet:
		who = "your tailnet only"
	}
	parts := []string{who}
	if c.Root {
		parts = append(parts, "at the root, no secret path")
	}
	if t := s.getExpires(); t.IsZero() {
		parts = append(parts, "never expires")
	} else {
		parts = append(parts, fmt.Sprintf("until %s (in %s)", t.Format("Jan 2 15:04"), humanDur(time.Until(t))))
	}
	if c.Password != "" {
		parts = append(parts, "password")
	}
	if c.MaxDL == 1 {
		parts = append(parts, "one download")
	} else if c.MaxDL > 1 {
		parts = append(parts, fmt.Sprintf("%d downloads", c.MaxDL))
	}
	return strings.Join(parts, " · ")
}

func (s *share) trigger(reason string) {
	select {
	case s.shutdown <- reason:
	default:
	}
}

func verb(c *config) string {
	if c.Tailnet {
		return "serve"
	}
	return "funnel"
}

func validSlug(s string) bool {
	if len(s) == 0 || len(s) > 64 || strings.HasPrefix(s, "__") {
		return false
	}
	for _, r := range s {
		ok := r == '.' || r == '-' || r == '_' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// sanitizeRoomName keeps a MiroTalk room id URL-safe: spaces → dashes, then only
// letters/digits/dash/underscore/dot survive. "" if nothing usable is left.
func sanitizeRoomName(n string) string {
	n = strings.TrimSpace(n)
	var b strings.Builder
	for _, r := range n {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '.' || r == '-' || r == '_' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// makeJWT creates a signed JWT token containing the given claims (room, name, etc.)
// using HMAC-SHA256 signed with the provided key. No external deps — stdlib only.
func makeJWT(key string, claims map[string]interface{}, expiry time.Duration) (string, error) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

	now := time.Now().Unix()
	if expiry > 0 {
		claims["iat"] = now
		claims["exp"] = now + int64(expiry.Seconds())
	} else {
		claims["iat"] = now
	}

	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)

	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sig, nil
}

// sealedRoomURL builds a room join URL where all secret params (room, name, etc.)
// are sealed inside a JWT token instead of visible as query parameters.
func (s *share) sealedRoomURL(origin, roomName string) (string, error) {
	claims := map[string]interface{}{
		"room": roomName,
	}
	token, err := makeJWT(s.mirotalkJWTKey, claims, 0)
	if err != nil {
		return "", err
	}
	return origin + "/join?token=" + url.PathEscape(token), nil
}

// randSid mints a GIGA-NET/1-L session id — lowercase alphanumeric only, since
// that's the charset the game pages accept in #gn=/#gnhost= fragments. A
// 32-char set indexed with &31 keeps the draw uniform (no modulo bias); the
// share token remains the actual access gate, the sid just names the session.
func randSid(n int) string {
	const cs = "0123456789abcdefghijklmnopqrstuv" // 32 chars ⊂ [a-z0-9]
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = cs[b[i]&31]
	}
	return string(b)
}

func (s *share) announce(port int) {
	c := s.cfg
	link := s.prettyURL()
	gameJoin, gameHost := s.gameLinks()
	if c.JSON {
		meta := map[string]any{
			"id": s.id, "url": link, "base": s.baseURL + "/", "mode": s.mode,
			"token": s.token, "port": port, "password": c.Password != "",
			"tailnet_only": c.Tailnet, "local": c.Local,
			"max_downloads": c.MaxDL, "pid": os.Getpid(),
		}
		if gameJoin != "" {
			meta["game_join"] = gameJoin
			meta["game_host"] = gameHost
		}
		if c.locked() {
			meta["locked"] = true
		}
		if t := s.trust(); t != "" {
			meta["trust"] = t
		}
		if t := s.getExpires(); !t.IsZero() {
			meta["expires_at"] = t.Format(time.RFC3339)
		}
		j, _ := json.MarshalIndent(meta, "", "  ")
		fmt.Println(string(j))
	} else if c.Quiet {
		switch {
		case gameJoin != "": // the join link is the artifact you want to pipe/send
			fmt.Println(gameJoin)
		case s.mode == "trust": // and here the trust link is
			fmt.Println(s.trust())
		default:
			fmt.Println(link)
		}
	} else if s.mode == "trust" && s.trustRows != nil {
		// --k-trust on its own shares nothing: its card is the trust link, as
		// `tshare r trust` prints its own
		trustCard(os.Stdout, "passkey", s.trustRows(), "", false)
	} else {
		// The block says what is shared, where, to whom and until when — the
		// limits that are set, not the ones that aren't — and how to stop it.
		fmt.Printf("\n  sharing    %s\n", s.describe())
		if s.mode == "file" && isMedia(s.roots[0].Name) && !s.cfg.Inline {
			fmt.Printf("  view       %s\n", link)
			fmt.Printf("  download   %s?dl=1\n", link)
		} else {
			fmt.Printf("  link       %s\n", link)
		}
		if s.lanURL != "" {
			fmt.Printf("  lan        %s   (same network, faster, no internet)\n", s.lanLink())
		}
		if gameJoin != "" {
			fmt.Printf("  🎮 join    %s   ← send THIS to the other player\n", gameJoin)
			fmt.Printf("  🎮 host    %s   (opens here automatically)\n", gameHost)
		}
		if s.trustRows != nil {
			for _, r := range s.trustRows() {
				fmt.Printf("  %-10s %s\n", r[0], r[1])
			}
		}
		if row := s.demandRow(); row != "" {
			fmt.Printf("  on demand  %s\n", row)
		}
		switch s.mode { // a command somebody has to run: the link alone doesn't say it
		case "syncthing":
			fmt.Printf("  join       %s\n", s.curlHint())
		case "inbox":
			fmt.Printf("  upload     %s\n", s.curlHint())
		}
		fmt.Printf("  open to    %s\n", s.reach())
		switch {
		case c.Background && c.daemonChild:
			fmt.Printf("\n  stop with: tshare rm %s\n", s.id)
		case s.typedControls():
			fmt.Printf("\n  Ctrl-C stops it · change it by typing here: -e 2d · -p <pw> · -x · help   (id %s)\n", s.id)
		default:
			fmt.Printf("\n  Ctrl-C stops it · change it: tshare set %s -e 2d -p <pw>\n", s.id)
		}
		fmt.Println()
	}
	if !c.daemonChild { // daemon child logs to a file; parent handles extras
		switch t := s.trust(); {
		case gameJoin != "":
			linkExtras(c, gameJoin) // for a game share, the JOIN link is what gets copied/QR'd
		case t != "":
			linkExtras(c, t) // and for a trust link, that: it's the one to show in person
		default:
			linkExtras(c, link)
		}
		if s.mode == "trust" && !c.JSON && !c.Quiet {
			fmt.Printf("  Ctrl-C closes it · who is trusted: tshare k trusted\n\n")
		}
	}
}

// linkExtras: clipboard, QR, browser — defaults on, individually disableable.
func linkExtras(c *config, link string) {
	if c.Copy && !c.NoCopy {
		if copyClipboard(link) {
			fmt.Fprintln(os.Stderr, "  ✓ link copied to clipboard")
		} else if !c.Quiet && !c.JSON {
			fmt.Fprintln(os.Stderr, "  (clipboard unavailable — need pbcopy / wl-copy / xclip)")
		}
	}
	if !c.NoQR && (c.QR || (!c.Quiet && !c.JSON)) {
		if qrencodeOK() {
			printQR(link)
		} else if c.QR || (!c.Quiet && !c.JSON) {
			fmt.Fprintln(os.Stderr, "  (tip: install qrencode for a scannable QR — brew install qrencode)")
		}
	}
	if c.Open {
		openBrowser(link)
	}
}

// title is a short human label for dashboards / lists: filename, host, room name, etc.
func (s *share) title() string {
	switch s.mode {
	case "file":
		if len(s.roots) > 0 && s.file().Name != "" {
			return s.file().Name
		}
	case "server":
		if len(s.roots) > 0 && s.roots[0].Name != "" {
			return s.roots[0].Name
		}
		if u, err := url.Parse(s.srvURL); err == nil && u.Host != "" {
			return u.Host
		}
		return s.srvURL
	case "site", "dir":
		if len(s.roots) > 0 {
			if s.roots[0].Name != "" {
				return s.roots[0].Name
			}
			if base := filepath.Base(s.roots[0].Abs); base != "" && base != "." {
				return base
			}
		}
	case "hub":
		if base := filepath.Base(s.upDir); base != "" && base != "." {
			return base
		}
		return "hub"
	case "inbox":
		if s.blackhole {
			return "blackhole"
		}
		if base := filepath.Base(s.upDir); base != "" && base != "." {
			return base
		}
		return "inbox"
	case "room":
		if s.roomName != "" {
			return s.roomName
		}
		return "video room"
	case "kuma":
		return "Uptime Kuma"
	case "syncthing":
		return "Syncthing · " + s.roots[0].Name
	case "call":
		return "video call"
	case "multi":
		if n := len(s.roots); n > 0 {
			if s.roots[0].Name != "" {
				if n == 1 {
					return s.roots[0].Name
				}
				return fmt.Sprintf("%s +%d", s.roots[0].Name, n-1)
			}
			return fmt.Sprintf("%d items", n)
		}
	case "dashboard":
		return "shares"
	}
	if len(s.roots) > 0 && s.roots[0].Name != "" {
		return s.roots[0].Name
	}
	if s.mode != "" {
		return s.mode
	}
	return "share"
}

func (s *share) describe() string {
	cp := ""
	if s.cpProxy != nil {
		cp = " · copyparty"
	}
	switch s.mode {
	case "file":
		if s.ytPend != nil {
			if _, done, _ := s.ytPend.state(); !done {
				return fmt.Sprintf("%s (downloading…)", s.roots[0].Name)
			}
		}
		f := s.file()
		return fmt.Sprintf("%s (%s)", f.Abs, humanSize(f.Size))
	case "server":
		// Prefer the run/host app name when it isn't just the upstream host.
		if len(s.roots) > 0 && s.roots[0].Name != "" {
			if u, err := url.Parse(s.srvURL); err == nil && s.roots[0].Name != u.Host {
				return s.roots[0].Name + " → " + s.srvURL
			}
		}
		return "reverse proxy → " + s.srvURL
	case "site":
		return fmt.Sprintf("website %s (index: %s)", s.roots[0].Abs, s.siteIndex)
	case "room":
		return "video room → " + s.roomURL
	case "kuma":
		return "Uptime Kuma → " + s.kumaURL
	case "syncthing":
		return s.roots[0].Abs // "Syncthing invite · 2 folders: Notes, Photos"
	case "dashboard":
		return "dashboard (all active shares)"
	case "call":
		return "video call (built-in 1:1, WebRTC P2P)"
	case "hub":
		return fmt.Sprintf("hub (2-way remote) → %s", s.upDir)
	case "inbox":
		return fmt.Sprintf("inbox → %s%s", s.upDir, cp)
	case "multi":
		return fmt.Sprintf("%d items", len(s.roots))
	default:
		extra := ""
		if s.cfg.Zip {
			extra = " (as zip)"
		}
		switch {
		case s.cfg.Full:
			extra = " (full access)"
		case s.cfg.ReadOnly:
			extra = " (read-only)"
		case s.upDir != "":
			extra = " (uploads allowed)"
		}
		return s.roots[0].Abs + extra + cp
	}
}

func (s *share) prettyURL() string {
	if s.mode == "trust" { // --k-trust on its own: the trust link is all there is
		if t := s.trust(); t != "" {
			return t
		}
	}
	if s.mode == "file" {
		return s.baseURL + "/" + url.PathEscape(s.file().Name)
	}
	return s.baseURL + "/"
}

// gameLinks returns the GIGA-NET/1-L join/host URLs for a --gamelink share.
// The game page is the site's default document, so the bare share URL renders
// it; the fragment stays client-side and never appears in any server log.
func (s *share) gameLinks() (join, host string) {
	if s.gameSid == "" {
		return "", ""
	}
	base := s.prettyURL()
	return base + "#gn=" + s.gameSid, base + "#gnhost=" + s.gameSid
}

// lanLink is the direct-LAN equivalent of prettyURL (plain HTTP, token in path).
func (s *share) lanLink() string {
	if s.lanURL == "" {
		return ""
	}
	if s.mode == "file" {
		return s.lanURL + "/" + url.PathEscape(s.file().Name)
	}
	return s.lanURL + "/"
}

func (s *share) curlHint() string {
	auth := ""
	if s.cfg.Password != "" {
		auth = "-u :<password> "
	}
	switch s.mode {
	case "file":
		return "curl " + auth + "-OJ \"" + s.prettyURL() + "?dl=1\""
	case "server":
		return "open " + s.baseURL + "/   (proxies " + s.srvURL + ")"
	case "site":
		return "open " + s.baseURL + "/   (live website)"
	case "room":
		return "open " + s.baseURL + "/   (video room: " + s.roomName + ")"
	case "kuma":
		return "open " + s.baseURL + "/   (Uptime Kuma dashboard)"
	case "syncthing":
		return "curl -fsS " + auth + "'" + s.baseURL + "/join.sh' | sh   (on each device that joins)"
	case "dashboard":
		return "open " + s.baseURL + "/   (your shares — home screen)"
	case "call":
		return "open " + s.baseURL + "/   (send this link to ONE other person)"
	case "hub":
		return "open " + s.baseURL + "/   (upload · grab URLs · browse — Add to Home Screen)"
	case "inbox":
		return "curl " + auth + "-F f=@file.txt " + s.baseURL + "/__upload"
	default:
		return "curl " + auth + "-o all.zip " + s.baseURL + "/__zip"
	}
}

// ---------------------------------------------------------------------------
// #74 watch a shared folder and announce new files

func (s *share) watchRoot() string {
	if s.blackhole { // no real directory to watch
		return ""
	}
	if s.mode == "inbox" {
		return s.upDir
	}
	if len(s.roots) == 1 && s.roots[0].IsDir {
		return s.roots[0].Abs
	}
	return ""
}

func (s *share) watchDir() {
	root := s.watchRoot()
	if root == "" {
		return
	}
	seen := map[string]bool{}
	if des, err := os.ReadDir(root); err == nil {
		for _, de := range des {
			seen[de.Name()] = true
		}
	}
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for range t.C {
		des, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, de := range des {
			n := de.Name()
			if seen[n] || strings.HasPrefix(n, ".") {
				continue
			}
			seen[n] = true
			if !s.cfg.Quiet {
				log.Printf("  ＋ new file in share: %s", n)
			}
			s.alert("tshare", "new file shared: "+n, true)
		}
	}
}
