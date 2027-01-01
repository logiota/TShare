//go:build unix

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// -s: reverse-proxy an already-running local server over the funnel

// isLocalServerURL reports whether a URL points at a local/loopback server,
// in which case it should be proxied ("not a website" to download).
func isLocalServerURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "0.0.0.0" || h == "::1" || strings.HasPrefix(h, "127.")
}

// hostPort returns host:port for a URL, filling in the scheme's default port.
func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return u.Hostname() + ":443"
	}
	return u.Hostname() + ":80"
}

// ---------------------------------------------------------------------------
// managed servers: THE one engine for every server tshare launches and owns —
// `tshare run`, `tshare host`, --room (MiroTalk), --kuma (Uptime Kuma) and the
// copyparty folder backend. One launch / readiness / crash-detect / stop path,
// one proxy builder, and every proc lands in s.procs so it's recorded in the
// share's state and reaped by cleanup, `tshare rm` and `tshare panic` alike.

const tmuxSession = "tshare"

// srvSpec describes a server to launch.
type srvSpec struct {
	name string            // label: log file, tmux window, messages
	dir  string            // working dir ("" = inherit)
	env  []string          // extra environment (KEY=VAL)
	argv []string          // command + args
	port int               // >0: bind/health-check this port (also passed as $PORT); 0: auto-detect
	wait time.Duration     // readiness deadline (0 = 60s)
	tmux bool              // user-facing server: may run in the shared tmux session (--tmux)
	tee  bool              // also echo its output to our stderr (unless --quiet)
	born func(*serverProc) // called with the server as soon as it exists, before it is ready (-d)
}

// serverProc is a launched server tshare owns and must stop on share exit.
type serverProc struct {
	name    string
	port    int
	tmuxWin string        // "tshare:<name>" if launched in tmux; else ""
	cmd     *exec.Cmd     // child process (own process group) if not tmux
	done    chan struct{} // closed when the child exits (nil for tmux)
	err     error         // child's exit status, valid once done is closed
	logPath string
}

func (s *share) haveTmux() bool { return s.cfg.Tmux && haveExec("tmux") }

// launchServer starts sp and returns once it is listening on a TCP port. A
// server that dies during startup fails fast with the tail of its log instead
// of burning the whole readiness deadline.
func (s *share) launchServer(sp srvSpec) (*serverProc, error) {
	if len(sp.argv) == 0 {
		return nil, errors.New("no command to run")
	}
	argv := append([]string{}, sp.argv...)
	if p, err := exec.LookPath(argv[0]); err == nil {
		argv[0] = p
	} else {
		return nil, fmt.Errorf("%s not found on PATH — install it (e.g. brew install %s)", argv[0], brewSuggest(argv[0]))
	}
	if sp.port > 0 && portListening(sp.port) { // conflict: something already owns it
		return nil, fmt.Errorf("port %d is already in use — free it or pick another (--port)", sp.port)
	}
	// logs can carry the secret /<token> path (copyparty logs requests) → 0600
	logDir := filepath.Join(filepath.Dir(stateDir()), "logs")
	os.MkdirAll(logDir, 0o700)
	p := &serverProc{name: sp.name, port: sp.port, logPath: filepath.Join(logDir, "srv-"+sp.name+".log")}
	env := append([]string{}, sp.env...)
	if sp.port > 0 {
		env = append(env, fmt.Sprintf("PORT=%d", sp.port))
	}

	if sp.tmux && s.haveTmux() {
		if err := tmuxLaunch(sp.name, sp.dir, env, argv, p.logPath); err != nil {
			return nil, err
		}
		p.tmuxWin = tmuxSession + ":" + sp.name
	} else {
		lf, err := os.OpenFile(p.logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		var out io.Writer = lf
		if sp.tee && !s.cfg.Quiet {
			out = io.MultiWriter(lf, os.Stderr)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = sp.dir
		base := withoutEnv(os.Environ(), daemonEnv)
		if s.cfg.copyOf != "" { // a copy is given its password that way: that is not the app's business
			base = withoutEnv(withoutEnv(base, "TSHARE_PASSWORD"), "TSHARE_PEER")
		}
		cmd.Env = append(base, env...)
		cmd.Stdout, cmd.Stderr = out, out
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // spawns children → kill the group
		if err := cmd.Start(); err != nil {
			lf.Close()
			return nil, fmt.Errorf("starting %s: %w", sp.name, err)
		}
		p.cmd, p.done = cmd, make(chan struct{})
		go func() { p.err = cmd.Wait(); lf.Close(); close(p.done) }()
	}

	if sp.born != nil {
		sp.born(p)
	}
	if err := s.awaitReady(p, sp.wait); err != nil {
		p.stop()
		return nil, err
	}
	return p, nil
}

// awaitReady asks until p listens (see nextLook), and returns at once if the
// child exits (the done channel is nil for tmux, so that case never fires).
func (s *share) awaitReady(p *serverProc, limit time.Duration) error {
	if limit <= 0 {
		limit = 60 * time.Second
	}
	for began := time.Now(); ; {
		looked := time.Now()
		if p.exited() {
			return fmt.Errorf("%s exited during startup (%v)%s", p.name, p.err, logTail(p.logPath, 400))
		}
		if p.port > 0 {
			if portListening(p.port) {
				return nil
			}
		} else if port := s.detectPort(p); port > 0 {
			p.port = port
			return nil
		}
		if time.Since(began) > limit {
			return fmt.Errorf("%s did not open a port within %s — see %s", p.name, limit, p.logPath)
		}
		select {
		case <-p.done:
		case <-s.halt: // SIGINT or SIGTERM while starting: the caller stops p and undoes the rest
			return s.halted()
		case <-time.After(nextLook(began, looked)):
		}
	}
}

// nextLook is the pause before asking again whether a server is up: a
// fiftieth of the time it has taken so far, so that asking adds next to
// nothing to a start, short or long. It is never less than the last look took
// (finding a port by process runs two commands), nor more than 250 ms.
func nextLook(began, looked time.Time) time.Duration {
	return min(max(time.Since(began)/50, time.Since(looked), 5*time.Millisecond), 250*time.Millisecond)
}

func (p *serverProc) exited() bool {
	if p.done == nil {
		return false
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *serverProc) pid() int {
	if p.cmd != nil && p.cmd.Process != nil {
		return p.cmd.Process.Pid
	}
	return 0
}

// stop terminates the server's whole process group (npm→node, compose→
// containers): SIGTERM, then SIGKILL after 8s. The group is signalled even if
// the leader already exited, so children it left behind are still reaped.
func (p *serverProc) stop() {
	if p == nil {
		return
	}
	if p.tmuxWin != "" {
		exec.Command("tmux", "kill-window", "-t", p.tmuxWin).Run()
		return
	}
	if p.cmd == nil || p.cmd.Process == nil {
		return
	}
	pid := p.cmd.Process.Pid
	syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(8 * time.Second):
		syscall.Kill(-pid, syscall.SIGKILL)
	}
}

// adopt takes ownership of a launched server: it's stopped with the share and,
// once the share's state file exists, recorded at once (not on the throttled
// flush) so `tshare rm`/`panic` can reap it even if tshare itself crashes.
func (s *share) adopt(p *serverProc) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.procs = append(s.procs, p)
	s.recordLocked()
}

// stopAll stops servers concurrently, so shutdown costs the slowest one's
// grace period rather than the sum of them.
func stopAll(procs []*serverProc) {
	var wg sync.WaitGroup
	for _, p := range procs {
		wg.Add(1)
		go func(p *serverProc) { defer wg.Done(); p.stop() }(p)
	}
	wg.Wait()
}

// withoutEnv drops key from an environment list.
func withoutEnv(env []string, key string) []string {
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, key+"=") {
			out = append(out, kv)
		}
	}
	return out
}

// logTail returns the last n bytes of a log as an indented block ("" if empty).
func logTail(path string, n int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > n {
		f.Seek(-n, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	t := strings.TrimSpace(string(b))
	if t == "" {
		return ""
	}
	return "\n  " + strings.ReplaceAll(t, "\n", "\n  ")
}

// detectPort finds a TCP port a process in this server's tree is listening on.
func (s *share) detectPort(p *serverProc) int {
	var pids []int
	if p.cmd != nil && p.cmd.Process != nil {
		pids = pgroupPids(p.cmd.Process.Pid)
	} else if p.tmuxWin != "" {
		if root := tmuxPanePid(p.tmuxWin); root > 0 {
			pids = append([]int{root}, descendantPids(root, 0)...)
		}
	}
	return listeningPortOf(pids)
}

func portListening(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

var lsofListenRe = regexp.MustCompile(`:(\d+) \(LISTEN\)`)

// listeningPortOf returns the first TCP port any of pids is LISTENing on (lsof).
func listeningPortOf(pids []int) int {
	if len(pids) == 0 || !haveExec("lsof") {
		return 0
	}
	out, err := exec.Command("lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-a", "-p", joinInts(pids, ",")).Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		if m := lsofListenRe.FindStringSubmatch(line); m != nil {
			if n, _ := strconv.Atoi(m[1]); n > 0 {
				return n
			}
		}
	}
	return 0
}

func pgroupPids(pgid int) []int {
	out, _ := exec.Command("pgrep", "-g", strconv.Itoa(pgid)).Output()
	return parsePids(out)
}

func descendantPids(pid, depth int) []int {
	if depth > 6 {
		return nil
	}
	out, _ := exec.Command("pgrep", "-P", strconv.Itoa(pid)).Output()
	kids := parsePids(out)
	all := append([]int{}, kids...)
	for _, k := range kids {
		all = append(all, descendantPids(k, depth+1)...)
	}
	return all
}

func tmuxPanePid(win string) int {
	out, err := exec.Command("tmux", "list-panes", "-t", win, "-F", "#{pane_pid}").Output()
	if err != nil {
		return 0
	}
	if p := parsePids(out); len(p) > 0 {
		return p[0]
	}
	return 0
}

func parsePids(b []byte) []int {
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func joinInts(xs []int, sep string) string {
	var b strings.Builder
	for i, x := range xs {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(strconv.Itoa(x))
	}
	return b.String()
}

// tmuxLaunch runs argv (with env) as a window of the shared 'tshare' session,
// creating the session if needed. The pane stays after the process exits
// (remain-on-exit) so a crash is inspectable, and output is teed to logPath.
func tmuxLaunch(name, dir string, env, argv []string, logPath string) error {
	shellCmd := tmuxShellCmd(env, argv)
	var cmd *exec.Cmd
	if exec.Command("tmux", "has-session", "-t", tmuxSession).Run() == nil {
		cmd = exec.Command("tmux", "new-window", "-t", tmuxSession, "-n", name, "-c", dir, shellCmd)
	} else {
		cmd = exec.Command("tmux", "new-session", "-d", "-s", tmuxSession, "-n", name, "-c", dir, shellCmd)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("tmux: %s", strings.TrimSpace(string(out)))
	}
	win := tmuxSession + ":" + name
	exec.Command("tmux", "set-option", "-t", win, "remain-on-exit", "on").Run()
	exec.Command("tmux", "pipe-pane", "-t", win, "-o", "cat >> "+shQuote(logPath)).Run()
	return nil
}

func tmuxShellCmd(env, argv []string) string {
	parts := []string{"exec", "env"}
	for _, e := range env {
		parts = append(parts, shQuote(e))
	}
	for _, a := range argv {
		parts = append(parts, shQuote(a))
	}
	return strings.Join(parts, " ")
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// brewSuggest maps a missing command to its usual Homebrew formula (best-effort;
// tshare bundles nothing — it just suggests the install).
func brewSuggest(cmd string) string {
	switch filepath.Base(cmd) {
	case "node", "npm", "npx":
		return "node"
	case "python", "python3", "pip", "pip3":
		return "python"
	case "php":
		return "php"
	case "ruby", "gem", "bundle":
		return "ruby"
	case "docker":
		return "docker (Docker Desktop)"
	case "caddy":
		return "caddy"
	default:
		return filepath.Base(cmd)
	}
}

// ownRedirect makes a redirect to the server's own address a relative one. An
// app builds it from the Host it was asked by, and that is where tshare finds
// it: http://127.0.0.1:8096/web/ would send visitors to their own machine.
// Relative, it is right under /<token>/, at the root and on the LAN alike.
func ownRedirect(resp *http.Response, host, base string) {
	to, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || to.Host != host {
		return
	}
	asked := strings.TrimPrefix(resp.Request.URL.EscapedPath(), base)
	up := strings.Repeat("../", max(0, strings.Count(asked, "/")-1))
	loc := "./" + up + strings.TrimPrefix(strings.TrimPrefix(to.EscapedPath(), base), "/")
	if to.RawQuery != "" {
		loc += "?" + to.RawQuery
	}
	if to.Fragment != "" {
		loc += "#" + to.EscapedFragment()
	}
	resp.Header.Set("Location", loc)
}

// newProxy builds the reverse proxy tshare puts in front of any upstream — -s,
// `run`/`host`, and the copyparty backend. keepHost=false presents the
// upstream's own Host (dev-server host checks pass); keepHost=true forwards
// the visitor's Host. WebSockets/HMR upgrade through as usual.
func newProxy(u *url.URL, c *config, what string, keepHost bool) *httputil.ReverseProxy {
	base := strings.TrimSuffix(u.Path, "/")
	return &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = u.Scheme
			req.URL.Host = u.Host
			if !keepHost && !bySideDoor(req) {
				req.Host = u.Host
			}
			if base != "" {
				req.URL.Path = base + req.URL.Path
				if req.URL.RawPath != "" {
					req.URL.RawPath = base + req.URL.RawPath
				}
			}
			if _, ok := req.Header["User-Agent"]; !ok {
				req.Header.Set("User-Agent", "") // don't inject Go's default UA
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if !bySideDoor(resp.Request) {
				ownRedirect(resp, u.Host, base)
			}
			return nil
		},
		Transport:     proxyTransport,
		FlushInterval: 250 * time.Millisecond, // stream downloads
		BufferPool:    proxyBufPool,           // reuse 64 KiB buffers (less GC)
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) {
			if errors.Is(e, context.Canceled) {
				return // visitor went away mid-transfer: nothing to report or send
			}
			if !c.Quiet {
				log.Printf("  %s proxy error: %v", what, e)
			}
			http.Error(w, "502 "+what+" not reachable", http.StatusBadGateway)
		},
	}
}

// bufPool is an httputil.BufferPool backed by a sync.Pool of 64 KiB slices, so
// the reverse proxy reuses transfer buffers instead of allocating per request.
type bufPool struct{ p sync.Pool }

func (b *bufPool) Get() []byte  { return b.p.Get().([]byte) }
func (b *bufPool) Put(x []byte) { b.p.Put(x) }

// proxyTransport is how every proxy here reaches the server behind it. Go's
// default keeps two connections to it open between requests and makes a new
// one for every other: a page with many parts, or a few dozen visitors, ran
// the machine out of local ports, and they saw a 502. And an answer goes
// through as the server gave it, not unpacked on the way.
var proxyTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns, t.MaxIdleConnsPerHost, t.DisableCompression = 0, 256, true
	return t
}()

var proxyBufPool = &bufPool{p: sync.Pool{New: func() any { return make([]byte, 64<<10) }}}

func setupServer(c *config, s *share) error {
	u, err := url.Parse(c.Paths[0])
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("-s needs an http(s) URL, e.g. tshare -s http://localhost:8000")
	}
	s.mode = "server"
	s.srvURL = c.Paths[0]
	s.roots = []rootEnt{{Name: u.Host, Abs: c.Paths[0]}} // placeholder for shared code
	rp := newProxy(u, c, "upstream", false)
	rp.Transport = serverTransport(u)
	s.srvProxy = rp
	if c.DStart != "" || c.DStop != "" { // -d: a server these commands start and stop
		if c.demandOff() {
			return errNeverWithCommands
		}
		if c.DStart == "" || c.DStop == "" {
			return errors.New("on demand needs both: --d-start '<cmd>' to start that server and --d-stop '<cmd>' to stop it")
		}
		if c.Background && !c.daemonChild { // -b: the detached child does this
			return nil
		}
		z, err := s.onDemand(serviceNap(c, u))
		if err != nil {
			return err
		}
		s.srvProxy = z
		return nil
	}
	if keeper, _, ok := keeperOf(portOf(u)); ok && rp.Transport != proxyTransport {
		s.keptBy = keeper.ID
		if !c.Quiet {
			log.Printf("  ▷ reverse-proxying %s — share %s runs that server: this link wakes it too, and keeps it up", s.srvURL, keeper.ID)
		}
		return nil
	}
	// best-effort: warn (don't fail) if nothing is listening yet
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	if conn, derr := d.Dial("tcp", hostPort(u)); derr == nil {
		conn.Close()
	} else if !c.Quiet {
		log.Printf("  ⚠ nothing answering at %s yet — the proxy will work once your server is up", s.srvURL)
	}
	if !c.Quiet {
		log.Printf("  ▷ reverse-proxying %s", s.srvURL)
	}
	return nil
}

// setupRun launches a command that serves on a port (auto-detected unless
// --port), then reverse-proxies it over the funnel — the generic `tshare run`
// / `host` engine. Reuses the managed-server launcher and the -s proxy.
func setupRun(c *config, s *share) error {
	dir := c.RunDir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	// --s-name is an explicit label and must win over the auto-derived name
	// (host-<dirname> from `tshare host`, or run-<id>).
	name := c.Name
	if name == "" {
		name = c.RunName
	}
	if name == "" {
		name = "run-" + s.id
	}
	// In run mode --port is the UPSTREAM (node) port; tshare's own backend
	// listener must NOT reuse it, so free c.Port for auto-pick after capturing.
	wantPort := c.Port
	c.Port, c.wantPort = 0, wantPort
	// -b: the detached child re-runs this and owns the server. Launching here
	// too would double-start it (a port clash with --port) and orphan ours.
	if c.Background && !c.daemonChild {
		s.mode = "server"
		s.roots = []rootEnt{{Name: name, Abs: strings.Join(c.RunCmd, " ")}}
		return nil
	}
	launching := func() {
		if c.Quiet {
			return
		}
		how := "as a child process"
		if s.haveTmux() {
			how = "in tmux (attach: tmux attach -t " + tmuxSession + ")"
		}
		log.Printf("  ▶ launching %s %s …", strings.Join(c.RunCmd, " "), how)
	}
	if c.onDemand() {
		return setupRunOnDemand(c, s, name, dir, wantPort, launching)
	}
	launching()
	p, err := s.launchServer(srvSpec{name: name, dir: dir, argv: c.RunCmd, port: wantPort, tmux: true})
	if err != nil {
		return err
	}
	s.adopt(p)
	s.mode = "server"
	s.srvURL = fmt.Sprintf("http://127.0.0.1:%d", p.port)
	u, _ := url.Parse(s.srvURL)
	s.srvProxy = newProxy(u, c, "upstream", false)
	s.roots = []rootEnt{{Name: name, Abs: s.srvURL}}
	if !c.Quiet {
		log.Printf("  ▷ %s listening on :%d — proxied over the funnel", name, p.port)
	}
	return nil
}

// setupRunOnDemand is `tshare run` as it is unless -d never: the command is
// stopped when nobody is left, and started again when the link is opened.
// (With -d, one that has been timed isn't started until then.) Its port is
// looked for again at every start, so an app that picks its own may pick
// another.
func setupRunOnDemand(c *config, s *share, name, dir string, wantPort int, launching func()) error {
	if _, err := exec.LookPath(c.RunCmd[0]); err != nil { // asleep or not, say so now
		return fmt.Errorf("%s not found on PATH — install it (e.g. brew install %s)", c.RunCmd[0], brewSuggest(c.RunCmd[0]))
	}
	if !c.demandAsked() {
		launching() // it starts now, as it always did
	}
	label := demandName(c.RunCmd, filepath.Base(dir), false)
	if c.RunName != "" {
		label = strings.TrimPrefix(c.RunName, "host-")
	}
	z, err := s.onDemand(napSpec{
		name: label, key: "run " + dir + " " + strings.Join(c.RunCmd, " "), port: wantPort,
		launch: func(born func(*serverProc)) (*serverProc, *url.URL, error) {
			p, err := s.launchServer(srvSpec{name: name, dir: dir, argv: c.RunCmd, port: wantPort, tmux: true, born: born})
			if err != nil {
				return nil, nil, err
			}
			return p, &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", p.port)}, nil
		},
		proxy: func(u *url.URL) http.Handler { return newProxy(u, c, "upstream", false) },
	})
	if err != nil {
		return err
	}
	s.mode = "server"
	s.srvProxy = z
	s.srvURL = strings.Join(c.RunCmd, " ") // what is behind the link: its port is only known while it is up
	at := z.where()
	if wantPort > 0 {
		s.srvURL = fmt.Sprintf("http://127.0.0.1:%d", wantPort)
	} else if at != nil && !z.asked { // started with the share: where it is now
		s.srvURL = at.String()
	}
	s.roots = []rootEnt{{Name: name, Abs: s.srvURL}}
	if at != nil && !z.asked && !c.Quiet {
		log.Printf("  ▷ %s listening on :%s — proxied over the funnel", name, at.Port()) // when it stops is in the share's block
	}
	return nil
}

// funnelUnavailable spots the tailscale errors that mean "Funnel isn't enabled
// for this node", so we can transparently fall back to tailnet-only serve (#68).
func funnelUnavailable(out string) bool {
	o := strings.ToLower(out)
	for _, sig := range []string{"funnel", "not enabled", "attribute", "not allowed", "https"} {
		if strings.Contains(o, sig) {
			return true
		}
	}
	return false
}

// splitRunArgs separates share flags from the command to run. Everything after
// a literal "--" is the command; otherwise the first non-flag token and the
// rest are the command (so `tshare run --port 3000 node app.js` works too).
// Share flags may also be placed AFTER the command: a trailing run of tshare
// flags is lifted back onto the share, so `tshare run -- node app.js --tmux
// --s-name demo` behaves the same as the flags-before form.
func splitRunArgs(args []string) (flags, cmd []string) {
	for i, a := range args {
		if a == "--" {
			flags, cmd = args[:i], args[i+1:]
			break
		}
	}
	if cmd == nil {
		// no "--": walk flags, stop at the first bare token that isn't a flag value
		i := 0
		for i < len(args) {
			a := args[i]
			if !strings.HasPrefix(a, "-") {
				flags, cmd = args[:i], args[i:]
				break
			}
			i++
			// a known value-taking flag consumes the next token
			if runValueFlag(a) && i < len(args) && !strings.HasPrefix(args[i], "-") {
				i++
			}
		}
		if cmd == nil {
			flags, cmd = args, nil
		}
	}
	if tail := trailingShareFlags(cmd); len(tail) > 0 {
		flags = append(append([]string(nil), flags...), tail...)
		cmd = cmd[:len(cmd)-len(tail)]
	}
	return flags, cmd
}

// trailingShareFlags detects a trailing run of tshare flags on a run command
// (e.g. "-- node app.js --tmux --s-name demo") and returns them. Nothing is
// lifted unless the run includes a flag that is unmistakably tshare's (tmux,
// -b, --persist, …), so an app's own trailing options are left alone.
func trailingShareFlags(cmd []string) []string {
	if len(cmd) < 2 {
		return nil
	}
	i := len(cmd)
	for i > 0 {
		if !isTshareFlag(cmd[i-1]) {
			if i >= 2 && isTshareFlag(cmd[i-2]) {
				i -= 2 // a tshare value flag + its value
				continue
			}
			break
		}
		i--
	}
	cluster := cmd[i:]
	if len(cluster) == 0 || !tshareIntent(cluster) {
		return nil
	}
	return cluster
}

// tshareIntent: unlike the sets above, this is a deliberate POLICY list, not a
// mirror of the flag set — options unlikely to belong to a launched app, so a
// run containing any of them is treated as passing tshare flags after the --.
func tshareIntent(cluster []string) bool {
	for _, c := range cluster {
		if tshareIntentSet[flagName(c)] {
			return true
		}
	}
	return false
}

var tshareIntentSet = map[string]bool{
	"b": true, "bg": true, "tmux": true, "persist": true, "no-repl": true,
	"room": true, "mirotalk": true, "kuma": true, "hub": true, "dashboard": true,
	"web-ui": true, "call": true, "p2p": true, "p2pi": true, "blackhole": true,
	"i": true, "rar": true, "gamelink": true, "g": true, "quiet": true, "json": true,
	"no-config": true, "tailnet": true, "t": true, "upload": true, "u": true,
	"full": true, "ro": true, "read-only": true, "no-open": true, "no-notify": true,
	"no-qr": true, "no-copy": true, "require-identity": true, "site": true,
	"web": true, "local": true, "l": true, "watch": true, "encrypt": true,
}

func init() {
	register(cmdRun, "run")
	register(cmdHost, "host")
	register(cmdTmux, "tmux")
}

// cmdRun: launch any command that serves on a port and expose it over the funnel.
//
//	tshare run --port 3000 -- npm start
//	tshare run -- python3 -m http.server 8000
func cmdRun(args []string) {
	flags, cmd := splitRunArgs(args)
	c := defaultConfig()
	applyConfig(c, flags)
	if err := parseArgs(flags, c); err != nil {
		os.Exit(2)
	}
	if len(cmd) == 0 && len(c.Paths) > 0 { // command landed in positionals
		cmd, c.Paths = c.Paths, nil
	}
	if len(cmd) == 0 {
		log.Fatal("usage: tshare run [flags] -- <command…>\n" +
			"  e.g. tshare run --port 3000 -- npm start\n" +
			"       tshare run -- python3 -m http.server 8000   (port auto-detected)")
	}
	c.RunCmd = cmd
	if err := runShare(c); err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

// detectStack maps a project folder to a start command, best-effort, for the
// one-stop `tshare host <dir>`. Bundles nothing — if the runtime is missing,
// launchServer reports a brew-install suggestion.
func detectStack(dir string) (cmd []string, kind string) {
	has := func(f string) bool { return fileExists(filepath.Join(dir, f)) }
	switch {
	case has("package.json"):
		// honor an explicit "start" script; else fall back to a common entry
		if b, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil &&
			regexp.MustCompile(`"scripts"\s*:\s*{[^}]*"start"\s*:`).Match(b) {
			return []string{"npm", "start"}, "node (npm start)"
		}
		for _, e := range []string{"server.js", "index.js", "app.js", "main.js"} {
			if has(e) {
				return []string{"node", e}, "node (" + e + ")"
			}
		}
		return []string{"npm", "start"}, "node (npm start)"
	case has("compose.yaml") || has("compose.yml") || has("docker-compose.yml") || has("docker-compose.yaml"):
		return []string{"docker", "compose", "up"}, "docker compose"
	case has("app.py"), has("wsgi.py"), has("manage.py"):
		if has("manage.py") {
			return []string{"python3", "manage.py", "runserver", "0.0.0.0:8000"}, "django"
		}
		return []string{"python3", filepath.Base(firstExisting(dir, "app.py", "wsgi.py"))}, "python"
	case has("requirements.txt") && has("main.py"):
		return []string{"python3", "main.py"}, "python"
	case nodeEntry(dir) != "":
		e := nodeEntry(dir)
		return []string{"node", e}, "node (" + e + ")"
	case has("index.php"):
		return []string{"php", "-S", "0.0.0.0:8080", "-t", "."}, "php"
	case has("Gemfile") && has("config.ru"):
		return []string{"bundle", "exec", "rackup", "-o", "0.0.0.0"}, "ruby (rack)"
	case has("index.html"):
		return nil, "static" // handled by --site, not a launched server
	}
	return nil, ""
}

// nodeEntry finds a runnable Node server in a folder that has no package.json:
// a .js file whose source actually starts a server. The content check is the
// point — a static site is an index.html plus browser .js, and those must be
// SERVED, never executed, so only a file that listens qualifies.
func nodeEntry(dir string) string {
	des, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var names []string
	for _, de := range des {
		if !de.IsDir() && strings.HasSuffix(de.Name(), ".js") {
			names = append(names, de.Name())
		}
	}
	sort.Slice(names, func(i, j int) bool { // conventional entry points first
		ri, rj := nodeEntryRank(names[i]), nodeEntryRank(names[j])
		if ri != rj {
			return ri < rj
		}
		return names[i] < names[j]
	})
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		if len(b) > 64<<10 {
			b = b[:64<<10]
		}
		if isServerJS(b) {
			return n
		}
	}
	return ""
}

// isServerJS decides whether a .js file is a server we should RUN rather than
// a browser asset we should SERVE. createServer / Bun.serve / Deno.serve are
// unambiguous; a bare .listen( is not (browser code has socket.listen(...)),
// so that only counts alongside an import of a server module.
func isServerJS(src []byte) bool {
	if serverStrongRe.Match(src) {
		return true
	}
	return serverModRe.Match(src) && serverListenRe.Match(src)
}

var (
	serverStrongRe = regexp.MustCompile(`createServer|(?:Bun|Deno)\.serve\s*\(`)
	serverModRe    = regexp.MustCompile(`(?:require\s*\(|from\s+)['"](?:node:)?(?:http|https|http2|net|express|fastify|koa|hono)['"]`)
	serverListenRe = regexp.MustCompile(`\.listen\s*\(`)
)

func nodeEntryRank(name string) int {
	switch name {
	case "server.js":
		return 0
	case "app.js":
		return 1
	case "main.js":
		return 2
	case "index.js":
		return 3
	}
	return 4
}

func firstExisting(dir string, names ...string) string {
	for _, n := range names {
		if fileExists(filepath.Join(dir, n)) {
			return n
		}
	}
	return names[0]
}

// cmdHost: the one-stop "just host this folder" — auto-detect the stack and run
// it (static folders route to --site; everything else to the run engine).
func cmdHost(args []string) {
	// a non-flag arg that names an existing directory is the target dir
	dir := "."
	var rest []string
	for _, a := range args {
		if fi, err := os.Stat(a); !strings.HasPrefix(a, "-") && err == nil && fi.IsDir() {
			dir = a
		} else {
			rest = append(rest, a)
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	cmd, kind := detectStack(abs)
	if kind == "" {
		log.Fatalf("tshare host: couldn't detect a stack in %s\n"+
			"  (looked for package.json / a .js server / compose.yml / app.py / index.php / index.html)\n"+
			"  run it explicitly:  tshare run --dir %s -- <start command>", abs, abs)
	}
	fmt.Fprintf(os.Stderr, "  ⓘ detected %s in %s\n", kind, abs)
	c := defaultConfig()
	applyConfig(c, rest)
	if err := parseArgs(rest, c); err != nil {
		os.Exit(2)
	}
	c.Paths = nil
	if kind == "static" { // a plain site — use the existing static engine
		c.Site = true
		c.Paths = []string{abs}
	} else {
		c.RunCmd = cmd
		c.RunDir = abs
		c.RunName = "host-" + sanitizeRoomName(filepath.Base(abs))
	}
	if err := runShare(c); err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

// cmdTmux lists the managed servers running in the shared 'tshare' tmux session
// (the "backgrounded sessions in one square") and how to attach.
func cmdTmux(args []string) {
	if !haveExec("tmux") {
		fmt.Println("tmux not installed (brew install tmux). Servers run as child processes without --tmux.")
		return
	}
	out, err := exec.Command("tmux", "list-windows", "-t", tmuxSession,
		"-F", "#{window_index}: #{window_name}  [#{pane_current_command}]  #{?window_active,(active),}").CombinedOutput()
	if err != nil {
		fmt.Println("no tshare tmux session — start a server with --tmux (e.g. tshare --tmux --room, or tshare run --tmux -- npm start)")
		return
	}
	fmt.Printf("  tmux session %q — attach with:  tmux attach -t %s\n\n", tmuxSession, tmuxSession)
	fmt.Print(string(out))
}

// ---------------------------------------------------------------------------
// native Node apps: --room (MiroTalk) and --kuma (Uptime Kuma). Both are
// installed from GitHub (git clone + npm) and run NATIVELY through the shared
// managed-server engine, so they start on demand and shut down with the share
// (an instance already listening on the app's port is reused, never stopped).
// Each is exposed at the funnel ROOT (they're root-path SPAs). No Docker.

type nodeApp struct {
	key, name, repo, health string
	port                    int
	run, env                []string
	templates               [][2]string // src→dst copied post-clone (never clobbered)
	setup                   [][]string  // post-clone install steps, run in the checkout
	flag, sub               string      // how you invoke it (start flag, install subcommand)
}

var mirotalkApp = &nodeApp{
	key: "mirotalk", name: "MiroTalk", repo: "https://github.com/miroslavpejic85/mirotalk",
	health: "mirotalk", port: 7701, run: []string{"npm", "start"}, env: []string{"NODE_ENV=production"},
	templates: [][2]string{{".env.template", ".env"}, {"app/src/config.template.js", "app/src/config.js"}},
	setup:     [][]string{{"npm", "ci", "--omit=dev"}},
	flag:      "--room", sub: "room",
}

var kumaApp = &nodeApp{
	key: "kuma", name: "Uptime Kuma", repo: "https://github.com/louislam/uptime-kuma",
	health: "uptime kuma", port: 7702, run: []string{"node", "server/server.js"}, env: []string{"NODE_ENV=production"},
	// upstream's `npm run setup` = `git checkout <tag> && npm ci … && npm run download-dist`;
	// the git checkout needs a tag our shallow clone doesn't have (and just re-pins the version
	// we already cloned), so run the two real steps directly.
	setup: [][]string{{"npm", "ci", "--omit=dev", "--no-audit"}, {"npm", "run", "download-dist"}},
	flag:  "kuma", sub: "kuma",
}

// sleeps: it can be on demand (-d). A monitor can't: asleep, it watches nothing.
func (a *nodeApp) sleeps() bool { return a.key != "kuma" }

func (a *nodeApp) dir(c *config) string {
	if a.key == "mirotalk" && c != nil && c.MirotalkDir != "" {
		return c.MirotalkDir
	}
	if a.key == "kuma" && c != nil && c.KumaDir != "" {
		return c.KumaDir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = os.TempDir()
	}
	return filepath.Join(home, ".tshare", a.key)
}

func (a *nodeApp) portOf(c *config) int {
	if a.key == "mirotalk" && c.MirotalkPort > 0 {
		return c.MirotalkPort
	}
	if a.key == "kuma" && c.KumaPort > 0 {
		return c.KumaPort
	}
	return a.port
}

func (a *nodeApp) installed(c *config) bool {
	return fileExists(filepath.Join(a.dir(c), "package.json"))
}

// alive classifies :port — "app" (it), "other" (busy with something else), "" (free).
func (a *nodeApp) alive(port int) string {
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if strings.Contains(strings.ToLower(string(body)), a.health) {
		return "app"
	}
	return "other"
}

// roomKey is what the local MiroTalk checks a sealed join link with, or "" for
// one that takes the room in the link, as MiroTalk does as it comes: only a
// server.js changed for it reads the room from the token. The key is the one
// given, else the one in its .env, else — where that is the example everybody
// can read — one of this machine's own, which start hands to it.
func roomKey(c *config) string {
	dir := mirotalkApp.dir(c)
	src, err := os.ReadFile(filepath.Join(dir, "app", "src", "server.js"))
	switch {
	case err != nil: // it runs from somewhere else: go by what we were told
		return c.MirotalkJWTKey
	case !strings.Contains(string(src), "decoded.room"):
		if c.MirotalkJWTKey != "" && !c.Quiet {
			log.Printf("  ⚠ --mirotalk-jwt-key: this MiroTalk doesn't read sealed links, so the room is in the link")
		}
		return ""
	case c.MirotalkJWTKey != "":
		return c.MirotalkJWTKey
	}
	example := cmp.Or(envValue(filepath.Join(dir, ".env.template"), "JWT_KEY"), "mirotalk_jwt_secret")
	key := cmp.Or(envValue(filepath.Join(dir, ".env"), "JWT_KEY"), example)
	if key != example {
		return key
	}
	own := ownRoomKey()
	if port := mirotalkApp.portOf(c); portListening(port) && !opensRoom(port, own) { // up already, and not by us
		if !c.Quiet {
			log.Printf("  ⚠ the MiroTalk that is running signs with its example key, so anybody can make a link into it: set JWT_KEY in %s", filepath.Join(dir, ".env"))
		}
		return example
	}
	return own
}

// ownRoomKey is made once and kept, so a join link outlives a restart.
func ownRoomKey() string {
	file := filepath.Join(filepath.Dir(stateDir()), "mirotalk.key")
	if b, err := os.ReadFile(file); err == nil && len(b) >= 32 {
		return string(b)
	}
	key := randToken(43)
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		f.WriteString(key)
		f.Close()
	}
	return key
}

// opensRoom: the MiroTalk on this port takes a link sealed with key.
func opensRoom(port int, key string) bool {
	link, err := (&share{roomName: "tshare", mirotalkJWTKey: key, roomOrigin: fmt.Sprintf("http://127.0.0.1:%d", port)}).joinURL("")
	if err != nil {
		return false
	}
	cl := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(link)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return strings.HasPrefix(resp.Header.Get("Location"), "/join/params")
}

// envValue reads one value from a .env file: NAME=value, quoted or not, with
// or without a comment after it. "" if it isn't there.
func envValue(file, name string) string {
	b, _ := os.ReadFile(file)
	for _, line := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), name+"=")
		if !ok {
			continue
		}
		if v != "" && strings.ContainsRune("'\"`", rune(v[0])) {
			if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
				return v[1 : 1+end]
			}
		}
		v, _, _ = strings.Cut(v, "#")
		return strings.TrimSpace(v)
	}
	return ""
}

// preflight fails fast (before any funnel mount) if the app can't be brought up.
func (a *nodeApp) preflight(c *config) error {
	switch a.alive(a.portOf(c)) {
	case "app":
		return nil
	case "other":
		return fmt.Errorf("port %d is serving something that isn't %s — free it or change its port", a.portOf(c), a.name)
	}
	if a.installed(c) {
		return nil
	}
	return fmt.Errorf("%s isn't installed. one-time setup:  tshare %s install", a.name, a.sub)
}

// start reuses a running instance or launches the checkout natively (managed by
// the server engine → stopped with the share). Adds the proc to s.procs.
func (a *nodeApp) start(s *share) error {
	c := s.cfg
	port := a.portOf(c)
	switch a.alive(port) {
	case "app":
		if !c.Quiet {
			log.Printf("  ▷ reusing %s already running on :%d", a.name, port)
			if c.demandAsked() && a.sleeps() {
				log.Printf("  ⚠ -d: this share didn't start it, so it stays up")
			}
		}
		return nil
	case "other":
		return fmt.Errorf("port %d is busy with a non-%s service", port, a.name)
	}
	if !a.installed(c) {
		return fmt.Errorf("%s isn't installed — run: tshare %s install", a.name, a.sub)
	}
	env := append([]string{}, a.env...)
	if a.key == "kuma" {
		env = append(env, fmt.Sprintf("UPTIME_KUMA_PORT=%d", port)) // Kuma's own port var
	}
	if a.key == "mirotalk" {
		// its pages would load a script that reports their address, and so the room, to MiroTalk's maker
		env = append(env, "STATS_ENABLED=false")
		if s.mirotalkJWTKey != "" {
			env = append(env, "JWT_KEY="+s.mirotalkJWTKey)
		}
	}
	spec := srvSpec{name: a.key + "-" + s.id, dir: a.dir(c), env: env, argv: a.run, port: port, tmux: true}
	if c.onDemand() && a.sleeps() { // stopped when nobody is there, started by who opens the link (see the front door, ondemand.go)
		at := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
		z, err := s.onDemand(napSpec{
			name: a.name, key: a.key, port: port,
			launch: func(born func(*serverProc)) (*serverProc, *url.URL, error) {
				sp := spec
				sp.born = born
				p, err := s.launchServer(sp)
				return p, at, err
			},
			// the visitor's Host goes through, as it does when Tailscale mounts the app itself
			proxy: func(u *url.URL) http.Handler { return newProxy(u, c, a.name, true) },
		})
		if err != nil {
			return err
		}
		if p := z.running(); p != nil && !z.asked && !c.Quiet { // started with the share, and said as it always was
			where := "log " + p.logPath
			if p.tmuxWin != "" {
				where = "tmux attach -t " + tmuxSession
			}
			log.Printf("  ▷ %s up on :%d (native, %s)", a.name, port, where)
		}
		return nil
	}
	p, err := s.launchServer(spec)
	if err != nil {
		return err
	}
	s.adopt(p)
	if !c.Quiet {
		where := "log " + p.logPath
		if p.tmuxWin != "" {
			where = "tmux attach -t " + tmuxSession
		}
		log.Printf("  ▷ %s up on :%d (native, %s)", a.name, port, where)
	}
	return nil
}

// install clones the app from GitHub and runs its native setup (git + node/npm).
func (a *nodeApp) install(c *config) error {
	if !haveExec("git") {
		return errors.New("git is required (brew install git)")
	}
	if !haveExec("node") || !haveExec("npm") {
		return errors.New("node + npm are required for the native app — brew install node, then re-run")
	}
	dir := a.dir(c)
	if fileExists(filepath.Join(dir, "package.json")) {
		fmt.Printf("  ✓ already installed: %s (updating)\n", dir)
		if out, err := exec.Command("git", "-C", dir, "pull", "--ff-only").CombinedOutput(); err != nil {
			fmt.Printf("  ⚠ update skipped: %s\n", strings.TrimSpace(string(out)))
		}
	} else {
		fmt.Printf("  ⇣ cloning %s → %s\n", a.repo, dir)
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return err
		}
		cmd := exec.Command("git", "clone", "--depth", "1", a.repo, dir)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git clone failed: %w", err)
		}
	}
	for _, cp := range a.templates {
		src, dst := filepath.Join(dir, cp[0]), filepath.Join(dir, cp[1])
		if fileExists(dst) || !fileExists(src) {
			continue
		}
		if b, err := os.ReadFile(src); err == nil && os.WriteFile(dst, b, 0o644) == nil {
			fmt.Printf("  ✓ %s → %s\n", cp[0], cp[1])
		}
	}
	for _, step := range a.setup {
		fmt.Printf("  ⇣ %s …\n", strings.Join(step, " "))
		cmd := exec.Command(step[0], step[1:]...)
		cmd.Dir = dir
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s failed: %w", strings.Join(step, " "), err)
		}
	}
	// remember where it lives so `tshare` finds it next time.
	if err := appendConfigKeys(map[string]string{a.key + "-dir": dir}); err == nil {
		fmt.Printf("  ✓ recorded %s-dir in %s\n", a.key, configPath())
	}
	fmt.Printf("\n  ✓ %s ready — start it:  tshare %s\n", a.name, a.flag)
	return nil
}

func (a *nodeApp) status(c *config) {
	fmt.Printf("  install dir: %s (installed: %v)\n", a.dir(c), a.installed(c))
	st := a.alive(a.portOf(c))
	if st == "" {
		st = "not running"
	}
	fmt.Printf("  port %d:   %s\n", a.portOf(c), st)
}

// handleSetup handles the `tshare <app> install|status` subcommands shared by
// every managed node app. Returns false when args ask for something else.
func (a *nodeApp) handleSetup(args []string, c *config) bool {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "install", "setup":
		parseArgs(args[1:], c) // honor --<app>-dir / --<app>-port
		if err := a.install(c); err != nil {
			log.Fatalf("tshare: %v", err)
		}
	case "status":
		parseArgs(args[1:], c)
		a.status(c)
	default:
		return false
	}
	return true
}

func init() {
	register(cmdRoom, "room")
	register(cmdKuma, "kuma", "uptime-kuma")
}

func cmdKuma(args []string) {
	c := defaultConfig()
	applyConfig(c, args)
	if kumaApp.handleSetup(args, c) {
		return
	}
	if err := parseArgs(args, c); err != nil {
		os.Exit(2)
	}
	c.Kuma, c.Paths = true, nil
	if err := runShare(c); err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

// cmdRoom implements `tshare room install|status` — the one-time local setup.
func cmdRoom(args []string) {
	c := defaultConfig()
	applyConfig(c, args)
	if !mirotalkApp.handleSetup(args, c) {
		fmt.Println("usage: tshare room install | status   (start a room with: tshare --room)")
	}
}

// ---------------------------------------------------------------------------
// local MiroTalk engine (--room without --mirotalk-url)
//
// One-time setup: `tshare room install` clones github.com/miroslavpejic85/mirotalk
// into ~/.tshare/mirotalk, copies its .env / config templates and installs deps
// (npm). After that `tshare --room <name>` starts it on demand, health-checks
// it, exposes it at the funnel/serve ROOT path (MiroTalk
// is a root-path SPA — it breaks under /<token>/), and stops it again on exit.
// Signaling stays on your node; the actual call media is WebRTC peer-to-peer.
