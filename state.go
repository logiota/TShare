//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// state files (~/.tshare/shares/<id>.json)

func (s *share) stateRec(port int) stateRec {
	target := s.describe()
	var procs []procRec
	for _, p := range s.procs {
		procs = append(procs, procRec{Pid: p.pid(), Tmux: p.tmuxWin})
	}
	gameJoin, gameHost := s.gameLinks()
	mesh, meshCode := s.getMesh()
	demand, startup, serverPort := s.demandLocked()
	target += demandNote(demand)
	return stateRec{
		ID: s.id, PID: os.Getpid(), Token: s.token, Mode: s.mode, Title: s.title(),
		URL: s.prettyURL(), Target: target, Tailnet: s.cfg.Tailnet, Local: s.cfg.Local,
		HTTPSPort: s.cfg.HTTPSPort, Port: port, Password: s.getPassword() != "",
		MaxDL: s.maxDL.Load(), Downloads: s.dl.Load(), Uploads: s.upCount.Load(),
		Created: s.createdAt, Expires: s.getExpires(),
		Procs: procs, RootMount: s.mtRootMounted, Guard: s.guard != nil, FellBack: s.fellBack, CopyOf: s.cfg.copyOf, Also: s.also,
		LAN:      s.lanLink(),
		GameJoin: gameJoin, GameHost: gameHost,
		Locked: s.cfg.locked(), Trust: s.trust(), Mesh: mesh, MeshCode: meshCode,
		Demand: demand, StartMS: startup.Milliseconds(), ServerPort: serverPort,
	}
}

// setMesh records the Reticulum address and code a share is offering to swap
// (--r-trust), so `tshare ls` and the terminal UI can show them.
func (s *share) setMesh(lxma, code string) {
	s.mu.Lock()
	s.mesh = [2]string{lxma, code}
	s.mu.Unlock()
	s.updateState()
}

func (s *share) getMesh() (lxma, code string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mesh[0], s.mesh[1]
}

// trust is the link that enrolls a passkey for this share, "" once it's used up.
func (s *share) trust() string {
	if s.trustLink == nil {
		return ""
	}
	return s.trustLink()
}

func (s *share) saveState(port int) error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.lastPort = port
	if s.id == "" || s.stateGone { // a share with no id has no record (only tests build one)
		return nil
	}
	err := writeJSON(stateFile(s.id), s.stateRec(port))
	s.lastStateWrite = time.Now()
	s.stateDirty = false
	return err
}

// dropState removes the share's record for good. Whatever is still winding
// down — a server that was starting, a download that just ended — can't write
// it back: a record that reappeared after its share was gone made `tshare ls`
// show a share that wasn't there.
func (s *share) dropState() {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.stateGone = true
	if s.id != "" {
		os.Remove(stateFile(s.id))
	}
}

// updateState keeps the on-disk state fresh for `ls`/`info` but throttles the
// actual write to at most once/second; the rest is coalesced and flushed by the
// periodic flusher / on shutdown. This keeps disk I/O off the download hot path.
func (s *share) updateState() {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.stateDirty = true
	if time.Since(s.lastStateWrite) >= time.Second {
		s.flushStateLocked()
	}
}

// flushStateLocked writes the state file; caller must hold stateMu.
func (s *share) flushStateLocked() {
	if !s.stateDirty || s.id == "" || s.stateGone {
		return
	}
	writeJSON(stateFile(s.id), s.stateRec(s.lastPort))
	s.lastStateWrite = time.Now()
	s.stateDirty = false
}

// rootInUse returns the id of a live share holding the funnel/serve ROOT path
// (a --root site, a room, Kuma), or "". Only one share can own "/".
func rootInUse() string {
	for _, r := range loadStates() {
		if r.RootMount && recAlive(r) {
			return r.ID
		}
	}
	return ""
}

func nameInUse(mount string) bool {
	des, err := os.ReadDir(stateDir())
	if err != nil {
		return false
	}
	for _, de := range des {
		var rec stateRec
		b, err := os.ReadFile(filepath.Join(stateDir(), de.Name()))
		if err != nil || json.Unmarshal(b, &rec) != nil {
			continue
		}
		if rec.Token == mount && recAlive(rec) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// background mode

func daemonize(s *share) error {
	if os.Getenv(daemonEnv) != "" {
		return errors.New("internal: a background child tried to background itself again (daemon markers lost) — refusing")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// re-exec with daemon markers (child sees --bg too, but daemonChild
	// short-circuits re-daemonizing, so flags and defaults stay identical)
	args := append([]string{}, os.Args[1:]...)
	var extra []string
	if s.tmpRoot != "" {
		// stdin/yt input was already produced by THIS parent — the child can't
		// re-read stdin or re-download, so hand it the materialized path and
		// strip the input-producing flags so the child just serves the file.
		args = stripYtFlags(args)
		for i, a := range args {
			if a == s.srcArg {
				args[i] = s.tmpRoot
				break
			}
		}
		if s.mode == "file" {
			extra = append(extra, "--filename", s.roots[0].Name)
		}
		if s.tmpFile != "" {
			extra = append(extra, "--__tmp", s.tmpFile)
		}
		if s.tmpDir != "" {
			extra = append(extra, "--__tmpdir", s.tmpDir)
		}
	}
	if s.cfg.encKeyHex != "" { // hand the inbox key to the child so it stays stable
		extra = append(extra, "--__enckey", s.cfg.encKeyHex)
	}
	if s.gameSid != "" { // hand the game session id to the child so its join link matches what we advertise
		extra = append(extra, "--__gamesid", s.gameSid)
	}
	extra = append(extra, "--__daemon")
	if !hasArg(args, "--__id") { // a resumed share already carries its id
		extra = append(extra, "--__id", s.id)
	}
	args = insertArgs(args, extra...)

	logDir := filepath.Join(filepath.Dir(stateDir()), "logs")
	os.MkdirAll(logDir, 0o700)
	lf, err := os.OpenFile(filepath.Join(logDir, s.id+".log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()

	// A crashed predecessor with this id may have left its state file behind;
	// drop it so it can't be mistaken for the new child's.
	os.Remove(stateFile(s.id))

	logStart := int64(0) // the log is appended per id: remember where this launch begins
	if fi, err := lf.Stat(); err == nil {
		logStart = fi.Size()
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), daemonEnv+"=1")
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	// Reap the child if it dies while we wait. An exited child nobody has
	// waited for is a zombie, and a zombie still answers kill(pid, 0) — so a
	// share that failed at once looked alive, and we sat out the whole deadline
	// and then said "timed out" instead of showing its error.
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()

	// Wait for the child to publish its state. Bounded generously (60s) because
	// a share that launches a server first (run/host/--room/--kuma) only writes
	// state once that server is up; a child that dies is detected immediately
	// below, so a healthy-but-slow start is never reported as a failure.
	// Looked for often at first: a file share is up in a few milliseconds, and
	// a fixed tenth of a second made every background share cost that much.
	sf := stateFile(s.id)
	delay, deadline := 2*time.Millisecond, time.Now().Add(60*time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
		case <-time.After(delay):
		}
		if delay < 100*time.Millisecond {
			delay *= 2
		}
		b, err := os.ReadFile(sf)
		var rec stateRec
		// only state published by THIS child means it's up — a leftover file
		// from an earlier run of the same id must not read as success
		if err != nil || json.Unmarshal(b, &rec) != nil || rec.PID != pid || rec.URL == "" {
			select {
			case <-exited:
				lb, _ := os.ReadFile(filepath.Join(logDir, s.id+".log"))
				if int64(len(lb)) >= logStart {
					lb = lb[logStart:] // only what THIS launch wrote
				}
				return fmt.Errorf("background share failed to start:\n%s", strings.TrimSpace(string(lb)))
			default:
			}
			continue
		}
		if s.cfg.Quiet {
			switch {
			case rec.GameJoin != "": // game share: the JOIN link is the artifact you pipe/send
				fmt.Println(rec.GameJoin)
			case rec.Mode == "trust" && rec.Trust != "":
				fmt.Println(rec.Trust)
			default:
				fmt.Println(rec.URL)
			}
		} else if s.cfg.JSON {
			fmt.Println(string(b)) // state JSON includes game_join/game_host for -g shares
		} else {
			if rec.Mode == "trust" { // --k-trust on its own: nothing is shared
				fmt.Printf("\n  ✓ trust link open in the background  (id %s, pid %d)\n", rec.ID, pid)
				fmt.Printf("  link     %s\n", rec.Trust)
				fmt.Printf("           ↑ show this in person: whoever opens it makes a passkey, and that device is trusted from then on\n")
				if l, err := parseTrustLimit(s.cfg.KTrust); err == nil {
					fmt.Printf("  good for %s\n", l)
				}
				fmt.Printf("  close it tshare rm %s\n\n", rec.ID)
				linkExtras(s.cfg, rec.Trust)
				return nil
			}
			fmt.Printf("\n  ✓ sharing in background  (id %s, pid %d)\n", rec.ID, pid)
			fmt.Printf("  link     %s\n", rec.URL)
			if rec.Also != "" {
				fmt.Printf("  also     %s   (a copy on the peer)\n", rec.Also)
			}
			if rec.GameJoin != "" {
				fmt.Printf("  🎮 join  %s   ← send THIS to the other player\n", rec.GameJoin)
				fmt.Printf("  🎮 host  %s\n", rec.GameHost)
			}
			if rec.Trust != "" {
				fmt.Printf("  trust    %s   ← show this in person: it makes a device trusted\n", rec.Trust)
			}
			if s.cfg.RTrust != "" { // the mesh offer opens a moment after the share does
				for i := 0; i < 50 && rec.Mesh == ""; i++ {
					time.Sleep(100 * time.Millisecond)
					if b, err := os.ReadFile(sf); err == nil {
						json.Unmarshal(b, &rec)
					}
				}
				if rec.Mesh != "" {
					fmt.Printf("  mesh     %s\n", rec.Mesh)
					fmt.Printf("  code     %s   ← whoever sends this to that address is trusted, and gets the link\n", rec.MeshCode)
				} else {
					fmt.Printf("  mesh     --r-trust isn't open yet: see the log\n")
				}
			}
			if !rec.Expires.IsZero() {
				fmt.Printf("  expires  %s (use -e never to keep)\n", rec.Expires.Format("Jan 2 15:04"))
			}
			fmt.Printf("  log      %s\n", filepath.Join(logDir, s.id+".log"))
			fmt.Printf("  stop     tshare rm %s\n\n", rec.ID)
		}
		if rec.GameJoin != "" {
			linkExtras(s.cfg, rec.GameJoin) // clipboard/QR get the join link, matching foreground -g
			// mirror foreground auto-open: the daemon child never opens a browser, so the parent does
			if s.cfg.NoOpen {
				fmt.Fprintf(os.Stderr, "  🎮 open this on the host machine: %s\n", rec.GameHost)
			} else {
				fmt.Fprintf(os.Stderr, "  🎮 host page opened — send the join link (already on your clipboard)\n")
				openBrowser(rec.GameHost)
			}
		} else if rec.Trust != "" {
			linkExtras(s.cfg, rec.Trust)
		} else {
			linkExtras(s.cfg, rec.URL)
		}
		return nil
	}
	return errors.New("timed out waiting for background share (check tshare ls / logs)")
}

// ---------------------------------------------------------------------------
// #84 persist & resume across reboot

type persistRec struct {
	ID      string    `json:"id"`
	Args    []string  `json:"args"`
	Cwd     string    `json:"cwd"`
	Created time.Time `json:"created"`
	Token   string    `json:"token,omitempty"`   // the secret path — replayed so links survive the restart
	Expires time.Time `json:"expires,omitempty"` // absolute deadline — replayed so a restart doesn't extend it
	Port    int       `json:"port,omitempty"`    // backend port — replayed when free, so LAN links stay identical too
}

// rePersist refreshes a live share's resume record (new expiry, new password
// state) so a restart restores what the share is NOW, not what it was at start.
func (s *share) rePersist() {
	if !s.cfg.Persist {
		return
	}
	if err := savePersist(s); err != nil && !s.cfg.Quiet {
		log.Printf("warn: could not refresh resume record: %v", err)
	}
}

func savePersist(s *share) error {
	if s.tmpRoot != "" || s.grow != nil {
		return errors.New("can't persist a stdin/stream/downloaded share")
	}
	cwd, _ := os.Getwd()
	// strip daemon-internal flags; keep --persist so a resumed share re-persists.
	// --__gamesid is stripped here and re-appended below so exactly one (the live
	// session id) survives — resume then reuses it, keeping distributed join links valid.
	var args []string
	argv := os.Args[1:]
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if tshareInternalFlag(a) { // --__daemon/--__id/--__token/… are per-run, never persisted
			if runValueFlag(a) && !strings.Contains(a, "=") {
				i++ // skip its value too
			}
			continue
		}
		args = append(args, a)
	}
	if s.gameSid != "" { // pin the session id so `tshare resume` doesn't re-mint one and orphan links already shared
		args = append(args, "--__gamesid", s.gameSid)
	}
	s.stateMu.Lock()
	port := s.lastPort
	s.stateMu.Unlock()
	rec := persistRec{ID: s.id, Args: args, Cwd: cwd, Created: time.Now(),
		Token: s.token, Expires: s.getExpires(), Port: port}
	return writeJSON(persistFile(s.id), rec)
}

func init() { register(cmdResume, "resume") }

func cmdResume(args []string) {
	for _, rs := range residents {
		rs.start()
	}
	des, err := os.ReadDir(persistDir())
	if err != nil || len(des) == 0 {
		fmt.Println("no persisted shares to resume")
		return
	}
	live := map[string]bool{}
	for _, r := range loadStates() {
		if recAlive(r) { // boot-aware: a pre-reboot record is dead, pid or not
			live[r.ID] = true
		}
	}
	// read every record first, so we know whether to wait for tailscale at all
	var recs []persistRec
	for _, de := range des {
		if !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		var rec persistRec
		b, err := os.ReadFile(filepath.Join(persistDir(), de.Name()))
		if err != nil || json.Unmarshal(b, &rec) != nil {
			continue
		}
		if live[rec.ID] {
			continue // already running
		}
		// a share whose deadline passed while we were off should stay gone
		if !rec.Expires.IsZero() && time.Now().After(rec.Expires) {
			os.Remove(persistFile(rec.ID))
			fmt.Printf("  ⌛ %s expired while offline — record dropped\n", rec.ID)
			continue
		}
		// a live share may already hold this record's name/token (e.g. it was
		// resumed earlier under a different id) — don't start a duplicate.
		if name := persistName(rec.Args); name != "" && nameInUse(name) {
			continue
		}
		// A share killed uncleanly (crash, SIGKILL) leaves its managed servers
		// orphaned — still holding the very ports the resumed share needs.
		if b, err := os.ReadFile(stateFile(rec.ID)); err == nil {
			var old stateRec
			if json.Unmarshal(b, &old) == nil && !recAlive(old) {
				reapProcs(old.Procs, syscall.SIGTERM)
				os.Remove(stateFile(rec.ID))
			}
		}
		recs = append(recs, rec)
	}
	if len(recs) == 0 {
		fmt.Println("resumed 0 share(s)")
		return
	}
	// At login (launchd) we can easily beat tailscaled to the punch, and a
	// funnel/serve share started too early dies with "tailscale not ready".
	for _, rec := range recs {
		if !hasArg(rec.Args, "-l") && !hasArg(rec.Args, "--local") {
			waitTailscale(2 * time.Minute)
			break
		}
	}

	// Public shares first: a tailnet-only one keeps off their port (ownPort), so
	// they have the port they had whichever is recorded first.
	tailnet := func(r persistRec) bool { return hasArg(r.Args, "-t") || hasArg(r.Args, "--tailnet") }
	sort.SliceStable(recs, func(i, j int) bool { return !tailnet(recs[i]) && tailnet(recs[j]) })

	exe, _ := os.Executable()
	n := 0
	for _, rec := range recs {
		ra := append([]string{}, rec.Args...)
		var extra []string
		if !hasArg(ra, "-b") && !hasArg(ra, "--bg") {
			extra = append(extra, "-b") // resume detached
		}
		if !hasArg(ra, "--__id") {
			extra = append(extra, "--__id", rec.ID) // reuse the persist id so resume is idempotent
		}
		// replay the share's identity: same secret path, same deadline — the
		// whole point of --persist is that the link you handed out still works.
		if rec.Token != "" && !hasArg(ra, "--__token") {
			extra = append(extra, "--__token", rec.Token)
		}
		if !rec.Expires.IsZero() && !hasArg(ra, "--__expires") {
			extra = append(extra, "--__expires", rec.Expires.Format(time.RFC3339))
		}
		// Reuse the same backend port, so a --local link (which carries the
		// port) also comes back unchanged. --__bindport rather than --port,
		// because in run/host mode --port means the UPSTREAM server's port.
		if rec.Port > 0 && !hasArg(ra, "--__bindport") {
			extra = append(extra, "--__bindport", strconv.Itoa(rec.Port))
		}
		ra = insertArgs(ra, extra...)
		cmd := exec.Command(exe, ra...)
		cmd.Dir = rec.Cwd
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf("  ✗ %s: %v\n", rec.ID, err)
			continue
		}
		n++
	}
	fmt.Printf("resumed %d share(s)\n", n)
}

// waitTailscale blocks until tailscaled is up with a MagicDNS name, or limit
// passes. Resuming at boot/login otherwise races the daemon and loses.
func waitTailscale(limit time.Duration) {
	c := defaultConfig()
	ready := func() bool {
		ts, err := tsStatus(c)
		return err == nil && ts.Self.DNSName != ""
	}
	if ready() {
		return
	}
	fmt.Printf("  … waiting for tailscale (up to %s)\n", limit)
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		if ready() {
			fmt.Println("  ✓ tailscale ready")
			return
		}
	}
	fmt.Println("  ⚠ tailscale still not ready — resuming anyway")
}

// persistName extracts the --s-name value (or --name, as it used to be) from a
// persisted record's args, if any, so resume can detect that the name is
// already served by a live share.
func persistName(args []string) string {
	for i, a := range args {
		flag := strings.TrimLeft(a, "-")
		if flag == a {
			continue
		}
		name, val, eq := strings.Cut(flag, "=")
		if name != "s-name" && name != "name" {
			continue
		}
		if eq {
			return val
		}
		if i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// residents: what tshare keeps running besides the shares
//
// An optional module may need a process of its own in the background: the one
// that talks to peers (peer.go), the one that keeps iPhone apps signed
// (iphone.go). They all live the same way. The module's own commands start it,
// `tshare resume` does at login (so the one login agent is enough for all of
// them), a lock sees to it that there is only one, and it ends by itself when
// nothing is left to do.

type resident struct {
	Name   string                        // its command: `tshare <Name> run` is the process
	Wanted func() bool                   // there is something for it to do
	Check  func() (ok bool, line string) // a line for tshare doctor, "" for nothing to say
}

var residents []*resident

// path is in its own folder, ~/.tshare/<Name>.
func (rs *resident) path(parts ...string) string {
	return filepath.Join(append([]string{filepath.Dir(stateDir()), rs.Name}, parts...)...)
}

// start sees to it that the process runs, if there is anything for it to do.
func (rs *resident) start() {
	if !rs.Wanted() || rs.running() {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir := filepath.Join(filepath.Dir(stateDir()), "logs")
	os.MkdirAll(dir, 0o700)
	file := filepath.Join(dir, rs.Name+".log")
	if fi, err := os.Stat(file); err == nil && fi.Size() > 1<<20 {
		os.Rename(file, file+".old")
	}
	out, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer out.Close()
	cmd := exec.Command(exe, rs.Name, "run")
	cmd.Dir, cmd.Stdout, cmd.Stderr = rs.path(), out, out
	cmd.Env = withoutEnv(withoutEnv(os.Environ(), daemonEnv), "TSHARE_PASSWORD") // whoever starts it: it is nobody's child
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// running reports whether the process is there.
func (rs *resident) running() bool {
	f := rs.lock()
	if f != nil {
		f.Close()
	}
	return f == nil
}

// lock is held by the one process; nil while another has it.
func (rs *resident) lock() *os.File {
	os.MkdirAll(rs.path(), 0o700)
	f, err := os.OpenFile(rs.path("lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil
	}
	return f
}

// begin is what the process does first: nil when there is one already, or else
// the lock, with its pid in it.
func (rs *resident) begin() *os.File {
	f := rs.lock()
	if f == nil {
		return nil
	}
	f.Truncate(0)
	f.WriteAt([]byte(strconv.Itoa(os.Getpid())), 0)
	log.SetFlags(log.LstdFlags)
	log.Printf("%s: started, pid %d", rs.Name, os.Getpid())
	return f
}

// follow goes on as the new tshare when it was updated since me was read.
func (rs *resident) follow(me string) {
	now := programMark()
	if now == me || now == "" {
		return
	}
	if time.Sleep(time.Second); programMark() != now { // still being written
		return
	}
	if exe, err := os.Executable(); err == nil {
		log.Printf("%s: tshare was updated, starting the new one", rs.Name)
		syscall.Exec(exe, os.Args, os.Environ())
	}
}

func programMark() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	fi, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	return fmt.Sprint(fi.Size(), fi.ModTime().UnixNano())
}

// atLogin: after a restart something has to start this again.
func (rs *resident) atLogin() {
	switch {
	case loginAgent != nil && loginAgent.Installed():
	case runtime.GOOS != "darwin" || loginAgent == nil:
		fmt.Println("  ⚠ to go on after a restart, run `tshare resume` at login (systemd --user, .profile, …)")
	default:
		if err := loginAgent.Install(); err != nil {
			fmt.Printf("  ⚠ to go on after a restart it needs the login agent, and installing that failed: %v\n", err)
			return
		}
		fmt.Println("  ✓ installed the login agent, so this goes on after a restart (undo: tshare agent uninstall)")
	}
}
