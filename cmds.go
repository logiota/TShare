//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// subcommands

func init() {
	register(cmdLs, "ls", "list")
	register(cmdRm, "rm", "stop", "revoke")
	register(cmdSet, "set")
	register(cmdExtend, "extend", "-x")
	register(func([]string) { cmdPanic() }, "panic", "--panic")
	register(cmdInfo, "info")
	register(func([]string) { cmdDoctor() }, "doctor")
}

// nodeHooks is what the rest of tshare tells the second node's module (node.go),
// and asks of it; secondNode is nil in a build without it.
type nodeHooks struct {
	Also     func(*share) string // the share's address on the second node, "" for none
	Spec     func(*share) any    // the share as another node needs to know it
	Start    func()              // go on with it, if there is a second node
	Ended    func(id string)     // a share was stopped on purpose ("": every one)
	Stopped  func(stateRec)      // somebody stopped this one here
	Panicked func()
	Link     func(stateRec) string // where its copy is now, "" for none
	Check    func() (ok bool, line string)
}

var secondNode *nodeHooks

func cmdLs(args []string) {
	recs := loadStates()
	for i := range recs {
		if secondNode != nil {
			recs[i].Also = secondNode.Link(recs[i])
		}
	}
	for _, a := range args {
		if a == "--json" || a == "-json" {
			b, _ := json.MarshalIndent(recs, "", "  ")
			fmt.Println(string(b))
			return
		}
	}
	if len(recs) == 0 {
		fmt.Println("no shares. start one: tshare <path>")
		return
	}
	fmt.Printf("\n  %-8s %-6s %-6s %-5s %-9s %s\n", "ID", "MODE", "STATE", "DL", "EXPIRES", "URL")
	defer fmt.Println("\n  stop: tshare rm <id> · change: tshare set <id> -p pw -e 3d -n 9 · stats: tshare info <id>")
	for _, r := range recs {
		state := "live"
		if !recAlive(r) {
			state = "dead"
		} else if r.Demand != "" { // -d: asleep, waking or awake
			state = r.Demand
		}
		exp := "never"
		if !r.Expires.IsZero() {
			if time.Now().After(r.Expires) {
				exp = "expired"
			} else {
				exp = humanDur(time.Until(r.Expires))
			}
		}
		dl := strconv.FormatInt(r.Downloads, 10)
		if r.MaxDL > 0 {
			dl += "/" + strconv.FormatInt(r.MaxDL, 10)
		}
		fmt.Printf("  %-8s %-6s %-6s %-5s %-9s %s\n", r.ID, r.Mode, state, dl, exp, r.URL)
		fmt.Printf("  %-8s → %s\n", "", r.Target)
		if p := strings.SplitN(r.CopyOf, "/", 3); len(p) == 3 {
			fmt.Printf("  %-8s ⧉ a copy from %s (tshare node)\n", "", p[2])
		}
		if r.Also != "" {
			fmt.Printf("  %-8s ⧉ also at %s\n", "", r.Also)
		}
		if r.Trust != "" && r.Trust != r.URL { // --k-trust on a share: the link to show in person, while it's good
			fmt.Printf("  %-8s 🔑 trust link: %s\n", "", r.Trust)
		}
		if r.Mesh != "" { // --r-trust: the address on offer, and the code to send it
			fmt.Printf("  %-8s 📡 %s · code %s\n", "", r.Mesh, r.MeshCode)
		}
	}
}

func cmdRm(args []string) {
	all := false
	var names []string
	for _, a := range args {
		if a == "--all" || a == "-a" || a == "all" {
			all = true
		} else {
			names = append(names, a)
		}
	}
	recs := loadStates()
	var targets []stateRec
	switch {
	case all:
		targets = recs
	case len(recs) == 0:
		fmt.Println("nothing to stop")
		return
	case len(names) == 0: // nothing named: the only share there is
		var live []stateRec
		for _, r := range recs {
			if recAlive(r) {
				live = append(live, r)
			}
		}
		switch {
		case len(recs) == 1:
			targets = recs
		case len(live) == 1:
			targets = live
		default:
			log.Fatalf("tshare: %d shares — say which to stop, by id or name (or --all):\n%s", len(recs), shareLines(recs))
		}
	default:
		// Every name has to mean exactly one share before any is stopped: the
		// start of an id used to stop every share it fitted.
		seen := map[string]bool{}
		var errs []string
		for _, n := range names {
			r, err := oneShare(recs, n)
			if err != nil {
				errs = append(errs, err.Error())
			} else if !seen[r.ID] {
				seen[r.ID] = true
				targets = append(targets, r)
			}
		}
		if len(errs) > 0 {
			log.Fatalf("tshare: nothing stopped — %s", strings.Join(errs, "\n"))
		}
	}
	if len(targets) == 0 {
		fmt.Println("nothing to stop")
	}
	stopShares(targets)
	// rm all: also sweep every resume record and stale control socket, so the
	// keepalive/resume loop can't resurrect any of them 60s later.
	if all {
		if secondNode != nil {
			secondNode.Ended("")
		}
		if des, err := os.ReadDir(persistDir()); err == nil {
			for _, de := range des {
				os.Remove(filepath.Join(persistDir(), de.Name()))
			}
		}
		if des, err := os.ReadDir(ctlDir()); err == nil {
			for _, de := range des {
				os.Remove(filepath.Join(ctlDir(), de.Name()))
			}
		}
	}
}

// stopShares stops shares side by side: all are asked to stop at once and
// waited for together, so ten take as long as one, and each is looked at
// every few milliseconds (a fixed tenth of a second apiece was most of what
// `tshare rm` cost). What a share left behind is then cleared one after the
// other: Tailscale's configuration is changed by one command at a time.
func stopShares(targets []stateRec) {
	asked := make([]bool, len(targets))
	killed := make([]bool, len(targets))
	for i, r := range targets {
		if recAlive(r) { // never signal a pid the kernel reused after a reboot
			asked[i] = syscall.Kill(r.PID, syscall.SIGTERM) == nil
		}
	}
	running := func() bool {
		for i, r := range targets {
			if asked[i] && pidAlive(r.PID) {
				return true
			}
		}
		return false
	}
	// Each share has three seconds, as it had when they were stopped one after
	// another — and a little more for each one that lets go of a mount beside
	// it, since Tailscale takes those in turn.
	wait := 3 * time.Second
	for _, r := range targets {
		if !r.Local {
			wait += 300 * time.Millisecond
		}
	}
	deadline := time.Now().Add(wait)
	for delay := 2 * time.Millisecond; running() && time.Now().Before(deadline); {
		time.Sleep(delay)
		if delay < 50*time.Millisecond {
			delay *= 2
		}
	}
	for i, r := range targets {
		if asked[i] && pidAlive(r.PID) {
			syscall.Kill(r.PID, syscall.SIGKILL)
			killed[i] = true
		}
	}
	// A share that stopped when asked took its own mount down. Tailscale is
	// asked once whether each did (several shares letting go at the same
	// moment can get in each other's way there) and only a mount that is
	// still up is taken down from here: one question, where there used to be
	// a second unmount for every share.
	var mounted map[string]string
	known := false
	for i, r := range targets {
		if !r.Local && asked[i] && !killed[i] {
			mounted, known = tsMounted(&config{})
			break
		}
	}
	for i, r := range targets {
		// belt & braces: remove funnel mount + state even if process is gone;
		// reap owned managed servers (run/host/room) if the share died uncleanly.
		// A share we just SIGKILLed never ran its own cleanup, and its pid can
		// still read as alive for a moment — so `killed` decides, not a re-probe.
		dead := killed[i] || !recAlive(r)
		if dead {
			reapProcs(r.Procs, syscall.SIGTERM)
		}
		// A share that was dead already, or that had to be killed, took
		// nothing down; and where Tailscale couldn't be asked, nothing is known.
		if !r.Local {
			port := strconv.Itoa(r.HTTPSPort)
			tidied := asked[i] && !killed[i] && known
			c := &config{Tailnet: r.Tailnet, HTTPSPort: r.HTTPSPort}
			if _, up := mounted[port+"/"+r.Token]; up || !tidied {
				tsUnmount(c, r.Token)
			}
			if r.RootMount && dead {
				if !known {
					mounted, known = tsMounted(&config{})
				}
				// the guard may have the root again already: that stays
				if to, up := mounted[port+"/"]; !known || up && !isGuard(r.HTTPSPort, to) {
					tsUnmount(c, "")
				}
			}
		}
		os.Remove(stateFile(r.ID))
		os.Remove(persistFile(r.ID))
		os.Remove(filepath.Join(ctlDir(), r.ID+".sock"))
		os.Remove(sideDoorOf(r.ID))
		fmt.Printf("  ✓ stopped %s (%s)\n", r.ID, r.URL)
		if secondNode != nil {
			secondNode.Ended(r.ID)
			secondNode.Stopped(r)
		}
	}
	// The last share to go gives the root of the node back (the guard, in
	// silence.go) — unless it was killed, or Tailscale didn't let it.
	ports := map[int]bool{}
	for _, r := range targets {
		if !r.Local && !ports[r.HTTPSPort] {
			ports[r.HTTPSPort] = true
			releaseGuard(&config{Tailnet: r.Tailnet, HTTPSPort: r.HTTPSPort}, mounted, known)
		}
	}
}

// ---------------------------------------------------------------------------
// which share a command is about

// matchShares is the shares that arg names: by id, or by what they share (a
// file's name, a folder's, an app's). An id or a name in full wins; otherwise
// every share arg is the start of — of its id as written, of its name in any
// case.
func matchShares(recs []stateRec, arg string) []stateRec {
	if arg == "" {
		return nil
	}
	low := strings.ToLower(arg)
	var exact, starts []stateRec
	for _, r := range recs {
		if r.ID == arg { // an id is one share, whatever another one is called
			return []stateRec{r}
		}
	}
	for _, r := range recs {
		name := strings.ToLower(r.Title)
		switch {
		case name == low:
			exact = append(exact, r)
		case strings.HasPrefix(r.ID, arg) || strings.HasPrefix(name, low):
			starts = append(starts, r)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return starts
}

// shareLines lists shares one to a line, for "which one?".
func shareLines(recs []stateRec) string {
	var b strings.Builder
	for _, r := range recs {
		what := r.Title
		if what == "" {
			what = r.Target
		}
		if !recAlive(r) {
			what += "  (dead)"
		}
		fmt.Fprintf(&b, "  %-8s %-6s %s\n", r.ID, r.Mode, what)
	}
	return strings.TrimRight(b.String(), "\n")
}

// oneShare is the one share among recs that arg names, or what to say when it
// names none or several.
func oneShare(recs []stateRec, arg string) (stateRec, error) {
	switch m := matchShares(recs, arg); {
	case len(m) == 1:
		return m[0], nil
	case len(m) > 1:
		return stateRec{}, fmt.Errorf("%q could be any of %d shares — say more of its id or its name:\n%s", arg, len(m), shareLines(m))
	case len(recs) == 0:
		return stateRec{}, fmt.Errorf("no share is called %q: none is running (start one: tshare <path>)", arg)
	}
	return stateRec{}, fmt.Errorf("no share is called %q. There %s:\n%s", arg, plural(len(recs), "is", "are"), shareLines(recs))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// theShare is the running share a command is about, and the rest of its
// arguments. The first argument names it, by id or by what it shares; with
// one share running it needn't be named at all. rest says whether an argument
// that names no share can be the first of the rest: `tshare extend 2d`.
func theShare(args []string, rest func(string) bool) (stateRec, []string, error) {
	recs := liveShares()
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		if len(matchShares(recs, args[0])) > 0 || rest == nil || !rest(args[0]) {
			r, err := oneShare(recs, args[0])
			return r, args[1:], err
		}
	}
	switch len(recs) {
	case 1:
		return recs[0], args, nil
	case 0:
		return stateRec{}, nil, errors.New("no share is running (start one: tshare <path>)")
	}
	return stateRec{}, nil, fmt.Errorf("%d shares are running — say which, by id or name:\n%s", len(recs), shareLines(recs))
}

// reapProcs stops managed servers recorded in a share's state: kill each
// process group with sig, or kill the tmux window (which ends its process too).
func reapProcs(procs []procRec, sig syscall.Signal) {
	for _, p := range procs {
		if p.Tmux != "" {
			exec.Command("tmux", "kill-window", "-t", p.Tmux).Run()
		} else if p.Pid > 0 && pidAlive(p.Pid) {
			syscall.Kill(-p.Pid, sig)
		}
	}
}

// cmdPanic is the big red button: kill every share NOW (SIGKILL, no graceful
// drain), tear down every funnel mount, and wipe all local state — share
// records, resume/persist records and control sockets — so no token survives.
func cmdPanic() {
	if secondNode != nil {
		secondNode.Panicked() // first, or it starts again what is killed here
	}
	recs := loadStates()
	guards := map[int]*config{} // where the root may be left with a guard that is gone
	for _, r := range recs {
		if recAlive(r) {
			syscall.Kill(r.PID, syscall.SIGKILL) // no waiting — this is a panic
		}
		if r.Guard {
			guards[r.HTTPSPort] = &config{Tailnet: r.Tailnet, HTTPSPort: r.HTTPSPort}
		}
		// SIGKILL means the share's own cleanup never ran: reap owned managed
		// servers (process groups / tmux windows) and the funnel ROOT mount too.
		reapProcs(r.Procs, syscall.SIGKILL)
		if !r.Local {
			tsUnmount(&config{Tailnet: r.Tailnet, HTTPSPort: r.HTTPSPort}, r.Token)
			if r.RootMount {
				tsUnmount(&config{Tailnet: r.Tailnet, HTTPSPort: r.HTTPSPort}, "")
			}
		}
		os.Remove(stateFile(r.ID))
		os.Remove(persistFile(r.ID))
		os.Remove(filepath.Join(ctlDir(), r.ID+".sock"))
		os.Remove(sideDoorOf(r.ID))
	}
	// belt & braces: clear any orphaned records/sockets left by crashed shares.
	wipeDir := func(dir string) {
		if des, err := os.ReadDir(dir); err == nil {
			for _, de := range des {
				os.Remove(filepath.Join(dir, de.Name()))
			}
		}
	}
	wipeDir(stateDir())
	if secondNode != nil {
		secondNode.Ended("")
	}
	for _, c := range guards {
		releaseGuard(c, nil, false)
	}
	wipeDir(persistDir())
	wipeDir(ctlDir())
	fmt.Printf("  ✓ panic: killed %d share(s), unmounted funnels, wiped all tokens & state\n", len(recs))
}

// cmdExtend pushes out a running share's expiry. With no duration it DOUBLES
// the time remaining (the default); pass a duration to add that instead.
// A share with no expiry ("never") is already immortal, so it's a no-op.
func cmdExtend(args []string) {
	r, rest, err := theShare(args, func(a string) bool { d, err := parseDuration(a); return err == nil && d > 0 })
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	form := url.Values{"extend": {"double"}} // no time given: double what's left
	if len(rest) > 0 && strings.TrimSpace(rest[0]) != "" {
		form.Set("extend", rest[0])
	}
	postChanges(r, form)
}

// postChanges asks a running share, over its control socket, to change.
func postChanges(r stateRec, form url.Values) {
	client, err := ctlClient(r.ID)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	resp, err := client.Post("http://tshare/set", "application/x-www-form-urlencoded",
		strings.NewReader(form.Encode()))
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("tshare: %s", strings.TrimSpace(string(b)))
	}
	var out struct {
		Changed []string `json:"changed"`
	}
	if json.Unmarshal(b, &out) != nil || len(out.Changed) == 0 {
		fmt.Println(strings.TrimSpace(string(b)))
		return
	}
	what := r.ID // the share may not have been named: say which it was
	if r.Title != "" {
		what = r.Title + " (" + r.ID + ")"
	}
	for _, ch := range out.Changed {
		fmt.Printf("  ✓ %s: %s\n", what, ch)
	}
}

func cmdDoctor() {
	okm := func(ok bool) string {
		if ok {
			return "✓"
		}
		return "✗"
	}
	c := &config{HTTPSPort: 443}
	fmt.Println("\n  tshare doctor")

	bin, err := tsBin(c)
	fmt.Printf("  %s tailscale CLI: %s\n", okm(err == nil), orErr(bin, err))
	if err != nil {
		fmt.Println("    → install from https://tailscale.com/download")
		return
	}
	if out, err := exec.Command(bin, "version").Output(); err == nil {
		fmt.Printf("  ✓ version: %s\n", strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]))
	}

	info, err := tsStatus(c)
	fmt.Printf("  %s backend running: %s\n", okm(err == nil), orErr("yes", err))
	if info != nil {
		dns := strings.TrimSuffix(info.Self.DNSName, ".")
		fmt.Printf("  %s MagicDNS name: %s\n", okm(dns != ""), orErr(dns, nil))
		fmt.Printf("  %s HTTPS certs: %v\n", okm(len(info.CertDomains) > 0), info.CertDomains)
		if dns == "" {
			fmt.Println("    → enable MagicDNS + HTTPS: https://tailscale.com/kb/1153/enabling-https")
		}
	}

	out, ferr := exec.Command(bin, "funnel", "status").CombinedOutput()
	fmt.Printf("  %s funnel available: ", okm(ferr == nil))
	if ferr == nil {
		fmt.Println("yes")
	} else {
		fmt.Printf("no\n    %s\n    → enable the funnel attribute: https://tailscale.com/kb/1223/funnel\n",
			strings.TrimSpace(string(out)))
	}

	for _, l := range portLines() {
		fmt.Printf("  %s %s\n", okm(l.ok), l.text)
	}
	if n := len(loadBans()); n > 0 {
		fmt.Printf("  ✓ banned: %d %s (tshare ban)\n", n, plural(n, "address or range", "addresses and ranges"))
	}
	if secondNode != nil {
		if ok, line := secondNode.Check(); line != "" {
			fmt.Printf("  %s %s\n", okm(ok), line)
		}
	}

	// A funnel link is only truly public if the *.ts.net name resolves on the
	// PUBLIC internet. Funnel can report "on" (cert + attribute present) while
	// Tailscale hasn't published the DNS record — then links work on the tailnet
	// but 404/NXDOMAIN for everyone else. Check it against a public resolver.
	if info != nil {
		if dns := strings.TrimSuffix(info.Self.DNSName, "."); dns != "" {
			pub := resolvesPublicly(dns)
			fmt.Printf("  %s funnel DNS resolves publicly: %v\n", okm(pub), pub)
			if !pub {
				fmt.Printf("    ⚠ %s has no public DNS record — Funnel links work on your tailnet\n", dns)
				fmt.Println("      but NOT the public internet. Re-publish it, then re-create shares:")
				fmt.Println("        tailscale funnel reset && tailscale up")
				fmt.Println("      and confirm HTTPS + Funnel are enabled: https://tailscale.com/kb/1223/funnel")
			}
		}
	}

	yb, yerr := ytBin()
	fmt.Printf("  %s yt-dlp (optional): %s\n", okm(yerr == nil), orErr(yb, yerr))
	if yerr != nil {
		fmt.Println("    → for URL sharing: brew install yt-dlp (or pipx install yt-dlp)")
	}
	if _, err := exec.LookPath("qrencode"); err != nil {
		fmt.Println("  ✗ qrencode (optional): not found → brew install qrencode for QR codes")
	} else {
		fmt.Println("  ✓ qrencode (optional): yes")
	}
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		fmt.Println("  ✗ ffmpeg (optional): not found → brew install ffmpeg for --transcode/--hevc")
	} else {
		fmt.Println("  ✓ ffmpeg (optional): yes")
	}
	if inv := copypartyInvocation(&config{}); inv != nil {
		fmt.Printf("  ✓ copyparty (optional): %s\n", strings.Join(inv, " "))
	} else {
		fmt.Println("  ✗ copyparty (optional): not found → pip install copyparty for richer folders")
	}

	fmt.Println("\n  all good? share something: tshare <path>  ·  tshare <video-url>")
}

func orErr(ok string, err error) string {
	if err != nil {
		return err.Error()
	}
	return ok
}

// ---------------------------------------------------------------------------
// control socket: change options on a running share (tshare set / info)

func ctlDir() string {
	d := filepath.Join(filepath.Dir(stateDir()), "ctl")
	os.MkdirAll(d, 0o700)
	return d
}

func (s *share) ctlServe() {
	s.ctlPath = filepath.Join(ctlDir(), s.id+".sock")
	os.Remove(s.ctlPath)
	ln, err := net.Listen("unix", s.ctlPath)
	if err != nil {
		if !s.cfg.Quiet {
			log.Printf("warn: control socket unavailable: %v", err)
		}
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		s.stateMu.Lock()
		rec := s.stateRec(s.lastPort)
		s.stateMu.Unlock()
		resp := struct {
			stateRec
			Uptime      string `json:"uptime"`
			ViewersNow  int64  `json:"viewers_now"`
			BytesServed int64  `json:"bytes_served"`
		}{rec, time.Since(s.createdAt).Round(time.Second).String(), s.viewers.Load(), s.bytesServed.Load()}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.MarshalIndent(resp, "", "  ")
		w.Write(b)
	})
	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		changed, err := s.applyChanges(r.Form)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !s.cfg.Quiet && len(changed) > 0 {
			log.Printf("⚙ settings changed: %s", strings.Join(changed, "; "))
		}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"ok": true, "changed": changed})
		w.Write(b)
	})
	if secondNode != nil {
		mux.HandleFunc("/copy", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(secondNode.Spec(s)) })
	}
	mux.HandleFunc("/guest", ctlGuest) // does this visitor hold a link of ours? (bans.go)
	// local unix socket, but a header timeout still keeps a wedged client
	// from pinning a goroutine forever
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
}

// resolveID expands a (possibly prefix) id to a known share id.

func ctlClient(id string) (*http.Client, error) {
	sock := filepath.Join(ctlDir(), id+".sock")
	if _, err := os.Stat(sock); err != nil {
		return nil, fmt.Errorf("share %s can't be changed from here: its control socket is gone (tshare ls)", id)
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}, nil
}

func cmdSet(args []string) {
	r, rest, err := theShare(args, nil)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	form, err := parseChanges(rest, false)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	if len(form) == 0 {
		log.Fatalf("tshare: nothing to change. tshare set [share] %s", changeWords)
	}
	postChanges(r, form)
}

// changeWords is what can be changed while a share runs. It is the same
// wherever it is typed: after `tshare set`, or at the share itself.
const changeWords = "-p <password> · --no-password · -e <time|never> · -x [time] · -n <downloads>"

// parseChanges reads those words into the form a share's control socket
// takes. typed: at the share itself, where `x` and `extend` need no dash.
func parseChanges(args []string, typed bool) (url.Values, error) {
	form := url.Values{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		dashed := strings.HasPrefix(name, "-")
		name = strings.TrimLeft(name, "-")
		value := func() (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 < len(args) {
				i++
				return args[i], nil
			}
			return "", fmt.Errorf("%s needs a value", a)
		}
		var err error
		var v string
		switch {
		case dashed && (name == "p" || name == "password"):
			if v, err = value(); err == nil {
				form.Set("password", v)
			}
		case dashed && name == "no-password":
			form.Set("password", "")
		case dashed && (name == "e" || name == "expires"):
			if v, err = value(); err == nil {
				form.Set("expires", v)
			}
		case dashed && (name == "n" || name == "max"):
			if v, err = value(); err == nil {
				form.Set("max", v)
			}
		case (dashed || typed) && (name == "x" || name == "extend"):
			v = "double" // no time given: double what's left
			if hasVal {
				v = val
			} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				v = args[i]
			}
			form.Set("extend", v)
		default:
			err = fmt.Errorf("%q can't be changed while a share runs. What can: %s", a, changeWords)
		}
		if err != nil {
			return nil, err
		}
	}
	if form.Has("extend") && form.Has("expires") {
		return nil, errors.New("-e sets the time that's left and -x adds to it: give one of them")
	}
	return form, nil
}

// applyChanges makes the changes a form asks for, all of them or none:
// everything is checked before anything is changed.
func (s *share) applyChanges(form url.Values) ([]string, error) {
	var (
		expires time.Duration
		max     int64
		err     error
		changed []string
	)
	if form.Has("expires") {
		if expires, err = parseDuration(form.Get("expires")); err != nil {
			return nil, fmt.Errorf("-e: %v", err)
		}
	}
	if form.Has("max") {
		if max, err = strconv.ParseInt(form.Get("max"), 10, 64); err != nil || max < 0 {
			return nil, errors.New("-n takes a number of downloads (0: no limit)")
		}
	}
	if form.Has("extend") { // the one change that can still fail: first, so that nothing is half done
		note, err := s.doExtend(form.Get("extend"))
		if err != nil {
			return nil, err
		}
		changed = append(changed, note)
	}
	if form.Has("password") {
		pw := form.Get("password")
		s.mu.Lock()
		s.password = pw
		s.mu.Unlock()
		if pw == "" {
			changed = append(changed, "password cleared")
		} else {
			changed = append(changed, "password updated")
		}
	}
	if form.Has("expires") {
		s.mu.Lock()
		if expires == 0 {
			s.expiresAt = time.Time{}
			changed = append(changed, "never expires")
		} else {
			s.expiresAt = time.Now().Add(expires)
			changed = append(changed, "expires "+s.expiresAt.Format("Jan 2 15:04"))
		}
		s.mu.Unlock()
	}
	if form.Has("max") {
		s.maxDL.Store(max)
		if max == 0 {
			changed = append(changed, "no download limit")
		} else {
			changed = append(changed, fmt.Sprintf("stops after %d downloads", max))
		}
	}
	s.updateState() // after releasing s.mu (lock order: stateMu → mu)
	if len(changed) > 0 {
		s.rePersist() // a new deadline must survive the next restart too
	}
	return changed, nil
}

func cmdInfo(args []string) {
	r, _, err := theShare(args, nil)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	client, err := ctlClient(r.ID)
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	resp, err := client.Get("http://tshare/info")
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	fmt.Println(strings.TrimSpace(string(b)))
}

// ---------------------------------------------------------------------------
// interactive: change options on a running foreground share by typing them

func (s *share) repl() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch line {
		case "":
			continue
		case "stop", "quit", "exit", "q":
			s.trigger("typed stop")
			return
		case "help", "?":
			fmt.Fprintln(os.Stderr, "  "+changeWords+" · info · stop")
		case "info":
			fmt.Fprintf(os.Stderr, "  ↳ %d downloads · %d uploads · %d viewing · expires %s\n",
				s.dl.Load(), s.upCount.Load(), s.viewers.Load(), s.expiresLabel())
		default:
			s.applyOptionLine(line)
		}
	}
}

// replExtend handles the live `-x [dur]` control: double the remaining time,
// or add an explicit duration.

// abuseHTML returns the small-font notice for share pages, or "" when neither
// --abuse-contact nor --legal is set. Two opt-in flavours:
//
//	--abuse-contact  →  "Report abuse / request takedown: <contact>"
//	--legal          →  a minimal copyright + DMCA-§512 removal line
//
// Note: US law mandates NO specific banner for a self-hosted personal share;
// --legal is the closest honest "bare minimum" (a visible infringement/removal
// path), not a legal guarantee. Kept deliberately unobtrusive.
func (s *share) abuseHTML() template.HTML {
	contact := strings.TrimSpace(s.cfg.AbuseContact)
	if contact == "" && !s.cfg.Legal {
		return ""
	}
	if s.cfg.Legal {
		who := "the operator of this link"
		if contact != "" {
			who = contactLink(contact)
		}
		return template.HTML(`<div class="abuse">© Shared content remains the property of its ` +
			`respective owners. Report infringement or request removal: ` + who + `</div>`)
	}
	return template.HTML(`<div class="abuse">Report abuse / request takedown: ` + contactLink(contact) + `</div>`)
}

// contactLink renders an abuse/takedown contact as a mailto:/https: link, or
// plain escaped text if it's neither. Shared by the opt-in abuse line and the
// always-on ⚑ report button.
func contactLink(c string) string {
	e := template.HTMLEscapeString(c)
	switch {
	case strings.Contains(c, "@") && !strings.Contains(c, " "):
		return `<a href="mailto:` + e + `">` + e + `</a>`
	case strings.HasPrefix(c, "http://") || strings.HasPrefix(c, "https://"):
		return `<a href="` + e + `" rel="nofollow noreferrer">` + e + `</a>`
	default:
		return e
	}
}

func (s *share) expiresLabel() string {
	t := s.getExpires()
	if t.IsZero() {
		return "never"
	}
	return humanDur(time.Until(t))
}

// applyOptionLine parses a line of flags and applies them to the live share.
func (s *share) applyOptionLine(line string) {
	form, err := parseChanges(shellSplit(line), true)
	if err == nil && len(form) == 0 {
		err = errors.New("nothing to change")
	}
	var changed []string
	if err == nil {
		changed, err = s.applyChanges(form)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "  ? %v (try: help)\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "  ⚙ %s\n", strings.Join(changed, "; "))
}
