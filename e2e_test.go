//go:build unix && e2e

package main

// End-to-end tests: the real tshare binary, started the way a person starts
// it, checked over real HTTP. Run with `make check` or
//
//	go test -tags e2e -run 'E2E|BuildMatrix' .
//
// Nothing here touches the machine it runs on:
//   - every test gets its own HOME, so tshare's state, shares and login agent
//     are the test's own — `tshare ls` can't see yours, `rm` can't stop them;
//   - fake tailscale, launchctl, pbcopy, open, osascript and yt-dlp come first
//     on PATH, so Funnel mounts, the login agent, the clipboard, the browser
//     and downloads are all exercised without the real ones being called.
//
// The fakes are this test binary itself, re-run with TSHARE_FAKE set. The
// tshare under test is built with the race detector where that's available,
// and every test fails if any tshare process it started reported a data race
// or a panic.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	e2eBin  string // the tshare under test
	e2eSelf string // this test binary, which doubles as every fake tool
)

func init() {
	// This test binary doubles as the fake tools: run as one, be that and exit.
	if role := os.Getenv("TSHARE_FAKE"); role != "" {
		os.Exit(fakeTool(role, os.Args[1:]))
	}
	testSetup = append(testSetup, buildE2EBinary) // main_test.go's TestMain runs it
}

// buildE2EBinary builds the tshare these tests drive, with the race detector
// when there's a C toolchain for it.
func buildE2EBinary() (teardown func()) {
	dir, err := os.MkdirTemp("", "tshare-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	e2eBin = filepath.Join(dir, "tshare")
	e2eSelf, _ = os.Executable()
	if out, err := exec.Command("go", "build", "-race", "-o", e2eBin, ".").CombinedOutput(); err != nil {
		// no C toolchain → no race detector; the tests still run
		if out, err = exec.Command("go", "build", "-o", e2eBin, ".").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "building tshare: %v\n%s", err, out)
			os.Exit(1)
		}
	}
	return func() { os.RemoveAll(dir) }
}

// ---------------------------------------------------------------------------
// the fake tools

var fakeTools = []string{"tailscale", "launchctl", "pbcopy", "open", "xdg-open", "osascript", "notify-send", "yt-dlp", "webapp", "npm"}

// fakeRoles are the fake tools of one module's tests, in a file of their own.
// A file adds to them where it declares its variables: init is too late.
var fakeRoles = map[string]func(dir string, args []string) int{}

const fakeHost = "node.fake.ts.net"

func fakeTool(role string, args []string) int {
	dir := os.Getenv("FAKE_DIR")
	note := func(file string) {
		f, _ := os.OpenFile(filepath.Join(dir, file), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		fmt.Fprintln(f, strings.Join(args, " "))
		f.Close()
	}
	switch role {
	case "tailscale":
		return fakeTailscale(dir, args)
	case "launchctl", "osascript", "notify-send":
		note(role)
	case "open", "xdg-open":
		note("opened")
	case "pbcopy":
		b, _ := io.ReadAll(os.Stdin)
		os.WriteFile(filepath.Join(dir, "clipboard"), b, 0o600)
	case "yt-dlp":
		return fakeYtDlp(args)
	case "webapp":
		if d, err := time.ParseDuration(os.Getenv("FAKE_APP_SLOW")); err == nil { // takes its time to start
			time.Sleep(d)
		}
		addr := "127.0.0.1:0"
		if p := os.Getenv("PORT"); p != "" {
			addr = "127.0.0.1:" + p
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello from webapp %s", r.URL.Path)
		}))
	case "npm": // npm start, in a MiroTalk
		return fakeMirotalk()
	case "copyparty": // a folder backend: tshare gives it -p <port> and the folder
		port := ""
		for i, a := range args {
			if a == "-p" && i+1 < len(args) {
				port = args[i+1]
			}
		}
		// who was started, and when: "<pid> <unix nanoseconds>" a line
		if f, err := os.OpenFile(filepath.Join(dir, "cp-started"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintf(f, "%d %d\n", os.Getpid(), time.Now().UnixNano())
			f.Close()
		}
		if d, err := time.ParseDuration(os.Getenv("FAKE_CP_SLOW")); err == nil { // slow to come up, as the real one is
			time.Sleep(d)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "copyparty lists %s", r.URL.Path)
		}))
	default:
		if do := fakeRoles[role]; do != nil {
			return do(dir, args)
		}
		return 127
	}
	return 0
}

// fakeTailscale keeps its mounts in a file: one "verb port path target" line
// each, which is also what the tests read to see what tshare asked for.
func fakeTailscale(dir string, args []string) int {
	file := filepath.Join(dir, "mounts")
	var mounts [][]string
	before, err := os.ReadFile(file)
	if err == nil {
		b := before
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if f := strings.Fields(l); len(f) == 4 {
				mounts = append(mounts, f)
			}
		}
	}
	fakeHost := fakeHost
	if h := os.Getenv("FAKE_TS_HOST"); h != "" { // another machine
		fakeHost = h
	}
	switch {
	case len(args) >= 1 && args[0] == "status":
		fmt.Printf(`{"BackendState":"Running","Self":{"DNSName":"%s.","TailscaleIPs":["127.0.0.1"]}}`+"\n", fakeHost)
		return 0
	case len(args) >= 2 && (args[0] == "serve" || args[0] == "funnel") && args[1] == "status":
		type handler struct{ Proxy string }
		web := map[string]map[string]map[string]handler{}
		funnel := map[string]bool{}
		for _, m := range mounts {
			hp := fakeHost + ":" + m[1]
			if web[hp] == nil {
				web[hp] = map[string]map[string]handler{"Handlers": {}}
			}
			web[hp]["Handlers"][m[2]] = handler{m[3]}
			funnel[hp] = funnel[hp] || m[0] == "funnel"
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"Web": web, "AllowFunnel": funnel})
		return 0
	case len(args) < 2 || (args[0] != "funnel" && args[0] != "serve"):
		return 2
	}
	if d, err := time.ParseDuration(os.Getenv("FAKE_TS_SLOW")); err == nil { // a mount takes its time, as the real one does
		time.Sleep(d)
	}
	if os.Getenv("FAKE_TS_DOWN") != "" {
		fmt.Fprintln(os.Stderr, "failed to connect to local Tailscale service; is Tailscale running?")
		return 1
	}
	if os.Getenv("FAKE_TS_NO_OFF") != "" && args[len(args)-1] == "off" { // mounts, but can't take one down
		fmt.Fprintln(os.Stderr, "another client is changing the serve config; please try again")
		return 1
	}
	refused := false
	defer func() { // when each mount or unmount was over: "<verb> <unix nanoseconds> <on|off>" a line
		if refused {
			return
		}
		if f, err := os.OpenFile(filepath.Join(dir, "mount-times"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			what := "on"
			if args[len(args)-1] == "off" {
				what = "off"
			}
			fmt.Fprintf(f, "%s %d %s\n", args[0], time.Now().UnixNano(), what)
			f.Close()
		}
	}()
	if args[0] == "funnel" && os.Getenv("FAKE_TS_NO_FUNNEL") != "" {
		fmt.Fprintln(os.Stderr, "Funnel is not enabled on your tailnet. To enable, visit the admin console.")
		return 1
	}
	port, path, target, off := "443", "/", "", false
	for _, a := range args[1:] {
		switch {
		case a == "--bg":
		case strings.HasPrefix(a, "--https="):
			port = strings.TrimPrefix(a, "--https=")
		case strings.HasPrefix(a, "--set-path="):
			path = strings.TrimPrefix(a, "--set-path=")
		case a == "off":
			off = true
		default:
			target = a
		}
	}
	var kept []string
	for _, m := range mounts {
		if m[1] == port && !off { // Funnel is on or off for the whole port
			m[0] = args[0]
		}
		if m[1] != port || m[2] != path {
			kept = append(kept, strings.Join(m, " "))
		}
	}
	if !off {
		kept = append(kept, strings.Join([]string{args[0], port, path, target}, " "))
	}
	// Somebody else changed it since it was read: the real one refuses then.
	lock, err := os.OpenFile(filepath.Join(dir, "mounts.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return 1
	}
	defer lock.Close()
	syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
	if now, _ := os.ReadFile(file); !bytes.Equal(now, before) {
		refused = true
		fmt.Fprintln(os.Stderr, "Another client is changing the serve config; please try again.")
		return 1
	}
	os.WriteFile(file+".new", []byte(strings.Join(kept, "\n")+"\n"), 0o600)
	os.Rename(file+".new", file) // whoever reads it meanwhile sees the one or the other
	return 0
}

// fakeYtDlp names a file when asked (--print filename) and "downloads" it with
// progress lines when not. A URL containing "fail" fails at the download.
func fakeYtDlp(args []string) int {
	var out, link string
	printing, audio := false, false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-o":
			out = args[i+1]
		case "--print":
			printing = true
		case "-x":
			audio = true
		case "--":
			link = args[i+1]
		}
	}
	dir := filepath.Dir(out)
	if printing {
		fmt.Println(filepath.Join(dir, "Fake Video [abc123].webm"))
		return 0
	}
	if strings.Contains(link, "fail") {
		fmt.Println("ERROR: [fake] this video is unavailable")
		return 1
	}
	for pct := 0; pct <= 100; pct += 25 {
		fmt.Printf("[download] %5.1f%% of 1.00MiB at 1.00MiB/s ETA 00:01\n", float64(pct))
		time.Sleep(200 * time.Millisecond)
	}
	ext := ".mp4"
	if audio {
		ext = ".m4a"
	}
	os.WriteFile(filepath.Join(dir, "Fake Video [abc123]"+ext), []byte("fake media bytes"), 0o644)
	return 0
}

// ---------------------------------------------------------------------------
// the harness

type env struct {
	t     *testing.T
	home  string // the test's own HOME: tshare's state lives under it
	fakes string // fake tools (first on PATH) and what they recorded
	work  string // files to share
	vars  []string
	mu    sync.Mutex
	procs []*proc
}

func newEnv(t *testing.T) *env {
	t.Helper()
	// A short root: tshare's control socket lives under HOME, and a unix
	// socket's path is limited to about 100 bytes — the default temp dir on
	// macOS uses half of that before the test has named anything.
	root, err := os.MkdirTemp("/tmp", "tse2e-")
	if err != nil {
		root = t.TempDir()
	} else {
		t.Cleanup(func() { os.RemoveAll(root) })
	}
	if real, err := filepath.EvalSymlinks(root); err == nil {
		root = real
	}
	e := &env{t: t, home: filepath.Join(root, "home"), fakes: filepath.Join(root, "fakes"), work: filepath.Join(root, "work")}
	for _, d := range []string{e.home, e.fakes, e.work} {
		os.MkdirAll(d, 0o755)
	}
	tools := fakeTools[:len(fakeTools):len(fakeTools)]
	for tool := range fakeRoles {
		tools = append(tools, tool)
	}
	for _, tool := range tools {
		script := fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=%s exec '%s' \"$@\"\n", tool, e2eSelf)
		os.WriteFile(filepath.Join(e.fakes, tool), []byte(script), 0o755)
	}
	e.vars = []string{
		"HOME=" + e.home, "PATH=" + e.fakes + ":" + os.Getenv("PATH"),
		"TAILSCALE=" + filepath.Join(e.fakes, "tailscale"), "FAKE_DIR=" + e.fakes,
		"TMPDIR=" + root, "TERM=xterm-256color", "LANG=en_US.UTF-8", "NO_COLOR=1",
		"TSHARE_RNS_SHARED=127.0.0.1:1", "TSHARE_RNS_NO_DEFAULTS=1",
		"GORACE=atexit_sleep_ms=100", // a second by default, at the end of every single tshare
		// Syncthing is looked for under these: keep them inside the test's home
		"STCONFDIR=", "STHOMEDIR=", "XDG_STATE_HOME=" + filepath.Join(e.home, ".local", "state"),
		"XDG_CONFIG_HOME=" + filepath.Join(e.home, ".config"),
	}
	t.Cleanup(func() {
		e.run("panic") // stop every share this test left running (its own HOME only)
		e.mu.Lock()
		for _, p := range e.procs {
			p.kill()
		}
		e.mu.Unlock()
		e.checkLogs()
	})
	return e
}

// checkLogs fails the test if any tshare it started reported a data race or
// crashed: background shares log to files, foreground ones were captured.
func (e *env) checkLogs() {
	logs, _ := filepath.Glob(filepath.Join(e.home, ".tshare", "logs", "*.log"))
	texts := map[string]string{}
	for _, l := range logs {
		if b, err := os.ReadFile(l); err == nil && !strings.HasPrefix(filepath.Base(l), "srv-") {
			texts[filepath.Base(l)] = string(b)
		}
	}
	e.mu.Lock()
	for i, p := range e.procs {
		texts[fmt.Sprintf("process %d (%s)", i, p.name)] = p.output()
	}
	e.mu.Unlock()
	for name, text := range texts {
		for _, bad := range []string{"DATA RACE", "panic: ", "fatal error: "} {
			if i := strings.Index(text, bad); i >= 0 {
				e.t.Errorf("%s reported %q:\n%s", name, bad, text[i:min(len(text), i+1500)])
			}
		}
	}
}

func (e *env) file(name, content string) string {
	e.t.Helper()
	p := filepath.Join(e.work, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return p
}

// run runs tshare to completion.
func (e *env) run(args ...string) (stdout, stderr string, code int) {
	return e.runEnv(nil, args...)
}

func (e *env) runEnv(extra []string, args ...string) (stdout, stderr string, code int) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e2eBin, args...)
	cmd.Env, cmd.Dir = append(append([]string{}, e.vars...), extra...), e.work
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	return out.String(), errb.String(), code
}

// ok runs tshare and fails the test unless it exits 0.
func (e *env) ok(args ...string) string {
	e.t.Helper()
	out, errs, code := e.run(args...)
	if code != 0 {
		e.t.Fatalf("tshare %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errs)
	}
	return out
}

// launchArgs puts the background-launch flags where tshare reads them: after
// the subcommand when there is one.
func launchArgs(args []string) []string {
	flags := []string{"-b", "--json", "--no-qr", "--no-copy", "--no-notify", "--no-open"}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && !strings.ContainsAny(args[0], "/.:") {
		return append(append([]string{args[0]}, flags...), args[1:]...)
	}
	return append(flags, args...)
}

// share starts a background share and returns the state it published.
func (e *env) share(args ...string) stateRec {
	e.t.Helper()
	rec, errs, code := e.tryShare(nil, args...)
	if code != 0 {
		e.t.Fatalf("tshare %s: exit %d\n%s", strings.Join(args, " "), code, errs)
	}
	return rec
}

func (e *env) tryShare(extra []string, args ...string) (stateRec, string, int) {
	out, errs, code := e.runEnv(extra, launchArgs(args)...)
	var rec stateRec
	if i := strings.IndexByte(out, '{'); i >= 0 && code == 0 {
		if err := json.Unmarshal([]byte(out[i:]), &rec); err != nil {
			e.t.Fatalf("share printed unreadable state: %v\n%s", err, out)
		}
	}
	return rec, out + errs, code
}

func (e *env) state(id string) (stateRec, bool) {
	var rec stateRec
	b, err := os.ReadFile(filepath.Join(e.home, ".tshare", "shares", id+".json"))
	return rec, err == nil && json.Unmarshal(b, &rec) == nil
}

func (e *env) recorded(file string) string {
	b, _ := os.ReadFile(filepath.Join(e.fakes, file))
	return string(b)
}

func (e *env) shareLog(id string) string {
	b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "logs", id+".log"))
	return string(b)
}

var e2eClient = &http.Client{Timeout: 20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// fetch makes one request; hdr is pairs, with "user:pass" under "@basic" for Basic auth.
func fetch(method, link, body string, hdr ...string) (code int, text string, h http.Header) {
	req, err := http.NewRequest(method, link, strings.NewReader(body))
	if err != nil {
		return -1, err.Error(), nil
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "@basic" {
			req.SetBasicAuth("", hdr[i+1])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	resp, err := e2eClient.Do(req)
	if err != nil {
		return -1, err.Error(), nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func httpGet(link string, hdr ...string) (int, string) {
	code, text, _ := fetch("GET", link, "", hdr...)
	return code, text
}

// status joins a response code and its body (or a header) for one comparison.
func status(code int, text string) string { return fmt.Sprintf("%d %s", code, text) }

func expect(t *testing.T, what string, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func eventually(t *testing.T, what string, limit time.Duration, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out after %s waiting for: %s", limit, what)
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

// proc is a tshare left running in the foreground (gui, mcp, tui, a share).
type proc struct {
	name  string
	cmd   *exec.Cmd
	stdin io.WriteCloser
	mu    sync.Mutex
	buf   bytes.Buffer
	done  chan struct{}
}

func (p *proc) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.Write(b)
}

func (p *proc) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buf.String()
}

func (p *proc) kill() {
	select {
	case <-p.done:
	default:
		p.cmd.Process.Signal(syscall.SIGINT)
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			p.cmd.Process.Kill()
			<-p.done
		}
	}
}

// start leaves tshare running, with everything it prints captured.
func (e *env) start(args ...string) *proc {
	e.t.Helper()
	return e.startBin(e2eBin, args...)
}

func (e *env) startBin(bin string, args ...string) *proc {
	e.t.Helper()
	p := &proc{name: strings.Join(args, " "), cmd: exec.Command(bin, args...), done: make(chan struct{})}
	p.cmd.Env, p.cmd.Dir = e.vars, e.work
	p.cmd.Stdout, p.cmd.Stderr = p, p
	p.stdin, _ = p.cmd.StdinPipe()
	if err := p.cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	go func() { p.cmd.Wait(); close(p.done) }()
	e.mu.Lock()
	e.procs = append(e.procs, p)
	e.mu.Unlock()
	return p
}

// waitFor waits until the process has printed marker, and returns what
// follows it on that line.
func (p *proc) waitFor(t *testing.T, marker string) string {
	t.Helper()
	var rest string
	eventually(t, fmt.Sprintf("%q in the output of tshare %s", marker, p.name), 30*time.Second, func() bool {
		out := p.output()
		i := strings.Index(out, marker)
		if i < 0 {
			return false
		}
		rest = out[i+len(marker):]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[:nl]
			return true
		}
		return false
	})
	return strings.TrimSpace(rest)
}

// ---------------------------------------------------------------------------
// shares

func TestE2EFileShare(t *testing.T) {
	e := newEnv(t)
	r := e.share("-l", e.file("hello.txt", "hello"))
	code, body := httpGet(r.URL)
	expect(t, "file share", status(code, body), "200 hello")
	if !strings.Contains(e.ok("ls", "--json"), r.ID) {
		t.Error("ls --json should list the share")
	}
	if r.ID[0] == '-' {
		t.Errorf("share id %q starts with a dash", r.ID)
	}

	e.ok("set", r.ID, "-p", "pw") // change a running share
	code, _ = httpGet(r.URL)
	expect(t, "after set -p, no password", code, 401)
	for name, hdr := range map[string][]string{
		"Basic": {"@basic", "pw"}, "Bearer": {"Authorization", "Bearer pw"}, "X-Api-Key": {"X-Api-Key", "pw"}} {
		code, _ = httpGet(r.URL, hdr...)
		expect(t, "password as "+name, code, 200)
	}
	code, _ = httpGet(r.URL, "Authorization", "Bearer wrong")
	expect(t, "wrong password", code, 401)

	var info map[string]any
	if err := json.Unmarshal([]byte(e.ok("info", r.ID)), &info); err != nil || info["id"] != r.ID {
		t.Errorf("info should print the share as JSON: %v", err)
	}
	e.ok("rm", r.ID)
	if code, _ = httpGet(r.URL); code != -1 {
		t.Errorf("after rm the link should be dead, got %d", code)
	}
	if _, ok := e.state(r.ID); ok {
		t.Error("rm should remove the share's record")
	}
	if _, _, code := e.run("-b", "-l", filepath.Join(e.work, "nope.txt")); code != 1 {
		t.Errorf("sharing a missing file: exit %d, want 1", code)
	}
	if _, _, code := e.run("--no-such-flag"); code != 2 {
		t.Errorf("a bad flag: exit %d, want 2", code)
	}
}

func TestE2EFolderAndInbox(t *testing.T) {
	e := newEnv(t)
	e.file("dir/a.txt", "in dir")
	e.file("dir/sub/b.txt", "nested")
	e.file("dir/.secret", "hidden")
	e.file("outside.txt", "outside")
	os.Symlink(filepath.Join(e.work, "outside.txt"), filepath.Join(e.work, "dir", "escape.txt"))
	r := e.share("-l", "--no-copyparty", filepath.Join(e.work, "dir"))
	base := strings.TrimSuffix(r.URL, "/")
	_, listing := httpGet(r.URL)
	if !strings.Contains(listing, "a.txt") || strings.Contains(listing, ".secret") {
		t.Errorf("listing should show a.txt and hide dotfiles")
	}
	code, body := httpGet(base + "/sub/b.txt")
	expect(t, "nested file", status(code, body), "200 nested")
	for name, c := range map[string]struct {
		path string
		code int // -1: no answer
	}{
		"dotfile": {"/.secret", -1}, "symlink out of the folder": {"/escape.txt", 404}, "a file that isn't there": {"/c.txt", 404},
		"traversal": {"/%2e%2e/outside.txt", -1}, "deep traversal": {"/sub/%2e%2e/%2e%2e/outside.txt", -1}} {
		code, body := httpGet(base + c.path) // (with no answer, body is Go's error, which names the address)
		if code != c.code || code > 0 && (strings.Contains(body, "outside") || strings.Contains(body, "hidden")) {
			t.Errorf("%s: got %d %q, want %d", name, code, body, c.code)
		}
	}
	// no secret path, no service
	host := r.URL[:strings.Index(r.URL[8:], "/")+8]
	code, _ = httpGet(host + "/a.txt")
	expect(t, "a direct hit without the secret path gets no answer", code, -1)

	// an inbox: what arrives is visible to its owner, and only to them
	inbox := filepath.Join(e.work, "inbox")
	in := e.share("-l", "-u", "--no-copyparty", "--min-free", "0", inbox)
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	for _, name := range []string{"notes.txt", ".envrc"} {
		fw, _ := mw.CreateFormFile("f", name)
		fw.Write([]byte("uploaded " + name))
	}
	mw.Close()
	code, body, _ = fetch("POST", strings.TrimSuffix(in.URL, "/")+"/__upload", form.String(), "Content-Type", mw.FormDataContentType())
	expect(t, "upload", code, 200)
	if b, _ := os.ReadFile(filepath.Join(inbox, "notes.txt")); string(b) != "uploaded notes.txt" {
		t.Errorf("the upload didn't land: %q (%s)", b, body)
	}
	if _, err := os.Stat(filepath.Join(inbox, ".envrc")); err == nil {
		t.Error("an upload planted a hidden file")
	}
	if fi, err := os.Stat(filepath.Join(inbox, "envrc")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("a dotfile upload should land visible and private (0600): %v", err)
	}
}

func TestE2EWebsite(t *testing.T) {
	e := newEnv(t)
	e.file("site/index.html", "<!doctype html>INDEX")
	e.file("site/about.html", "<!doctype html>ABOUT")
	e.file("site/docs/index.html", "<!doctype html>DOCS")
	e.file("site/style.css", "body{}")
	e.file("site/app.js", strings.Repeat("console.log('tshare');\n", 300))
	site := filepath.Join(e.work, "site")
	nav := []string{"Accept", "text/html", "Sec-Fetch-Mode", "navigate"}

	r := e.share("-l", "--site", site)
	base := strings.TrimSuffix(r.URL, "/")
	_, body := httpGet(r.URL)
	expect(t, "index", body, "<!doctype html>INDEX")
	_, body = httpGet(base + "/about")
	expect(t, "clean URL", body, "<!doctype html>ABOUT")
	code, _, h := fetch("GET", base+"/docs", "")
	expect(t, "folder without its slash", status(code, h.Get("Location")), "301 docs/")
	code, body = httpGet(base+"/app/settings", nav...)
	expect(t, "single-page-app route in a browser", status(code, body), "200 <!doctype html>INDEX")
	code, _ = httpGet(base + "/app/settings")
	expect(t, "the same route from a script", code, 404)
	code, _, h = fetch("GET", base+"/app.js", "", "Accept-Encoding", "gzip")
	expect(t, "gzip", status(code, h.Get("Content-Encoding")), "200 gzip")
	host := r.URL[:strings.Index(r.URL[8:], "/")+8]
	code, _ = httpGet(host + "/style.css")
	expect(t, "an /absolute path on a normal share", code, -1)

	root := e.share("-l", "--root", site) // --root: the site at the top, absolute paths work
	code, body = httpGet(strings.TrimSuffix(root.URL, "/") + "/style.css")
	expect(t, "--root absolute path", status(code, body), "200 body{}")
	if _, out, code := e.tryShare(nil, "-l", "--root", e.file("plain.txt", "x")); code == 0 || !strings.Contains(out, "--root is for websites") {
		t.Errorf("--root on a plain file should be refused: %s", out)
	}
	// tshare host: one command, detects a static site
	hosted := e.share("host", "-l", site)
	_, body = httpGet(hosted.URL)
	expect(t, "tshare host on a static folder", body, "<!doctype html>INDEX")
}

// With a fake tailscale on PATH the real mount/unmount path runs: what tshare
// asks Tailscale for, how a proxied request is trusted, and what cleanup does.
func TestE2ETailscaleMounts(t *testing.T) {
	e := newEnv(t)
	f := e.file("hello.txt", "hello")
	mounts := func() string { return strings.TrimSpace(e.recorded("mounts")) }

	r := e.share("--no-lan", f)
	expect(t, "public link", r.URL, "https://"+fakeHost+"/"+r.Token+"/hello.txt")
	expect(t, "funnel mount", e.shareMounts(), fmt.Sprintf("funnel 443 /%s http://127.0.0.1:%d", r.Token, r.Port))
	// tailscaled strips the secret path and connects over loopback
	code, body := httpGet(fmt.Sprintf("http://127.0.0.1:%d/hello.txt", r.Port))
	expect(t, "a request as tailscaled delivers it", status(code, body), "200 hello")
	e.ok("rm", r.ID)
	expect(t, "mount after rm", mounts(), "")

	tn := e.share("--no-lan", "-t", f)
	if !strings.HasPrefix(mounts(), "serve 443 /"+tn.Token) || !tn.Tailnet {
		t.Errorf("-t should use tailscale serve: %q", mounts())
	}
	e.ok("rm", tn.ID)

	// Funnel not enabled on the tailnet → falls back to tailnet-only, and says so
	fb, out, code := e.tryShare([]string{"FAKE_TS_NO_FUNNEL=1"}, "--no-lan", f)
	if code != 0 || !fb.Tailnet || !strings.HasPrefix(mounts(), "serve ") {
		t.Errorf("no Funnel should fall back to serve: exit %d tailnet=%v mounts=%q\n%s", code, fb.Tailnet, mounts(), out)
	}
	e.ok("rm", fb.ID)

	// Public and tailnet-only on one port would undo each other: Funnel is on
	// or off for the whole port. Whichever comes second takes another.
	pub := e.share("--no-lan", f)
	e.guardLine()
	tn = e.share("--no-lan", "-t", f)
	if log := e.shareLog(tn.ID); tn.HTTPSPort != 8443 || !strings.HasPrefix(tn.URL, "https://"+fakeHost+":8443/") || !strings.Contains(log, "it is on port 8443") {
		t.Errorf("a tailnet-only share beside a public one: %s\n%s", tn.URL, log)
	}
	if m := mounts(); !strings.Contains(m, "funnel 443 /"+pub.Token+" ") || !strings.Contains(m, "serve 8443 /"+tn.Token+" ") {
		t.Errorf("the public link must stay public, the other not: %q", m)
	}
	if _, out, code := e.tryShare(nil, "--no-lan", "--https-port", "8443", f); code == 0 || !strings.Contains(out, "put those on the internet") {
		t.Errorf("Funnel on a port with tailnet-only links should be refused: exit %d\n%s", code, out)
	}
	e.ok("rm", pub.ID, tn.ID)
	expect(t, "mounts after both", mounts(), "")
	tn = e.share("--no-lan", "-t", f)
	pub = e.share("--no-lan", f)
	if m := mounts(); tn.HTTPSPort != 443 || pub.HTTPSPort != 8443 || !strings.Contains(m, "serve 443 /"+tn.Token+" ") || !strings.Contains(m, "funnel 8443 /"+pub.Token+" ") {
		t.Errorf("a public share beside a tailnet-only one must not publish that: %q", m)
	}
	e.ok("rm", pub.ID, tn.ID)
	fb, _, _ = e.tryShare([]string{"FAKE_TS_NO_FUNNEL=1"}, "--no-lan", f)
	fb2, _, _ := e.tryShare([]string{"FAKE_TS_NO_FUNNEL=1"}, "--no-lan", f)
	if fb.HTTPSPort != 443 || fb2.HTTPSPort != 443 {
		t.Errorf("without Funnel there is nothing to keep apart: ports %d and %d", fb.HTTPSPort, fb2.HTTPSPort)
	}
	e.ok("rm", fb.ID, fb2.ID)

	// one share holds the root; a second is refused instead of replacing it
	e.file("site/index.html", "<!doctype html>ROOT")
	root := e.share("--root", filepath.Join(e.work, "site"))
	expect(t, "root link", root.URL, "https://"+fakeHost+"/")
	if !strings.Contains(mounts(), "funnel 443 / http://127.0.0.1:") {
		t.Errorf("--root should mount at /: %q", mounts())
	}
	if _, out, code := e.tryShare(nil, "--root", filepath.Join(e.work, "site")); code == 0 || !strings.Contains(out, "already served by share "+root.ID) {
		t.Errorf("a second --root share should be refused: exit %d\n%s", code, out)
	}
	e.ok("rm", root.ID)
	expect(t, "mounts after the root share stops", mounts(), "")

	// a share killed hard leaves its mount; cleanup removes it, and only it
	dead := e.share("--no-lan", f)
	syscall.Kill(dead.PID, syscall.SIGKILL)
	eventually(t, "the killed share to die", 5*time.Second, func() bool { return !alive(dead.PID) })
	live := e.share("--no-lan", f)
	e.guardLine() // (no mount is on its way when the file is changed by hand)
	os.WriteFile(filepath.Join(e.fakes, "mounts"), []byte(mounts()+"\nserve 443 /my-dashboard http://127.0.0.1:1\n"), 0o600)
	preview := e.ok("cleanup", "-n")
	if !strings.Contains(preview, "/"+dead.Token) || !strings.Contains(preview, "nothing changed") || !strings.Contains(mounts(), dead.Token) {
		t.Errorf("cleanup -n should list the dead mount and change nothing:\n%s", preview)
	}
	done := e.ok("cleanup")
	m := mounts()
	if strings.Contains(m, dead.Token) || !strings.Contains(m, live.Token) || !strings.Contains(m, "/my-dashboard") {
		t.Errorf("cleanup should remove only the dead tshare mount; left:\n%s\n%s", m, done)
	}
	if !strings.Contains(done, "left alone") || !strings.Contains(done, "my-dashboard") {
		t.Errorf("a dead mount that isn't tshare's should be reported, not removed:\n%s", done)
	}
	if _, ok := e.state(dead.ID); ok {
		t.Error("cleanup should remove the dead share's record")
	}
	code, _ = httpGet(fmt.Sprintf("http://127.0.0.1:%d/hello.txt", live.Port))
	expect(t, "the live share after cleanup", code, 200)
}

func TestE2ERunAnApp(t *testing.T) {
	e := newEnv(t)
	r := e.share("run", "-l", "--", "webapp")
	code, body := httpGet(strings.TrimSuffix(r.URL, "/") + "/x/y")
	expect(t, "an app behind the link", status(code, body), "200 hello from webapp /x/y")
	rec, _ := e.state(r.ID)
	if len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) {
		t.Fatalf("the app tshare started should be recorded and running: %+v", rec.Procs)
	}
	e.ok("rm", r.ID)
	eventually(t, "the app to stop with its share", 10*time.Second, func() bool { return !alive(rec.Procs[0].Pid) })

	// an app that dies at startup: said at once, with its own words
	start := time.Now()
	_, out, code := e.tryShare(nil, "run", "-l", "--", "sh", "-c", "echo boom: bad config >&2; exit 3")
	if code == 0 || !strings.Contains(out, "boom: bad config") || time.Since(start) > 20*time.Second {
		t.Errorf("a crashing app: exit %d after %s\n%s", code, time.Since(start).Round(time.Second), out)
	}
	// flags after the command belong to the command
	_, split := splitRunArgs([]string{"--", "webapp", "--port", "1"})
	expect(t, "args after the command", strings.Join(split, " "), "webapp --port 1")
}

func TestE2EPersistSurvivesARestart(t *testing.T) {
	e := newEnv(t)
	record := func(id string) bool {
		_, err := os.Stat(filepath.Join(e.home, ".tshare", "persist", id+".json"))
		return err == nil
	}
	r := e.share("-l", "--persist", e.file("keep.txt", "keep me"))
	if !record(r.ID) {
		t.Fatal("--persist should write a resume record")
	}
	if runtime.GOOS == "darwin" { // the first --persist share installs the login agent itself
		loaded := func() bool { return strings.Contains(e.recorded("launchctl"), "bootstrap") }
		for end := time.Now().Add(5 * time.Second); !loaded() && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		} // -b doesn't wait for that
		plist, err := os.ReadFile(filepath.Join(e.home, "Library", "LaunchAgents", "com.tshare.agent.plist"))
		if err != nil || !strings.Contains(string(plist), "<string>resume</string>") || !strings.Contains(e.recorded("launchctl"), "bootstrap") {
			t.Errorf("--persist should install and load the login agent: %v\nlaunchctl: %s", err, e.recorded("launchctl"))
		}
	}
	// a shutdown sends SIGTERM: the share goes, its record stays
	syscall.Kill(r.PID, syscall.SIGTERM)
	eventually(t, "the share to exit", 10*time.Second, func() bool { return !alive(r.PID) })
	if !record(r.ID) {
		t.Fatal("SIGTERM (what a shutdown sends) must keep the resume record")
	}
	if code, _ := httpGet(r.URL); code != -1 {
		t.Fatalf("the share should be down, got %d", code)
	}
	// login: the agent runs `tshare resume`
	e.ok("resume")
	back, ok := e.state(r.ID)
	if !ok || back.URL != r.URL {
		t.Fatalf("resume should bring the share back on the same link: %q, was %q", back.URL, r.URL)
	}
	code, body := httpGet(r.URL)
	expect(t, "the resumed share", status(code, body), "200 keep me")
	if out := e.ok("resume"); !strings.Contains(out, "resumed 0") {
		t.Errorf("resume twice should start nothing new: %s", out)
	}
	// stopping on purpose forgets it
	syscall.Kill(back.PID, syscall.SIGINT)
	eventually(t, "the share to exit", 10*time.Second, func() bool { return !alive(back.PID) })
	if record(r.ID) {
		t.Error("a share stopped on purpose (SIGINT) should not come back")
	}
}

func TestE2EVideoDownloads(t *testing.T) {
	e := newEnv(t)
	// the link is live before the download finishes; visitors wait, then get the file
	r := e.share("-l", "https://video.test/watch?v=1")
	if !strings.Contains(r.URL, "Fake%20Video") {
		t.Errorf("the link should carry the video's name: %s", r.URL)
	}
	var seen []int
	eventually(t, "the download to finish", 20*time.Second, func() bool {
		code, _ := httpGet(r.URL)
		if len(seen) == 0 || seen[len(seen)-1] != code {
			seen = append(seen, code)
		}
		return code == 200
	})
	for _, code := range seen {
		if code != 503 && code != 200 {
			t.Errorf("a visitor saw %d while the download ran (only 503 then 200 are right): %v", code, seen)
		}
	}
	_, body := httpGet(r.URL)
	expect(t, "the downloaded file", body, "fake media bytes")
	if rec, _ := e.state(r.ID); !strings.HasSuffix(rec.Target, ".mp4 (16 B)") {
		t.Errorf("the record should describe the finished file: %q", rec.Target)
	}

	a := e.share("-l", "-a", "https://video.test/watch?v=2") // audio only
	eventually(t, "the audio download", 20*time.Second, func() bool { code, _ := httpGet(a.URL); return code == 200 })
	if rec, _ := e.state(a.ID); !strings.Contains(rec.Title, ".m4a") {
		t.Errorf("-a should end with an .m4a: %q", rec.Title)
	}

	// a download that fails: visitors get a 502, and the owner is told why
	bad := e.share("-l", "https://video.test/fail")
	eventually(t, "the failed download to show", 20*time.Second, func() bool { code, _ := httpGet(bad.URL); return code == 502 })
	if log := e.shareLog(bad.ID); !strings.Contains(log, "download failed") || !strings.Contains(log, "this video is unavailable") {
		t.Errorf("the owner should be told why the download failed:\n%s", log)
	}
}

func TestE2EOllama(t *testing.T) {
	e := newEnv(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/version":
			io.WriteString(w, `{"version":"fake"}`)
		case "GET /api/tags":
			io.WriteString(w, `{"models":[{"name":"small:latest"},{"name":"private:latest"}]}`)
		case "POST /api/chat":
			io.WriteString(w, `{"message":{"content":"pong"},"done":true,"prompt_eval_count":4,"eval_count":5}`+"\n")
		default:
			io.WriteString(w, `{"status":"this must never be reached"}`)
		}
	}))
	defer upstream.Close()
	r := e.share("ollama", "-l", "-p", "key", "--ollama-url", upstream.URL, "--ollama-models", "small", "--ollama-max-tokens", "8")
	base := strings.TrimSuffix(r.URL, "/")
	key := []string{"Authorization", "Bearer key"}

	code, _ := httpGet(base + "/api/version")
	expect(t, "no key", code, 401)
	code, body := httpGet(base+"/api/version", key...)
	expect(t, "with the password as the key", status(code, body), `200 {"version":"fake"}`)
	_, body = httpGet(base+"/api/tags", key...)
	if !strings.Contains(body, "small:latest") || strings.Contains(body, "private") {
		t.Errorf("only shared models should be listed: %s", body)
	}
	code, body, _ = fetch("POST", base+"/api/pull", `{"model":"x"}`, key...)
	if code != 403 || strings.Contains(body, "never be reached") {
		t.Errorf("pull must be refused: %d %s", code, body)
	}
	code, _, _ = fetch("POST", base+"/api/chat", `{"model":"private"}`, key...)
	expect(t, "a model that isn't shared", code, 403)
	code, page := httpGet(base+"/", "@basic", "key", "Accept", "text/html", "Sec-Fetch-Mode", "navigate")
	if code != 200 || !strings.Contains(page, "<title>Chat</title>") {
		t.Errorf("a browser should get the chat page: %d", code)
	}
	code, body, _ = fetch("POST", base+"/api/chat", `{"model":"small"}`, key...)
	if code != 200 || !strings.Contains(body, "pong") {
		t.Fatalf("chat: %d %s", code, body)
	}
	_, usage := httpGet(base+"/__usage", key...)
	if !strings.Contains(usage, `"tokens_out":5`) || !strings.Contains(usage, `"max_tokens":8`) {
		t.Errorf("usage after one answer: %s", usage)
	}
	fetch("POST", base+"/api/chat", `{"model":"small"}`, key...) // 10 of 8: the budget is spent
	eventually(t, "the share to stop once its token budget is spent", 30*time.Second, func() bool {
		_, running := e.state(r.ID)
		return !running
	})
	if log := e.shareLog(r.ID); !strings.Contains(log, "token budget used up") {
		t.Errorf("the log should say why it stopped:\n%s", log)
	}
}

// ---------------------------------------------------------------------------
// front ends

func TestE2EGUI(t *testing.T) {
	e := newEnv(t)
	f := e.file("hello.txt", "hello")
	p := e.start("gui", "--no-open")
	base := strings.TrimSuffix(p.waitFor(t, "tshare gui "), "/")
	api := []string{"X-Tshare-GUI", "1", "Content-Type", "application/json"}

	code, page := httpGet(base + "/")
	if code != 200 || !strings.Contains(page, "<title>tshare</title>") {
		t.Fatalf("the GUI page: %d", code)
	}
	code, _, _ = fetch("POST", base+"/api/start", `{"Target":"`+f+`"}`, "Content-Type", "application/json")
	expect(t, "a request without the GUI's header (what another site could send)", code, 403)
	code, _ = httpGet(strings.Replace(base, base[strings.LastIndex(base, "/"):], "/wrong-secret", 1) + "/api/state")
	expect(t, "the wrong secret path", code, 404)

	_, body, _ := fetch("POST", base+"/api/compose", `{"Target":"`+f+`","Opts":{"local":true,"password":"pw","persist":true}}`, api...)
	if !strings.Contains(body, "--local") || !strings.Contains(body, "--persist") || strings.Contains(body, `pw"`) {
		t.Errorf("compose should show the command with the password masked: %s", body)
	}
	_, body, _ = fetch("POST", base+"/api/start", `{"Target":"`+f+`","Opts":{"local":true}}`, api...)
	var started struct {
		Error string
		Share struct {
			ID, URL string
			Links   []shareLink
		}
	}
	if json.Unmarshal([]byte(body), &started) != nil || started.Share.URL == "" {
		t.Fatalf("start: %s", body)
	}
	_, content := httpGet(started.Share.URL)
	expect(t, "the share the GUI started", content, "hello")
	if len(started.Share.Links) != 2 || started.Share.Links[1].Label != "download" {
		t.Errorf("a file share should come with its link and its download link: %+v", started.Share.Links)
	}
	_, state := httpGet(base + "/api/state")
	if !strings.Contains(state, started.Share.ID) {
		t.Errorf("state should list the share: %s", state)
	}
	_, body, _ = fetch("POST", base+"/api/stop", `{"ID":"--all"}`, api...)
	if !strings.Contains(body, "error") {
		t.Errorf("stop --all must be refused: %s", body)
	}
	_, body, _ = fetch("POST", base+"/api/stop", `{"ID":"`+started.Share.ID+`"}`, api...)
	if !strings.Contains(body, `"ok":true`) {
		t.Errorf("stop: %s", body)
	}
	if _, running := e.state(started.Share.ID); running {
		t.Error("the GUI's stop should stop the share")
	}
	// a share that takes no path: ticking Ollama is enough
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":"fake"}`)
	}))
	defer upstream.Close()
	_, body, _ = fetch("POST", base+"/api/start", `{"Target":"","Opts":{"ollama":true,"local":true,"ollama-url":"`+upstream.URL+`"}}`, api...)
	started.Share.URL = ""
	if json.Unmarshal([]byte(body), &started) != nil || started.Share.URL == "" {
		t.Fatalf("an Ollama share needs no target: %s", body)
	}
	_, answer := httpGet(strings.TrimSuffix(started.Share.URL, "/") + "/api/version")
	expect(t, "Ollama through a share the GUI started", answer, `{"version":"fake"}`)

	// quitting the GUI leaves shares running
	kept := e.share("-l", f)
	p.kill()
	code, _ = httpGet(kept.URL)
	expect(t, "a share after the GUI quits", code, 200)
}

func TestE2EMCP(t *testing.T) {
	e := newEnv(t)
	f := e.file("hello.txt", "hello")
	p := e.start("mcp", "--allow", e.work)
	id := 0
	call := func(method string, params any) map[string]any {
		t.Helper()
		id++
		msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		p.stdin.Write(append(msg, '\n'))
		var resp map[string]any
		eventually(t, "a reply to "+method, 60*time.Second, func() bool {
			for _, line := range strings.Split(p.output(), "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(line), &m) == nil && fmt.Sprint(m["id"]) == fmt.Sprint(id) {
					resp = m
					return true
				}
			}
			return false
		})
		return resp
	}
	tool := func(name string, args map[string]any) (text string, isErr bool) {
		t.Helper()
		res, _ := call("tools/call", map[string]any{"name": name, "arguments": args})["result"].(map[string]any)
		if res == nil {
			t.Fatalf("%s: no result", name)
		}
		content := res["content"].([]any)[0].(map[string]any)["text"].(string)
		return content, res["isError"] == true
	}

	init := call("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e", "version": "1"}})
	if info, _ := init["result"].(map[string]any)["serverInfo"].(map[string]any); info["name"] != "tshare" {
		t.Fatalf("initialize: %v", init)
	}
	text, isErr := tool("share_create", map[string]any{"path": f, "local": true, "password": "pw"})
	if isErr {
		t.Fatalf("share_create: %s", text)
	}
	var made struct {
		ID, URL   string
		ExpiresIn string `json:"expires_in"`
		Links     map[string]string
	}
	json.Unmarshal([]byte(text[strings.Index(text, "{"):]), &made)
	code, body := httpGet(made.URL, "@basic", "pw")
	expect(t, "the share an agent made", status(code, body), "200 hello")
	if !strings.HasPrefix(made.ExpiresIn, "23h") || made.Links["download"] == "" {
		t.Errorf("an agent's share should expire in a day and list its links: %+v", made)
	}
	if text, isErr = tool("share_create", map[string]any{"path": "/etc/hosts", "local": true}); !isErr {
		t.Errorf("a path outside --allow must be refused: %s", text)
	}
	if text, isErr = tool("share_create", map[string]any{"path": f, "local": true, "extra_args": []string{"--copyparty-bin", "/bin/sh"}}); !isErr {
		t.Errorf("a flag that picks a program to run must be refused: %s", text)
	}
	if text, _ = tool("share_list", map[string]any{}); !strings.Contains(text, made.ID) {
		t.Errorf("share_list: %s", text)
	}
	if text, isErr = tool("share_stop", map[string]any{"id": made.ID}); isErr {
		t.Errorf("share_stop: %s", text)
	}
	if _, running := e.state(made.ID); running {
		t.Error("share_stop should stop the share")
	}
	for _, line := range strings.Split(strings.TrimSpace(p.output()), "\n") { // stdout is the protocol, nothing else
		if !json.Valid([]byte(line)) {
			t.Errorf("the MCP server printed a line that isn't JSON: %q", line)
		}
	}
}

// ---------------------------------------------------------------------------
// the promises about how it builds

// Every optional module can be left out, alone or all together; it builds for
// Linux; and main.go builds, passes its tests and shares a file by itself.
func TestBuildMatrix(t *testing.T) {
	goRun := func(t *testing.T, dir string, env []string, args ...string) {
		t.Helper()
		cmd := exec.Command("go", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	modules := []string{"nogui", "nomcp", "notui", "nocleanup", "noagent", "noollama", "norns", "nokeys", "nosyncthing", "nopeer", "noios"}
	for _, tags := range append(modules, strings.Join(modules, " ")) {
		t.Run("without "+strings.ReplaceAll(tags, "no", ""), func(t *testing.T) {
			t.Parallel()
			goRun(t, ".", nil, "vet", "-tags", tags, ".")
			goRun(t, ".", nil, "test", "-count=1", "-tags", tags, ".")
		})
	}
	t.Run("for linux", func(t *testing.T) {
		t.Parallel()
		goRun(t, ".", []string{"GOOS=linux", "GOARCH=amd64"}, "vet", ".")
	})
	t.Run("main.go alone", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		for _, f := range []string{"go.mod", "main.go", "main_test.go"} {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(dir, f), b, 0o644)
		}
		goRun(t, dir, nil, "vet", ".")
		goRun(t, dir, nil, "test", "-count=1", ".")
		core := filepath.Join(dir, "tshare-core")
		goRun(t, dir, nil, "build", "-o", core, ".")
		// and it works: share a file on the LAN, fetch it, stop it
		e := newEnv(t)
		p := e.startBin(core, "-l", "-p", "pw", e.file("hello.txt", "hello"))
		link := p.waitFor(t, "link  ")
		code, body := httpGet(link, "@basic", "pw")
		expect(t, "the core build's share", status(code, body), "200 hello")
		code, _ = httpGet(link)
		expect(t, "the core build without the password", code, 401)
		if !strings.Contains(e.ok("ls", "--json"), `"mode": "file"`) {
			t.Error("the full build should see a share the core build started")
		}
		p.kill()
		if !strings.Contains(p.output(), "stopped") {
			t.Errorf("the core build should stop cleanly:\n%s", p.output())
		}
	})
}
