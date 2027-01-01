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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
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

// standInCopyparty is a copyparty for a test's shares (--copyparty-bin), and a
// folder to share with it.
func standInCopyparty(e *env) (bin, dir string) {
	bin = filepath.Join(e.fakes, "cp-stand-in")
	os.WriteFile(bin, []byte(fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=copyparty exec '%s' \"$@\"\n", e2eSelf)), 0o755)
	dir = filepath.Join(e.work, "Music")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	return bin, dir
}

// cpStarts is the stand-in copyparties started so far: their pids, and when.
func cpStarts(e *env) (pids []int, at []int64) {
	for _, l := range strings.Split(strings.TrimSpace(e.recorded("cp-started")), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pid, _ := strconv.Atoi(f[0])
			ns, _ := strconv.ParseInt(f[1], 10, 64)
			pids, at = append(pids, pid), append(at, ns)
		}
	}
	return
}

func noneAlive(pids []int) bool {
	for _, pid := range pids {
		if alive(pid) {
			return false
		}
	}
	return true
}

// -z is the folder as one zip, which tshare makes itself: there is nothing
// for copyparty to do, so it isn't started (it used to be, and then answered
// the link with its own listing instead of the zip).
func TestE2EZipNeedsNoFolderEngine(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	r := e.share("-l", "-z", "--copyparty-bin", cp, dir)
	rec, _ := e.state(r.ID)
	if len(rec.Procs) != 0 || strings.Contains(rec.Target, "copyparty") {
		t.Errorf("a zip share should start no server: procs=%v target=%q", rec.Procs, rec.Target)
	}
	if pids, _ := cpStarts(e); len(pids) != 0 {
		t.Errorf("copyparty was started for a zip share: %v", pids)
	}
	if log := e.shareLog(r.ID); strings.Contains(log, "copyparty not found") {
		t.Errorf("copyparty is there, it just isn't needed:\n%s", log)
	}
	code, body := httpGet(r.URL)
	if code != 200 || !strings.HasPrefix(body, "PK") {
		t.Errorf("the link should be the zip: %d %.40q", code, body)
	}
	e.ok("rm", r.ID)
}

// A folder's server is started while Tailscale is asked for the mount, not
// after it: the two waits overlap. And when the mount fails, what was started
// beside it is stopped.
func TestE2EFolderEngineStartsBesideTheMount(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	r, out, code := e.tryShare([]string{"FAKE_TS_SLOW=1500ms"}, "--no-lan", "-d", "never", "--copyparty-bin", cp, dir)
	if code != 0 {
		t.Fatalf("the share should start: exit %d\n%s", code, out)
	}
	pids, started := cpStarts(e)
	var mounted int64
	for _, l := range strings.Split(e.recorded("mount-times"), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "funnel" && f[2] == "on" && mounted == 0 {
			mounted, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if len(started) != 1 || mounted == 0 {
		t.Fatalf("want one copyparty and one mount: started=%v mounted=%d", started, mounted)
	}
	if started[0] >= mounted {
		t.Errorf("copyparty was started %v after the mount was made: it should start beside it",
			time.Duration(started[0]-mounted))
	}
	code, body := httpGet(fmt.Sprintf("http://127.0.0.1:%d/", r.Port))
	if code != 200 || !strings.HasPrefix(body, "copyparty lists /") {
		t.Errorf("the folder, as tailscaled delivers it: %d %q", code, body)
	}
	rec, _ := e.state(r.ID) // served, so it is up and on the record
	if len(rec.Procs) != 1 || rec.Procs[0].Pid != pids[0] || !strings.Contains(rec.Target, "copyparty") {
		t.Errorf("the share's record should hold its copyparty: procs=%v target=%q", rec.Procs, rec.Target)
	}
	e.ok("rm", r.ID)
	eventually(t, "copyparty to stop with its share", 10*time.Second, func() bool { return noneAlive(pids) })
	expect(t, "mounts after rm", strings.TrimSpace(e.recorded("mounts")), "")

	// Tailscale refuses: the share fails, and leaves no server behind
	os.Remove(filepath.Join(e.fakes, "cp-started"))
	if _, out, code := e.tryShare([]string{"FAKE_TS_DOWN=1", "FAKE_TS_SLOW=300ms"}, "--no-lan", "--copyparty-bin", cp, dir); code == 0 {
		t.Errorf("a share that can't be mounted should fail:\n%s", out)
	}
	pids, _ = cpStarts(e)
	if len(pids) == 0 {
		t.Error("copyparty should have been started beside the mount that failed")
	}
	eventually(t, "the copyparty of a share that failed to stop", 10*time.Second, func() bool { return noneAlive(pids) })
	if strings.Contains(e.ok("ls"), "Music") {
		t.Error("a share that failed should leave no record")
	}
}

// A folder's link doesn't wait for its copyparty: a visitor who is quicker
// than that is held until it is up. One that can't start leaves the folder to
// tshare's own pages — unless it was asked for by name: then the share fails.
func TestE2EFolderLinkDoesNotWait(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	for _, idle := range []string{"90m", "never"} {
		begun := time.Now()
		r, out, code := e.tryShare([]string{"FAKE_CP_SLOW=3s"}, "-l", "-e", "1d", "-d", idle, "--copyparty-bin", cp, dir)
		if took := time.Since(begun); code != 0 || took > 2500*time.Millisecond {
			t.Fatalf("-d %s: the link should be out before copyparty is up: exit %d after %v\n%s", idle, code, took, out)
		}
		status, body := httpGet(r.URL)
		if took := time.Since(begun); status != 200 || !strings.HasPrefix(body, "copyparty lists /") || took < 3*time.Second {
			t.Errorf("-d %s: the first visitor should be held, then served by copyparty: %d %q after %v", idle, status, body, took)
		}
		e.ok("rm", r.ID)
	}
	pids, _ := cpStarts(e)
	eventually(t, "both to stop with their shares", 10*time.Second, func() bool { return noneAlive(pids) })

	broken := filepath.Join(e.fakes, "cp-broken")
	os.WriteFile(broken, []byte("#!/bin/sh\necho 'no module named jinja2' >&2; exit 1\n"), 0o755)
	for _, idle := range []string{"", "never"} {
		r := e.share("-l", "--on-demand="+idle, "--copyparty-bin", broken, dir)
		if code, body := httpGet(r.URL); code != 200 || !strings.Contains(body, "a.txt") || strings.HasPrefix(body, "copyparty") {
			t.Errorf("-d %s: tshare's own listing should answer: %d %.200q", idle, code, body)
		}
		rec, _ := e.state(r.ID)
		if log := e.shareLog(r.ID); !strings.Contains(log, "using native folder server") || !strings.Contains(log, "jinja2") || len(rec.Procs) != 0 || rec.Demand != "" {
			t.Errorf("-d %s: it should say so, and keep nothing on the record: procs=%v demand=%q\n%s", idle, rec.Procs, rec.Demand, log)
		}
		e.ok("rm", r.ID)
	}
	if _, out, code := e.tryShare(nil, "-l", "--copyparty", "--copyparty-bin", broken, dir); code == 0 || !strings.Contains(out, "jinja2") {
		t.Errorf("--copyparty that can't start should fail the share: exit %d\n%s", code, out)
	}
}

// A share told to stop while it is still starting stops: it leaves no server,
// no mount and no record. (It used to listen for signals only once it served,
// so a Ctrl-C or `tshare rm` a moment too early left copyparty running.)
func TestE2EStoppedWhileStartingLeavesNothing(t *testing.T) {
	e := newEnv(t)
	cp, dir := standInCopyparty(e)
	n := len(e.vars)
	stopEarly := func(what string, env []string, args ...string) {
		t.Helper()
		os.Remove(filepath.Join(e.fakes, "cp-started"))
		e.vars = append(e.vars[:n:n], env...)
		p := e.start(append(args, "--no-qr", "--no-copy", "--no-notify", "--no-open", "--copyparty-bin", cp, dir)...)
		e.vars = e.vars[:n]
		var pids []int
		eventually(t, what+": copyparty to be started", 20*time.Second, func() bool {
			pids, _ = cpStarts(e)
			return len(pids) == 1
		})
		begun := time.Now()
		p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the share didn't stop:\n%s", what, p.output())
		}
		out, up := p.output(), slices.Contains(args, "-l") // no mount to wait for: the link is out, its copyparty on the way
		if code := p.cmd.ProcessState.ExitCode(); !up && code != 128+int(syscall.SIGTERM) || up && code != 0 {
			t.Errorf("%s: exit %d\n%s", what, code, out)
		}
		if strings.Contains(out, "stopped (terminated) before the share was up") == up || strings.Contains(out, "stopping (terminated)") != up ||
			strings.Contains(out, "copyparty failed to start") {
			t.Errorf("%s: it should say it stopped, and nothing about a failure:\n%s", what, out)
		}
		eventually(t, what+": its copyparty to stop", 10*time.Second, func() bool { return noneAlive(pids) })
		if des, _ := os.ReadDir(filepath.Join(e.home, ".tshare", "shares")); len(des) != 0 {
			t.Errorf("%s: a record is left: %v", what, des)
		}
		expect(t, what+": mounts left", strings.TrimSpace(e.recorded("mounts")), "")
		if took := time.Since(begun); took > 12*time.Second {
			t.Errorf("%s: stopping took %v", what, took.Round(time.Millisecond))
		}
	}
	// while Tailscale is still making the mount (its copyparty is up already)
	stopEarly("during the mount", []string{"FAKE_TS_SLOW=2s"}, "--no-lan", "-d", "never")
	// while copyparty is still coming up: no waiting for it to
	stopEarly("during the engine's start", []string{"FAKE_CP_SLOW=60s"}, "-l", "-d", "never")
	stopEarly("during an on-demand engine's first start", []string{"FAKE_CP_SLOW=60s"}, "-l")
}

// rm stops several shares together, names them by what they share, and stops
// nothing when a name is unclear.
func TestE2EStopByNameAndTogether(t *testing.T) {
	e := newEnv(t)
	a := e.share("-l", e.file("report.pdf", "r"))
	b := e.share("-l", e.file("notes.txt", "n"))
	c := e.share("-l", e.file("notes.md", "m"))

	out, errs, code := e.run("rm", "notes")
	if code != 1 || !strings.Contains(errs, "nothing stopped") || !strings.Contains(errs, b.ID) || !strings.Contains(errs, c.ID) || strings.Contains(errs, a.ID) {
		t.Errorf("a name that fits two shares stops neither and lists both: exit %d\n%s%s", code, out, errs)
	}
	if _, errs, code := e.run("rm", "report.pdf", "nope"); code != 1 || !strings.Contains(errs, "nothing stopped") {
		t.Errorf("one bad name among good ones stops nothing: exit %d\n%s", code, errs)
	}
	for _, r := range []stateRec{a, b, c} {
		if !alive(r.PID) {
			t.Fatalf("share %s was stopped by a refused rm", r.ID)
		}
	}
	if _, errs, code := e.run("extend", "2d"); code != 1 || !strings.Contains(errs, "say which") {
		t.Errorf("with three running, extend must be told which: exit %d\n%s", code, errs)
	}
	e.ok("set", "report", "-n", "3", "-p", "pw") // the start of a name
	if code, _ := httpGet(a.URL); code != 401 {
		t.Errorf("set by name should have set the password: %d", code)
	}
	if out := e.ok("set", "report", "--no-password", "-x"); !strings.Contains(out, "password cleared") {
		t.Errorf("set --no-password -x: %q", out)
	}
	if code, _ := httpGet(a.URL); code != 200 {
		t.Errorf("--no-password should open it again: %d", code)
	}

	begun := time.Now()
	out = e.ok("rm", "report.pdf", "notes.txt")
	took := time.Since(begun)
	if !strings.Contains(out, a.ID) || !strings.Contains(out, b.ID) || alive(a.PID) || alive(b.PID) || !alive(c.PID) {
		t.Errorf("rm by two names stops those two:\n%s", out)
	}
	if took > 5*time.Second {
		t.Errorf("stopping two shares took %v", took.Round(time.Millisecond))
	}
	// one share left: it needs no name
	if out := e.ok("extend", "1h"); !strings.Contains(out, c.ID) {
		t.Errorf("extend with one share running: %q", out)
	}
	if out := e.ok("info"); !strings.Contains(out, c.ID) {
		t.Errorf("info with one share running: %q", out)
	}
	if out := e.ok("rm"); !strings.Contains(out, c.ID) || alive(c.PID) {
		t.Errorf("rm with one share running: %q", out)
	}
	if out := e.ok("ls"); !strings.Contains(out, "no shares") {
		t.Errorf("nothing should be left: %q", out)
	}
}

// A share that stops when asked takes its own mount down, and rm doesn't ask
// Tailscale to a second time: it asks once what is still mounted, and takes
// down only what a share couldn't.
func TestE2ERmUnmountsOnlyWhatIsLeft(t *testing.T) {
	e := newEnv(t)
	offs := func() int { return strings.Count(e.recorded("mount-times"), " off\n") }
	mounts := func() string { return strings.TrimSpace(e.recorded("mounts")) }

	one := e.share("--no-lan", e.file("one.txt", "1"))
	if !strings.Contains(mounts(), "/"+one.Token+" ") {
		t.Fatalf("the share should be mounted: %q", mounts())
	}
	e.guardLine()
	e.ok("rm", "one.txt")
	expect(t, "mounts after rm", mounts(), "")
	expect(t, "unmounts asked of Tailscale (its link and the guard by the share, none by rm)", offs(), 2)

	// Two at once let go of their mounts at the same moment. Tailscale, and the
	// stand-in, refuse one that comes in between another's reading and writing:
	// it is asked again. However they fall, none is left.
	a := e.share("--no-lan", e.file("a.txt", "a"))
	b := e.share("--no-lan", e.file("b.txt", "b"))
	if !strings.Contains(mounts(), "/"+a.Token+" ") || !strings.Contains(mounts(), "/"+b.Token+" ") {
		t.Fatalf("both shares should be mounted: %q", mounts())
	}
	e.guardLine()
	e.ok("rm", "a.txt", "b.txt")
	expect(t, "mounts after rm of two", mounts(), "")
	expect(t, "unmounts for two shares stopped together (one each, and the guard)", offs()-2, 3)

	// a share that can't take its mount down: rm sees it is still up, and does
	before := offs()
	stuck, out, code := e.tryShare([]string{"FAKE_TS_NO_OFF=1"}, "--no-lan", e.file("c.txt", "c"))
	if code != 0 {
		t.Fatalf("the share should start: %s", out)
	}
	e.guardLine()
	e.ok("rm", stuck.ID)
	expect(t, "the mount its share left", mounts(), "")
	expect(t, "unmounts asked of Tailscale (its link and the guard, by rm)", offs()-before, 2)

	// and a share killed hard took nothing down
	dead := e.share("--no-lan", e.file("d.txt", "d"))
	syscall.Kill(dead.PID, syscall.SIGKILL)
	eventually(t, "the killed share to die", 5*time.Second, func() bool { return !alive(dead.PID) })
	e.ok("rm", dead.ID)
	expect(t, "the mount of a share that was killed", mounts(), "")
}

// What tshare says without being asked for much: a screen of help, a section,
// a line about a mistake.
func TestE2EHelpAndMistakes(t *testing.T) {
	e := newEnv(t)
	short := e.ok()
	if n := strings.Count(short, "\n"); n > 20 || !strings.Contains(short, "tshare help <topic>") {
		t.Errorf("tshare alone: %d lines\n%s", n, short)
	}
	r := e.share("-l", e.file("hello.txt", "hello"))
	if out := e.ok(); !strings.Contains(out, "1 shared now") || !strings.Contains(out, r.ID) {
		t.Errorf("tshare alone should show what is shared:\n%s", out)
	}
	if out := e.ok("help", "all"); out != usageText {
		t.Error("tshare help all is the whole help")
	}
	if out := e.ok("help", "trust"); !strings.HasPrefix(out, "TRUST\n") || !strings.Contains(out, "FOR EXAMPLE") || strings.Contains(out, "FOLDER ENGINE") {
		t.Errorf("tshare help trust is that section and its examples:\n%.300s", out)
	}
	if out := e.ok("ollama", "--help"); !strings.Contains(out, "--ollama-models") || strings.Contains(out, "--kuma-dir") {
		t.Errorf("tshare ollama --help is about ollama:\n%.300s", out)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--expirse", "2d", "x"}, 2, "there is no option --expirse — did you mean --expires?"},
		{[]string{"-l", "--expires"}, 2, "--expires needs a value"},
		{[]string{"lst"}, 1, `there is no file or folder called "lst" here — did you mean: tshare ls?`},
		{[]string{"-l", "nope.txt"}, 1, `there is no file or folder called "nope.txt" here`},
	} {
		out, errs, code := e.run(c.args...)
		if code != c.code || !strings.Contains(errs, c.want) || strings.Count(out+errs, "\n") > 3 {
			t.Errorf("tshare %s: exit %d, want %d and %q in a line or two:\n%s%s", strings.Join(c.args, " "), code, c.code, c.want, out, errs)
		}
	}
	if out := e.ok("__complete", "rm", ""); !strings.Contains(out, r.ID) || !strings.Contains(out, "hello.txt") {
		t.Errorf("Tab after rm offers the share by id and by name: %q", out)
	}
	if out := e.ok("completion", "zsh"); !strings.Contains(out, "compdef _tshare tshare") {
		t.Errorf("completion zsh: %.200q", out)
	}
}

func portOpen(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// On demand (-d): the app behind a link runs only while somebody is there.
func TestE2EOnDemand(t *testing.T) {
	e := newEnv(t)
	quick := e.vars
	e.vars = append(quick[:len(quick):len(quick)], "FAKE_APP_SLOW=1200ms") // long enough for a loading page
	demand := func(id string) stateRec { rec, _ := e.state(id); return rec }

	// the first setup starts the app, to check it and to time it
	r := e.share("run", "-l", "-d", "3s", "--", "webapp")
	link := strings.TrimSuffix(r.URL, "/")
	rec := demand(r.ID)
	if rec.Demand != "awake" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) || rec.StartMS <= 0 {
		t.Fatalf("the first setup should start the app and time it: %+v", rec)
	}
	first := rec.Procs[0].Pid
	times, err := os.ReadFile(filepath.Join(e.home, ".tshare", "startup.json"))
	if err != nil || !strings.Contains(string(times), `"name": "webapp"`) || !strings.Contains(string(times), `"starts": 1`) {
		t.Errorf("its startup time should be filed: %s %v", times, err)
	}

	// left alone, it is stopped: no process, and the record says asleep
	eventually(t, "the app to be put to sleep", 15*time.Second, func() bool {
		rec = demand(r.ID)
		return rec.Demand == "asleep" && len(rec.Procs) == 0 && !alive(first)
	})
	if ls := e.ok("ls"); !strings.Contains(ls, " asleep ") || !strings.Contains(ls, "💤 asleep") {
		t.Errorf("ls should say it is asleep:\n%s", ls)
	}

	// a browser gets the loading page, with a bar as long as the first start
	code, page, hdr := fetch("GET", link+"/x", "", "Accept", "text/html", "Sec-Fetch-Dest", "document")
	if code != 503 || hdr.Get("Retry-After") == "" || !strings.Contains(page, "Waking webapp…") ||
		!strings.Contains(page, `role="progressbar"`) || !strings.Contains(page, fmt.Sprintf("var E=%d,", rec.StartMS)) {
		t.Errorf("a browser should get the loading page (start %dms): %d\n%.300s", rec.StartMS, code, page)
	}
	// and its question is answered once the app is up
	if code, told := httpGet(link+"/x", wakeHeader, "1"); code != 200 || !strings.Contains(told, `"state":"awake"`) {
		t.Errorf("the page's question: %d %s", code, told)
	}
	code, body := httpGet(link+"/x", "Accept", "text/html")
	expect(t, "the app, once it is up", status(code, body), "200 hello from webapp /x")

	// a script is simply held: it sees a slow first reply
	eventually(t, "sleep again", 15*time.Second, func() bool { return demand(r.ID).Demand == "asleep" })
	code, body = httpGet(link + "/api/items")
	expect(t, "a held request", status(code, body), "200 hello from webapp /api/items")
	rec = demand(r.ID)
	if rec.Demand != "awake" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) || rec.Procs[0].Pid == first {
		t.Fatalf("it should be up again, as a new process on the share's record: %+v", rec)
	}
	woken := rec.Procs[0].Pid
	e.ok("rm", r.ID)
	eventually(t, "the app to stop with its share", 10*time.Second, func() bool { return !alive(woken) })

	// timed before: the same app starts asleep, and the first visitor wakes it
	again := e.share("run", "-l", "-d", "--", "webapp")
	rec = demand(again.ID)
	if rec.Demand != "asleep" || len(rec.Procs) != 0 || !strings.Contains(rec.Target, "💤 asleep") {
		t.Fatalf("an app timed before should start asleep: %+v", rec)
	}
	code, body = httpGet(again.URL)
	expect(t, "woken by its first visitor", status(code, body), "200 hello from webapp /")
	e.ok("rm", again.ID)

	// one that starts in under a second has no loading page: the browser waits, and gets the app
	e.vars = quick
	os.Remove(filepath.Join(e.home, ".tshare", "startup.json"))
	fast := e.share("run", "-l", "-d", "1s", "--", "webapp")
	eventually(t, "the quick app to sleep", 15*time.Second, func() bool { return demand(fast.ID).Demand == "asleep" })
	code, body = httpGet(fast.URL, "Accept", "text/html", "Sec-Fetch-Dest", "document")
	expect(t, "a browser waking a quick app", status(code, body), "200 hello from webapp /")
	e.ok("rm", fast.ID)

	// an app that can't start says so at the first setup, as without -d
	_, out, code := e.tryShare(nil, "run", "-l", "-d", "--", "sh", "-c", "echo boom: bad config >&2; exit 3")
	if code == 0 || !strings.Contains(out, "boom: bad config") {
		t.Errorf("a crashing app: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "run", "-l", "-d=soon", "--", "webapp")
	if code == 0 || !strings.Contains(out, "-d takes the time") {
		t.Errorf("a bad idle time: exit %d\n%s", code, out)
	}
}

// A folder's copyparty sleeps too, and so does a server something else runs,
// once tshare is told how to start and stop it.
func TestE2EOnDemandFolderAndService(t *testing.T) {
	e := newEnv(t)
	cp := filepath.Join(e.fakes, "cp-stand-in")
	os.WriteFile(cp, []byte(fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=copyparty exec '%s' \"$@\"\n", e2eSelf)), 0o755)
	dir := filepath.Join(e.work, "Music")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)

	r, out, code := e.tryShare([]string{"FAKE_CP_SLOW=1200ms"}, "-l", "-d", "3s", "--copyparty-bin", cp, dir)
	if code != 0 {
		t.Fatalf("the folder: exit %d\n%s", code, out)
	}
	var rec stateRec
	eventually(t, "the folder's copyparty to be started once, to time it", 10*time.Second, func() bool {
		rec, _ = e.state(r.ID)
		return rec.Demand == "awake" && len(rec.Procs) == 1 && strings.Contains(rec.Target, "copyparty")
	})
	pid := rec.Procs[0].Pid
	eventually(t, "copyparty to be put to sleep", 15*time.Second, func() bool {
		rec, _ = e.state(r.ID)
		return rec.Demand == "asleep" && !alive(pid)
	})
	if code, page := httpGet(r.URL, "Accept", "text/html"); code != 503 || !strings.Contains(page, "Waking Music…") {
		t.Errorf("a browser opening the folder gets the loading page: %d %.200s", code, page)
	}
	var body string
	if code, body = httpGet(r.URL); code != 200 || !strings.HasPrefix(body, "copyparty lists /") {
		t.Errorf("then the folder: %d %q", code, body)
	}
	e.ok("rm", r.ID)

	// -s: a server that these commands start and stop
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	pidFile := filepath.Join(e.fakes, "service.pid")
	start := fmt.Sprintf("PORT=%d webapp >/dev/null 2>&1 & echo $! > %s", port, pidFile)
	stop := fmt.Sprintf("kill $(cat %s)", pidFile)
	upstream := fmt.Sprintf("http://127.0.0.1:%d", port)
	s := e.share("-l", "-s", upstream, "-d", "2s", "--d-start", start, "--d-stop", stop)
	if !portOpen(port) {
		t.Fatal("--d-start should have started the server at the first setup")
	}
	code, body = httpGet(strings.TrimSuffix(s.URL, "/") + "/a")
	expect(t, "the server behind the link", status(code, body), "200 hello from webapp /a")
	eventually(t, "--d-stop to stop it", 15*time.Second, func() bool {
		rec, _ := e.state(s.ID)
		return rec.Demand == "asleep" && !portOpen(port)
	})
	code, body = httpGet(strings.TrimSuffix(s.URL, "/") + "/b")
	expect(t, "started again for the next visitor", status(code, body), "200 hello from webapp /b")
	e.ok("rm", s.ID)
	eventually(t, "the server to stop with its share", 10*time.Second, func() bool { return !portOpen(port) })

	// one command without the other can't work, and neither can they with a file
	_, out, code = e.tryShare(nil, "-l", "-s", upstream, "-d", "--d-start", start)
	if code == 0 || !strings.Contains(out, "needs both") {
		t.Errorf("--d-start without --d-stop: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "-l", "--d-start", start, "--d-stop", stop, e.file("f.txt", "f"))
	if code == 0 || !strings.Contains(out, "-s <url>") {
		t.Errorf("--d-start with a file: exit %d\n%s", code, out)
	}
	_, out, code = e.tryShare(nil, "-l", "-s", upstream, "-d", "never", "--d-start", start, "--d-stop", stop)
	if code == 0 || !strings.Contains(out, "don't go with -d never") {
		t.Errorf("--d-start with -d never: exit %d\n%s", code, out)
	}
	// where nothing sleeps, -d says so and the share is a share
	plain := e.share("-l", "-d", "--no-copyparty", e.file("g.txt", "g"))
	code, body = httpGet(plain.URL)
	expect(t, "a file with -d", status(code, body), "200 g")
	if log := e.shareLog(plain.ID); !strings.Contains(log, "nothing here sleeps") {
		t.Errorf("-d on a file should say nothing sleeps:\n%s", log)
	}
	// and where nobody asked, there is nothing to say: a file is a file, a server somebody else runs is theirs
	quiet := e.share("-l", "--no-copyparty", e.file("h.txt", "h"))
	theirs := e.share("-l", "-s", upstream)
	for _, r := range []stateRec{quiet, theirs} {
		rec, _ := e.state(r.ID)
		if log := e.shareLog(r.ID); rec.Demand != "" || strings.Contains(log, "-d ") || strings.Contains(log, "on demand") {
			t.Errorf("a share with nothing to stop shouldn't speak of on demand (%q):\n%s", rec.Demand, log)
		}
	}
}

// Two links to one app: `run` for the app, and -s to its port for a part of
// it. The second counts as much as the first, wakes the app as the first does,
// and still does after a restart, when nothing has been opened yet.
func TestE2EOnDemandASecondLink(t *testing.T) {
	e := newEnv(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	e.vars = append(e.vars, fmt.Sprintf("PORT=%d", port)) // the app's own choice: tshare isn't told
	app := e.share("run", "-l", "-d", "3s", "--", "webapp")
	state := func() stateRec { rec, _ := e.state(app.ID); return rec }
	if rec := state(); rec.ServerPort != port {
		t.Fatalf("the record should say where the app is: %+v", rec)
	}
	upstream := fmt.Sprintf("http://127.0.0.1:%d/part/", port)
	part := e.share("-l", "-s", upstream)
	link := strings.TrimSuffix(part.URL, "/")
	if log := e.shareLog(part.ID); !strings.Contains(log, "share "+app.ID+" runs that server") {
		t.Errorf("the second share should say whose server it is:\n%s", log)
	}

	httpGet(link) // up, asleep by now or not
	pid := state().Procs[0].Pid
	for i := 0; i < 18; i++ { // four and a half seconds of visits, by the second link only
		if code, body := httpGet(link + "/x"); code != 200 || body != "hello from webapp /part/x" {
			t.Fatalf("visit %d: %d %q", i, code, body)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if rec := state(); rec.Demand != "awake" || len(rec.Procs) != 1 || rec.Procs[0].Pid != pid {
		t.Errorf("the app should have stayed up for them: %+v", rec)
	}
	asleep := func() bool { return state().Demand == "asleep" && !alive(pid) }
	eventually(t, "the app to be put to sleep", 15*time.Second, asleep)
	code, body := httpGet(link + "/y")
	expect(t, "woken by the second link", status(code, body), "200 hello from webapp /part/y")

	// again from the start, asleep, with the second share there before the first
	e.ok("rm", app.ID, part.ID)
	part = e.share("-l", "-s", upstream)
	code, _ = httpGet(part.URL)
	expect(t, "the second link with no app", fmt.Sprint(code), "502")
	app = e.share("run", "-l", "-d", "2s", "--", "webapp")
	if rec := state(); rec.Demand != "asleep" || rec.ServerPort != port {
		t.Fatalf("an app timed before starts asleep, and its port is known: %+v", rec)
	}
	code, body = httpGet(part.URL)
	expect(t, "the first visitor, by the second link", status(code, body), "200 hello from webapp /part/")

	// killed outright, its sockets are left: rm sweeps them up
	eventually(t, "sleep again", 15*time.Second, func() bool { return state().Demand == "asleep" })
	syscall.Kill(state().PID, syscall.SIGKILL)
	eventually(t, "the share to die", 5*time.Second, func() bool { return !alive(state().PID) })
	e.ok("rm", app.ID)
	if left, _ := filepath.Glob(filepath.Join(e.home, ".tshare", "ctl", app.ID+".*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// With no -d at all, what tshare starts is still stopped when nobody uses it:
// after 90 minutes. It starts with its share as it always did — timed before
// or not — and -d never keeps it up for as long as the share. (The stop itself
// is the one -d makes, which the tests above wait for.)
func TestE2EOnDemandIsTheDefault(t *testing.T) {
	e := newEnv(t)
	state := func(id string) stateRec { rec, _ := e.state(id); return rec }

	for round, why := range []string{"never timed", "timed before"} {
		r := e.share("run", "-l", "--", "webapp")
		rec := state(r.ID)
		if rec.Demand != "awake" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) {
			t.Fatalf("%s: an app starts with its share: %+v", why, rec)
		}
		if !strings.Contains(rec.Target, "http://127.0.0.1:") {
			t.Errorf("%s: the record should say where the app is: %q", why, rec.Target)
		}
		code, body := httpGet(strings.TrimSuffix(r.URL, "/") + "/x")
		expect(t, "the app behind the link", status(code, body), "200 hello from webapp /x")
		log := e.shareLog(r.ID)
		for _, want := range []string{"▶ launching webapp", "listening on :"} {
			if !strings.Contains(log, want) {
				t.Errorf("%s: the share should say %q:\n%s", why, want, log)
			}
		}
		for _, not := range []string{"to time it", "asleep until", "⏰ waking"} {
			if strings.Contains(log, not) {
				t.Errorf("%s: nobody asked for -d, so no %q:\n%s", why, not, log)
			}
		}
		pid := rec.Procs[0].Pid
		e.ok("rm", r.ID)
		eventually(t, "the app to stop with its share", 10*time.Second, func() bool { return !alive(pid) })
		if round == 0 {
			if times, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "startup.json")); !strings.Contains(string(times), `"name": "webapp"`) {
				t.Errorf("the start is timed all the same, for the bar a later visitor sees: %s", times)
			}
		}
	}

	// in a terminal, the share's block says when it stops, and how to keep it up
	fg := e.start("run", "-l", "--no-qr", "--no-copy", "--no-notify", "--no-open", "--", "webapp")
	if row := fg.waitFor(t, "on demand "); !strings.Contains(row, "webapp is up") || !strings.Contains(row, "stops after 1h30m idle (-d never: stays up)") {
		t.Errorf("the share's block: %q", row)
	}
	fg.kill()

	// -d never: the app is the share's for as long as it lives, with no door in front
	k := e.share("run", "-l", "-d", "never", "--", "webapp")
	rec := state(k.ID)
	if rec.Demand != "" || len(rec.Procs) != 1 || !alive(rec.Procs[0].Pid) {
		t.Fatalf("-d never: up, and not on demand: %+v", rec)
	}
	code, body := httpGet(k.URL)
	expect(t, "the app with -d never", status(code, body), "200 hello from webapp /")
	if log := e.shareLog(k.ID); strings.Contains(log, "stops after") || strings.Contains(log, "on demand") {
		t.Errorf("-d never shouldn't speak of stopping:\n%s", log)
	}
	e.ok("rm", k.ID)

	// a folder's copyparty: the same
	cp := filepath.Join(e.fakes, "cp-stand-in")
	os.WriteFile(cp, []byte(fmt.Sprintf("#!/bin/sh\nTSHARE_FAKE=copyparty exec '%s' \"$@\"\n", e2eSelf)), 0o755)
	dir := filepath.Join(e.work, "Music")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644)
	f := e.share("-l", "--copyparty-bin", cp, dir)
	if code, body := httpGet(f.URL); code != 200 || !strings.HasPrefix(body, "copyparty lists /") { // at once: held if need be
		t.Errorf("the folder: %d %q", code, body)
	}
	eventually(t, "the record to say copyparty is up", 5*time.Second, func() bool { rec = state(f.ID); return rec.Demand == "awake" })
	if len(rec.Procs) != 1 || !strings.Contains(rec.Target, "copyparty") {
		t.Fatalf("a folder's copyparty starts with its share: %+v", rec)
	}
	e.ok("rm", f.ID)
	n := e.share("-l", "-d", "never", "--copyparty-bin", cp, dir)
	eventually(t, "its copyparty to be on the record", 5*time.Second, func() bool { rec = state(n.ID); return len(rec.Procs) == 1 })
	if rec.Demand != "" {
		t.Errorf("a folder with -d never: %+v", rec)
	}
	e.ok("rm", n.ID)
}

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

// guardLine waits until wrong addresses go to a guard, and returns its mount.
func (e *env) guardLine() string {
	e.t.Helper()
	line := ""
	eventually(e.t, "the root to be guarded", 10*time.Second, func() bool {
		line = ""
		var g guardRec
		b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "guard", "443.json"))
		if json.Unmarshal(b, &g) != nil || g.Port == 0 || g.ID == "" {
			return false
		}
		for _, l := range strings.Split(e.recorded("mounts"), "\n") {
			if strings.HasSuffix(l, fmt.Sprintf(" 443 / http://127.0.0.1:%d", g.Port)) {
				line = l
			}
		}
		return line != ""
	})
	return line
}

// doctorSays is doctor's line about wrong addresses, asked for here: the whole
// of doctor looks the node up in public DNS, and tests stay off the network.
func (e *env) doctorSays() (bool, string) {
	e.t.Setenv("HOME", e.home)
	e.t.Setenv("FAKE_DIR", e.fakes)
	e.t.Setenv("TAILSCALE", filepath.Join(e.fakes, "tailscale"))
	return guardLine(&config{HTTPSPort: 443})
}

// shareMounts is the mounts without the guard's.
func (e *env) shareMounts() string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(e.recorded("mounts")), "\n") {
		if !strings.Contains(l, " 443 / ") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// front is Tailscale as a visitor meets it: TLS, and each request to whatever
// is mounted there, by the longest path that fits. A 404 of its own otherwise.
func (e *env) front(h2 bool) *httptest.Server {
	return likeTailscale(e.t, h2, func(r *http.Request) (*url.URL, string) {
		best, target := "", ""
		for _, l := range strings.Split(e.recorded("mounts"), "\n") {
			f := strings.Fields(l)
			if len(f) != 4 {
				continue
			}
			m := strings.TrimSuffix(f[2], "/")
			if (r.URL.Path == m || strings.HasPrefix(r.URL.Path, m+"/")) && (target == "" || len(m) > len(best)) {
				best, target = m, f[3]
			}
		}
		if target == "" {
			return nil, ""
		}
		u, _ := url.Parse(target)
		return u, best
	})
}

func TestE2EStrangersAndGuessers(t *testing.T) {
	e := newEnv(t)
	front := e.front(false)
	ask := func(from, path string, hdr ...string) (int, string) {
		req, _ := http.NewRequest("GET", front.URL+path, nil)
		req.Header.Set("Test-From", from)
		for i := 0; i+1 < len(hdr); i += 2 {
			if hdr[i] == "@basic" {
				req.SetBasicAuth("", hdr[i+1])
			} else {
				req.Header.Set(hdr[i], hdr[i+1])
			}
		}
		resp, err := front.Client().Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	silent := func(what, from, path string) {
		t.Helper()
		if got, closed := rawAsk(t, front.Listener.Addr().String(), true, "GET", path, from, 5*time.Second); got != "" || !closed {
			t.Errorf("%s: %q came back (closed: %v), want nothing at all", what, got, closed)
		}
	}

	a := e.share("--no-lan", e.file("a.txt", "in a"))
	first := e.guardLine()
	if !strings.HasPrefix(first, "funnel ") {
		t.Errorf("beside a public link the guard is public too, or Funnel would go off: %q", first)
	}
	b := e.share("--no-lan", "-p", "right", e.file("b.txt", "in b"))
	link := func(r stateRec) string { return "/" + r.Token + "/" + r.Title + "?raw=1" }
	if code, body := ask("203.0.113.1", link(a)); status(code, body) != "200 in a" {
		t.Errorf("the link: %d %q", code, body)
	}
	silent("a wrong address", "203.0.113.2", "/nope")
	silent("nearly a share's", "203.0.113.2", "/"+a.Token[:len(a.Token)-1]+"/a.txt")
	silent("the root", "203.0.113.2", "/")

	// killed outright, whoever keeps the guard is followed by the next share, at the same address
	var g guardRec
	raw, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "guard", "443.json"))
	json.Unmarshal(raw, &g)
	expect(t, "the first share keeps the guard", g.ID, a.ID)
	syscall.Kill(a.PID, syscall.SIGKILL)
	eventually(t, "the other share to take the guard over", 5*time.Second, func() bool {
		raw, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "guard", "443.json"))
		json.Unmarshal(raw, &g)
		return g.ID == b.ID
	})
	expect(t, "the guard's mount, unchanged", e.guardLine(), first)
	silent("a wrong address, with the next guard", "203.0.113.2", "/nope")
	e.ok("rm", a.ID)
	expect(t, "the guard's mount after rm of the dead share", e.guardLine(), first)

	// five wrong passwords: no answer from then on, here or at another share
	c := e.share("--no-lan", e.file("c.txt", "in c"))
	for i := 0; i < 5; i++ {
		if code, _ := ask("203.0.113.7", link(b), "@basic", fmt.Sprint("wrong", i)); code != 401 {
			t.Errorf("wrong password %d: %d", i+1, code)
		}
	}
	time.Sleep(1100 * time.Millisecond) // a ban counts everywhere within a second
	for what, path := range map[string]string{"where they guessed": link(b), "another share": link(c), "a wrong address": "/x"} {
		silent("banned, "+what, "203.0.113.7", path)
	}
	if code, _ := ask("203.0.113.7", link(b), "@basic", "right"); code != 0 {
		t.Errorf("banned, with the right password: %d", code)
	}
	if code, body := ask("203.0.113.8", link(b), "@basic", "right"); status(code, body) != "200 in b" {
		t.Errorf("anybody else: %d %q", code, body)
	}
	if out := e.ok("ban"); !strings.Contains(out, "203.0.113.7 ") || !strings.Contains(out, "5 wrong passwords") || strings.Contains(out, "wrong4") {
		t.Errorf("tshare ban lists who and why, and never what they typed:\n%s", out)
	}
	if out := e.ok("unban", "203.0.113.7"); !strings.Contains(out, "let in again") {
		t.Errorf("unban: %s", out)
	}
	eventually(t, "a lifted ban to count", 3*time.Second, func() bool { code, _ := ask("203.0.113.7", link(c)); return code == 200 })

	// a scanner at addresses that aren't there; and a visitor of c, whose page
	// asks for things beside its own path, which the guard hears about
	for i := 0; i < 6; i++ {
		silent("a scanner", "198.51.100.5", fmt.Sprintf("/admin%d", i))
		silent("a visitor's stray requests", "203.0.113.7", fmt.Sprintf("/asset%d.css", i))
	}
	if out := e.ok("ban"); !strings.Contains(out, "198.51.100.5 ") || !strings.Contains(out, "addresses that aren't there") || strings.Contains(out, "203.0.113.7") {
		t.Errorf("the scanner is banned, the visitor who holds a link isn't:\n%s", out)
	}

	// a range by hand
	e.ok("ban", "192.0.2.0/24", "-e", "1h")
	time.Sleep(1100 * time.Millisecond)
	silent("a banned range", "192.0.2.200", link(c))
	if _, errs, code := e.run("unban", "192.0.2.200"); code == 0 && errs == "" {
		if out, _, code := e.run("unban", "192.0.2.200"); code != 1 || !strings.Contains(out, "tshare unban 192.0.2.0/24") {
			t.Errorf("one address of a banned range: exit %d %q", code, out)
		}
	}
	if _, errs, code := e.run("ban", "203.0.113.1", "0.0.0.0/0"); code == 0 || !strings.Contains(errs, "nothing banned") || strings.Contains(e.ok("ban"), "203.0.113.1 ") {
		t.Errorf("one bad range among good ones bans nobody: exit %d %s", code, errs)
	}

	if ok, line := e.doctorSays(); !ok || line != "get no answer (share "+g.ID+" sees to it)" {
		t.Errorf("doctor should say so: %v %q", ok, line)
	}

	// the root changes hands: a --root share takes it, and the guard comes back
	e.file("site/index.html", "<!doctype html>ROOT")
	root := e.share("--root", filepath.Join(e.work, "site"))
	if code, body := ask("203.0.113.9", "/"); status(code, body) != "200 <!doctype html>ROOT" {
		t.Errorf("a --root share while the guard is there: %d %q", code, body)
	}
	silent("a scanner at a public site", "203.0.113.9", "/wp-login.php")
	time.Sleep(guardTick + 500*time.Millisecond) // the guard has looked, and left it alone
	if code, _ := ask("203.0.113.9", "/"); code != 200 {
		t.Errorf("the guard took the root from a share: %d", code)
	}
	e.ok("rm", root.ID)
	expect(t, "the guard after the --root share", e.guardLine(), first)
	// killed, the guard has the root before anybody clears up: rm leaves it there
	root = e.share("--root", filepath.Join(e.work, "site"))
	syscall.Kill(root.PID, syscall.SIGKILL)
	expect(t, "the guard after a --root share that was killed", e.guardLine(), first)
	e.ok("rm", root.ID)
	expect(t, "the guard after its rm", e.guardLine(), first)
	silent("a wrong address, after all that", "203.0.113.2", "/nope")

	// all gone together: nothing is left mounted, whoever goes last
	d := e.share("--no-lan", e.file("d.txt", "in d"))
	e.ok("rm", b.ID, c.ID, d.ID)
	expect(t, "mounts after the last share", strings.TrimSpace(e.recorded("mounts")), "")
}

// The guard keeps away from a root that is the owner's own, and leaves none
// behind when its share is killed and cleared away.
func TestE2EGuardLeavesOthersAlone(t *testing.T) {
	e := newEnv(t)
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	theirs := "serve 443 / " + other.URL
	mounts := filepath.Join(e.fakes, "mounts")
	os.WriteFile(mounts, []byte(theirs+"\n"), 0o600)
	r := e.share("--no-lan", "-t", e.file("a.txt", "a"))
	time.Sleep(time.Second)
	if m := e.recorded("mounts"); !strings.Contains(m, theirs+"\n") || strings.Count(m, " 443 / ") != 1 {
		t.Errorf("the owner's root should stay: %q", m)
	}
	if ok, line := e.doctorSays(); ok || !strings.HasPrefix(line, "go to "+other.URL) {
		t.Errorf("doctor should say where they go: %v %q", ok, line)
	}
	e.ok("rm", r.ID)
	expect(t, "the owner's root after the share", strings.TrimSpace(e.recorded("mounts")), theirs)

	os.WriteFile(mounts, nil, 0o600)
	r = e.share("--no-lan", "-t", e.file("a.txt", "a"))
	if l := e.guardLine(); !strings.HasPrefix(l, "serve ") {
		t.Errorf("beside a tailnet-only link the guard is tailnet-only too: %q", l)
	}
	syscall.Kill(r.PID, syscall.SIGKILL)
	eventually(t, "the share to die", 5*time.Second, func() bool { return !alive(r.PID) })
	if out := e.ok("cleanup"); !strings.Contains(out, "dead mount https://"+fakeHost+"/ ") {
		t.Errorf("cleanup should know the guard's mount for tshare's own:\n%s", out)
	}
	expect(t, "mounts after cleanup", strings.TrimSpace(e.recorded("mounts")), "")
	r = e.share("--no-lan", e.file("a.txt", "a"))
	e.guardLine()
	syscall.Kill(r.PID, syscall.SIGKILL)
	eventually(t, "the share to die", 5*time.Second, func() bool { return !alive(r.PID) })
	e.ok("rm", r.ID)
	expect(t, "mounts after rm of a killed share", strings.TrimSpace(e.recorded("mounts")), "")
	e.share("--no-lan", e.file("a.txt", "a"))
	e.share("--no-lan", e.file("b.txt", "b"))
	e.guardLine()
	e.ok("panic")
	expect(t, "mounts after panic", strings.TrimSpace(e.recorded("mounts")), "")
}
