//go:build unix

package main

// Tests for the core alone: they use nothing outside main.go, so `go test`
// works in a main.go-only build too.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testSetup runs before any test, after HOME is swapped; what each returns
// runs after them all. The end-to-end tests use it to build the binary.
var testSetup []func() (teardown func())

// standIns replace the system tools a test could otherwise reach for real:
// launchctl would load or unload the user's actual login agent (a fake HOME
// doesn't fence off launchd), tailscale would change their real Funnel mounts,
// and the rest pop notifications, windows or the clipboard. Each records its
// arguments in $HOME/.calls/<tool> and succeeds; tailscale fails, because a
// unit test has no tailnet. The end-to-end tests put their own fakes first.
var standIns = map[string]string{
	"launchctl": "0", "osascript": "0", "notify-send": "0", "open": "0", "xdg-open": "0",
	"pbcopy": "0", "xclip": "0", "wl-copy": "0", "tailscale": "1",
	// and whatever would reach the real Xcode, an iPhone or this network
	"xcrun": "1", "xcodebuild": "1", "security": "1", "defaults": "1", "dns-sd": "1", "pkill": "1",
}

// TestMain gives every test run its own throwaway HOME, so no test can read or
// write the real ~/.tshare, and the stand-ins above in front of the real tools.
// Go's own folders default to places under HOME, so they're pinned first:
// builds made during tests keep the real cache.
func TestMain(m *testing.M) {
	if os.Getenv("GOCACHE") == "" {
		if d, err := os.UserCacheDir(); err == nil {
			os.Setenv("GOCACHE", filepath.Join(d, "go-build"))
		}
	}
	if os.Getenv("GOENV") == "" {
		if d, err := os.UserConfigDir(); err == nil {
			os.Setenv("GOENV", filepath.Join(d, "go", "env"))
		}
	}
	if os.Getenv("GOPATH") == "" {
		if d, err := os.UserHomeDir(); err == nil {
			os.Setenv("GOPATH", filepath.Join(d, "go"))
		}
	}
	home, err := os.MkdirTemp("", "tshare-test-home-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv("HOME", home)
	bin := filepath.Join(home, ".bin")
	os.MkdirAll(filepath.Join(home, ".calls"), 0o700)
	os.MkdirAll(bin, 0o700)
	for tool, code := range standIns {
		script := "#!/bin/sh\necho \"$*\" >> \"" + filepath.Join(home, ".calls", tool) + "\"\nexit " + code + "\n"
		os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o700)
	}
	os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	os.Setenv("TAILSCALE", filepath.Join(bin, "tailscale"))
	// Reticulum: never this machine's rnsd, never a broadcast on the LAN —
	// a test names its interfaces or gets an error.
	os.Setenv("TSHARE_RNS_SHARED", "127.0.0.1:1")
	os.Setenv("TSHARE_RNS_NO_DEFAULTS", "1")
	var teardowns []func()
	for _, setup := range testSetup {
		teardowns = append(teardowns, setup())
	}
	code := m.Run()
	if dir := os.Getenv("TSHARE_TEST_CALLS"); dir != "" { // to see which tools tests use
		os.RemoveAll(dir)
		os.Rename(filepath.Join(home, ".calls"), dir)
	}
	for _, teardown := range teardowns {
		teardown()
	}
	os.RemoveAll(home)
	os.Exit(code)
}

func TestTestsNeverTouchTheRealMachine(t *testing.T) {
	home, _ := os.UserHomeDir()
	if !strings.Contains(filepath.Base(home), "tshare-test-home-") || !strings.HasPrefix(stateDir(), home) {
		t.Fatalf("tests must not use the real home: HOME=%s, state in %s", home, stateDir())
	}
	for tool := range standIns {
		if p, err := exec.LookPath(tool); err != nil || !strings.HasPrefix(p, home) {
			t.Errorf("%s resolves to %q, not the stand-in", tool, p)
		}
	}
	if ts, _ := tailscaleBin(""); !strings.HasPrefix(ts, home) {
		t.Errorf("tailscale resolves to %q, not the stand-in", ts)
	}
}

// answerTo is what a handler answers to a request. Where it answers nothing at
// all and the connection just ends, the code is 0.
func answerTo(h http.Handler, req *http.Request) (rec *httptest.ResponseRecorder) {
	rec = httptest.NewRecorder()
	defer func() {
		if e := recover(); e == http.ErrAbortHandler {
			rec.Code = 0
		} else if e != nil {
			panic(e)
		}
	}()
	h.ServeHTTP(rec, req)
	return rec
}

func TestBuiltinEngine(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	os.WriteFile(filepath.Join(root, "readme.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET"), 0o644)
	os.WriteFile(filepath.Join(outside, "x.txt"), []byte("outside"), 0o644)
	os.Symlink(outside, filepath.Join(root, "escape"))
	root, _ = filepath.EvalSymlinks(root)

	h := builtinHandler(root, true, "tok", "pw", true)
	get := func(p string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		if auth {
			req.SetBasicAuth("", "pw")
		}
		return answerTo(h, req)
	}
	if rec := get("/tok/readme.txt", true); rec.Code != 200 || rec.Body.String() != "hello" {
		t.Errorf("file: %d %q", rec.Code, rec.Body.String())
	}
	if rec := get("/tok/", true); !strings.Contains(rec.Body.String(), "readme.txt") || strings.Contains(rec.Body.String(), ".env") {
		t.Errorf("listing must show files and hide dotfiles: %s", rec.Body.String())
	}
	if rec := get("/tok/sub", true); rec.Code != 301 || rec.Header().Get("Location") != "sub/" {
		t.Errorf("a folder without its slash should redirect relatively: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for name, p := range map[string]string{
		"dotfile":                  "/tok/.env",
		"symlink out of the share": "/tok/escape/x.txt",
		"traversal":                "/tok/../../" + filepath.Base(outside) + "/x.txt",
	} {
		if rec := get(p, true); rec.Code != 404 {
			t.Errorf("%s: got %d, want 404", name, rec.Code)
		}
	}
	if rec := get("/readme.txt", true); rec.Code != 0 || rec.Body.Len() != 0 {
		t.Errorf("no token on a direct hit: got %d %q, want no answer", rec.Code, rec.Body)
	}
	if rec := get("/tok/readme.txt", false); rec.Code != 401 {
		t.Errorf("no password: got %d, want 401", rec.Code)
	}
	if rec := get("/tok/readme.txt", true); rec.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Error("served files must be sandboxed")
	}

	file := builtinHandler(filepath.Join(root, "readme.txt"), false, "tok", "", false)
	rec := httptest.NewRecorder()
	file.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/anything", nil)) // as tailscaled delivers it
	if rec.Body.String() != "hello" {
		t.Errorf("a file share serves its file at any path: %q", rec.Body.String())
	}
}

func TestCoreShareControl(t *testing.T) {
	for _, id := range []string{"all", "--all", "-a", "", "../x", "a b"} {
		if err := stopShare(id); err == nil {
			t.Errorf("stopShare(%q) must refuse", id)
		}
	}
	for i := 0; i < 2000; i++ { // 1 id in 64 used to start with "-"
		if id := randID(); len(id) != 6 || id[0] == '-' || !shareIDRe.MatchString(id) {
			t.Fatalf("randID() = %q: ids must be 6 characters, never dash-first, and stoppable", id)
		}
	}
	if !shareIDRe.MatchString("-vpw1X") {
		t.Error("an id minted before randID (dash-first) must still be accepted, so it can be stopped")
	}
	got := strings.Join(insertArgs([]string{"-p", "x", "file"}, "-b"), " ")
	if got != "-b -p x file" {
		t.Errorf("insertArgs on a bare share = %q", got)
	}
	if expandHome("~/x") == "~/x" {
		t.Error("expandHome should expand ~/")
	}
}
