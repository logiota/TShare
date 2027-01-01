//go:build unix && e2e && !noios

package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// a stand-in Xcode. What it knows is in files under FAKE_DIR/ios:
//
//	here        the iPhone is on this network, and answers
//	locked      …and is locked
//	signed-out  Xcode has no Apple ID
//	full        the iPhone has three self-built apps already
//	installed   "<app's version> <its signature>", a line per install
//	announced   the arguments of the dns-sd that stands in for the iPhone
//	log         what remotepairingd logs

const (
	fakeUDID   = "00008130-00FAKE0000000001"
	fakeTeam   = "TEAM123456"
	fakeBundle = "com.example.demo"
)

var _ = func() bool {
	for role, do := range map[string]func(string, []string) int{"xcrun": fakeXcrun, "xcodebuild": fakeXcodebuild, "codesign": fakeCodesign,
		"plutil": fakePlutil, "defaults": fakeDefaults, "security": fakeSecurity, "dns-sd": fakeDNSSD, "log": fakeLog, "caffeinate": fakeCaffeinate,
		"pkill": func(string, []string) int { return 0 }} {
		fakeRoles[role] = func(dir string, args []string) int { return do(filepath.Join(dir, "ios"), args) }
	}
	return true
}()

func there(dir, file string) bool { _, err := os.Stat(filepath.Join(dir, file)); return err == nil }

func appendLine(file, line string) {
	f, _ := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	fmt.Fprintln(f, line)
	f.Close()
}

func after(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func fakeXcrun(dir string, args []string) int {
	if args[0] == "--find" {
		return 0
	}
	args = args[1:] // devicectl
	result := map[string]any{}
	switch strings.Join(args[:2], " ") {
	case "list devices":
		result["devices"] = []any{map[string]any{"hardwareProperties": map[string]any{"udid": fakeUDID}, "deviceProperties": map[string]any{"name": "Pocket"},
			"connectionProperties": map[string]any{"pairingState": "paired", "potentialHostnames": []string{"localhost.coredevice.local"}}}}
	case "device info", "device install":
		if err := fakeReach(dir); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			return 1
		}
		if args[1] == "info" {
			result["passcodeRequired"] = there(dir, "locked")
			break
		}
		if there(dir, "full") {
			fmt.Fprintln(os.Stderr, "ERROR: This device has reached the maximum number of installed apps using a free developer profile")
			return 1
		}
		app := args[len(args)-5] // before --timeout n --json-output f
		version, _ := os.ReadFile(filepath.Join(app, "version"))
		sig, _ := os.ReadFile(filepath.Join(app, "sig"))
		appendLine(filepath.Join(dir, "installed"), string(version)+" "+string(sig))
	}
	b, _ := json.Marshal(map[string]any{"result": result})
	os.WriteFile(after(args, "--json-output"), b, 0o600)
	return 0
}

// fakeReach is Xcode's way to the iPhone: on this network, or by whatever is
// announced there in its place. First the control connection, which answers with
// the port of a tunnel; that goes into the log, and is connected to at once.
func fakeReach(dir string) error {
	if there(dir, "here") {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "announced"))
	if err != nil {
		return fmt.Errorf("the device isn't here")
	}
	f := strings.Fields(string(b)) // -i lo0 -P <instance> _remotepairing._tcp local <port> <host> <ip> <txt…>
	if len(f) < 10 || f[3] != "F4KE-1NSTANCE" || f[9] != "identifier=F4KE" {
		return fmt.Errorf("that isn't how the iPhone announces itself: %s", b)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(f[8], f[6]), time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	io.WriteString(c, "RPPairing\x00\x02{}")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var port int
	if _, err := fmt.Fscanf(c, "RPPairing%d\n", &port); err != nil {
		return fmt.Errorf("the control connection: %v", err)
	}
	line, _ := json.Marshal(map[string]string{"eventMessage": fmt.Sprintf("Got tunnel endpoint: '%s%%lo0:%d'", f[8], port)})
	appendLine(filepath.Join(dir, "log"), string(line))
	t, err := net.DialTimeout("tcp", net.JoinHostPort(f[8], strconv.Itoa(port)), time.Second)
	if err != nil {
		return fmt.Errorf("no tunnel: %v", err)
	}
	defer t.Close()
	io.WriteString(t, "ping\n")
	t.SetReadDeadline(time.Now().Add(3 * time.Second))
	if s, _ := bufio.NewReader(t).ReadString('\n'); s != "pong\n" {
		return fmt.Errorf("the tunnel said %q", s)
	}
	return nil
}

func fakeDNSSD(dir string, args []string) int {
	if args[0] == "-Z" {
		if there(dir, "here") {
			fmt.Println("F4KE-1NSTANCE._remotepairing._tcp  SRV 0 0 49152 localhost. ; Replace with unicast FQDN")
			fmt.Println(`F4KE-1NSTANCE._remotepairing._tcp  TXT "identifier=F4KE" "ver=1"`)
		}
		time.Sleep(time.Minute)
		return 0
	}
	os.WriteFile(filepath.Join(dir, "announced"), []byte(strings.Join(args, " ")), 0o600)
	time.Sleep(time.Minute)
	return 0
}

func fakeLog(dir string, args []string) int {
	file := filepath.Join(dir, "log")
	fi, _ := os.Stat(file)
	at := int64(0)
	if fi != nil {
		at = fi.Size()
	}
	fmt.Println("Filtering the log data using " + args[len(args)-1])
	for i := 0; i < 6000; i++ {
		if b, _ := os.ReadFile(file); int64(len(b)) > at {
			os.Stdout.Write(b[at:])
			at = int64(len(b))
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0
}

func fakeCaffeinate(dir string, args []string) int {
	cmd := exec.Command(args[1], args[2:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if cmd.Run() != nil {
		return 1
	}
	return 0
}

// makeApp is a signed app: its version is what its source said, its signature a
// number of its own, good for a week.
func makeApp(app, id, version string) {
	os.MkdirAll(app, 0o755)
	os.WriteFile(filepath.Join(app, "Info.plist"), []byte("<key>CFBundleIdentifier</key><string>"+id+"</string><key>CFBundleName</key><string>Demo</string>"), 0o644)
	os.WriteFile(filepath.Join(app, "version"), []byte(version), 0o644)
	os.WriteFile(filepath.Join(app, "sig"), []byte("sig-"+randToken(6)), 0o644)
	os.WriteFile(filepath.Join(app, "embedded.mobileprovision"), fakeProfile(id, time.Now().Add(7*24*time.Hour)), 0o644)
}

func fakeProfile(id string, until time.Time) []byte {
	return []byte("\x30\x82junk<?xml version=\"1.0\"?><plist><dict><key>TeamIdentifier</key>\n<array>\n<string>" + fakeTeam + "</string></array>" +
		"<key>ExpirationDate</key>\n<date>" + until.UTC().Format(time.RFC3339) + "</date><key>Entitlements</key><dict><key>application-identifier</key>\n<string>" +
		fakeTeam + "." + id + "</string></dict><key>ProvisionedDevices</key>\n<array>\n<string>" + fakeUDID + "</string>\n</array></dict></plist>junk")
}

func fakeXcodebuild(dir string, args []string) int {
	all := strings.Join(args, " ")
	appendLine(filepath.Join(dir, "builds"), all)
	if strings.Contains(all, "-list -json") {
		fmt.Println(`note: something first` + "\n" + `{"project":{"name":"Demo","schemes":["Demo"]}}`)
		return 0
	}
	if there(dir, "signed-out") {
		fmt.Println("error: No Accounts: Add a new account in Accounts settings.")
		return 65
	}
	if i := strings.Index(all, "SYMROOT="); i >= 0 { // the stub, for its profile
		out := strings.Fields(all[i:])[0][len("SYMROOT="):]
		proj, _ := os.ReadFile(filepath.Join(after(args, "-project"), "project.pbxproj"))
		id := regexp.MustCompile(`PRODUCT_BUNDLE_IDENTIFIER = "([^"]+)"`).FindSubmatch(proj)
		if id == nil || !strings.Contains(string(proj), fakeTeam) {
			return 65
		}
		makeApp(filepath.Join(out, "Release-iphoneos", "Stub.app"), string(id[1]), "stub")
		return 0
	}
	version, _ := os.ReadFile("version")
	if strings.HasPrefix(string(version), "broken") {
		fmt.Println("main.swift:1:1: error: cannot find 'demo' in scope")
		return 65
	}
	makeApp(filepath.Join(after(args, "-derivedDataPath"), "Build", "Products", "Release-iphoneos", "Demo.app"), fakeBundle, string(version))
	return 0
}

func fakeCodesign(dir string, args []string) int {
	app, all := args[len(args)-1], strings.Join(args, " ")
	switch {
	case strings.HasPrefix(all, "--verify --strict"):
		if _, err := os.Stat(filepath.Join(app, "sig")); err != nil || !there(app, "version") {
			fmt.Fprintln(os.Stderr, "code object is not signed at all")
			return 1
		}
	case strings.HasPrefix(all, "-d --entitlements"):
		fmt.Print("<plist><dict/></plist>")
	case strings.HasPrefix(all, "-d --extract-certificates="):
		os.WriteFile(strings.TrimPrefix(args[1], "--extract-certificates=")+"0", []byte("a certificate"), 0o600)
	case strings.HasPrefix(all, "--force --sign "):
		os.WriteFile(filepath.Join(app, "sig"), []byte("again-"+args[2][:8]), 0o644)
	}
	return 0
}

func fakePlutil(dir string, args []string) int {
	if args[0] != "-extract" { // the login agent's plist, checked with the real one
		return fakeCaffeinate(dir, append([]string{"-i", "/usr/bin/plutil"}, args...))
	}
	if args[len(args)-1] == "-" {
		io.Copy(os.Stdout, os.Stdin)
		return 0
	}
	b, _ := os.ReadFile(args[len(args)-1])
	m := regexp.MustCompile("<key>" + args[1] + "</key><string>([^<]*)</string>").FindSubmatch(b)
	if m == nil {
		return 1
	}
	fmt.Println(string(m[1]))
	return 0
}

func fakeDefaults(dir string, args []string) int {
	if there(dir, "signed-out") {
		fmt.Print(`{"IDE.Identifiers.Prod":[]}`)
	} else {
		fmt.Print(`{"IDE.Identifiers.Prod":["somebody"]}`)
	}
	return 0
}

func fakeSecurity(dir string, args []string) int {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Apple Development: x", OrganizationalUnit: []string{fakeTeam}}, NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	return 0
}

// ---------------------------------------------------------------------------
// a stand-in iPhone, reached at ::1 as if over the tailnet

type fakePhone struct {
	port int
	mu   sync.Mutex
	next int
	lns  []net.Listener
	pong int
}

func newFakePhone(t *testing.T) *fakePhone {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no ::1 on this machine")
	}
	p := &fakePhone{port: ln.Addr().(*net.TCPAddr).Port, next: 40000 + os.Getpid()%9000}
	p.lns = append(p.lns, ln)
	t.Cleanup(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, ln := range p.lns {
			ln.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 9)
				if io.ReadFull(c, b); string(b) == "RPPairing" {
					fmt.Fprintf(c, "RPPairing%d\n", p.tunnel())
					io.Copy(io.Discard, c)
				}
			}()
		}
	}()
	return p
}

// tunnel opens the next port, two up from the last as the real one's are.
func (p *fakePhone) tunnel() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		p.next += 2
		ln, err := net.Listen("tcp6", "[::1]:"+strconv.Itoa(p.next))
		if err != nil {
			continue
		}
		p.lns = append(p.lns, ln)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				if s, _ := bufio.NewReader(c).ReadString('\n'); s == "ping\n" {
					io.WriteString(c, "pong\n")
					p.mu.Lock()
					p.pong++
					p.mu.Unlock()
				}
				c.Close()
			}
		}()
		return p.next
	}
}

// ---------------------------------------------------------------------------

// aMac is an install with the stand-in Xcode, in a hurry.
func aMac(t *testing.T) *env {
	if runtime.GOOS != "darwin" {
		t.Skip("iPhone apps take a Mac")
	}
	e := newEnv(t)
	e.vars = append(e.vars, "TSHARE_IOS_TICK=200ms", "TSHARE_IOS_PATIENCE=4s", "TSHARE_IOS_LAN=lo0=127.0.0.1", "DEVELOPER_DIR=/fake")
	os.MkdirAll(filepath.Join(e.fakes, "ios"), 0o755)
	t.Cleanup(func() {
		b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "ios", "lock"))
		if pid, _ := strconv.Atoi(string(b)); pid > 0 && alive(pid) {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	return e
}

func (e *env) xcode(file string, on bool) {
	if p := filepath.Join(e.fakes, "ios", file); on {
		os.WriteFile(p, nil, 0o600)
	} else {
		os.Remove(p)
	}
}

func (e *env) installed() []string {
	b, _ := os.ReadFile(filepath.Join(e.fakes, "ios", "installed"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (e *env) iosLog() string {
	b, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "logs", "ios.log"))
	return string(b)
}

// opensFor is how long the app on the iPhone opens, as this Mac knows it.
func (e *env) opensFor() time.Duration {
	var st struct {
		Apps []struct {
			Until time.Time `json:"opens_until"`
		}
	}
	out, _, _ := e.run("ios", "--json")
	if json.Unmarshal([]byte(out), &st); len(st.Apps) != 1 {
		return 0
	}
	return time.Until(st.Apps[0].Until)
}

// age makes what this Mac knows of the app say that it opens for only so long.
func (e *env) age(left time.Duration) {
	e.t.Helper()
	files, _ := filepath.Glob(filepath.Join(e.home, ".tshare", "ios", "shared", "*", "apps", fakeBundle, "app.json"))
	for _, file := range files {
		var c iosCard
		b, _ := os.ReadFile(file)
		json.Unmarshal(b, &c)
		c.Until, c.Installed.Until = time.Now().Add(left), time.Now().Add(left)
		if c.Installed.At.IsZero() {
			c.Installed.Until = time.Time{}
		}
		b, _ = json.Marshal(c)
		if c.Dir != "" {
			os.WriteFile(filepath.Join(filepath.Dir(file), c.Dir, c.File, "embedded.mobileprovision"), fakeProfile(fakeBundle, c.Until), 0o644)
		}
		os.WriteFile(file, b, 0o600)
	}
}

func (e *env) project(version string) string {
	dir := filepath.Join(e.work, "Demo")
	os.MkdirAll(filepath.Join(dir, "Demo.xcodeproj"), 0o755)
	os.WriteFile(filepath.Join(dir, "version"), []byte(version), 0o644)
	return dir
}

func (e *env) waitInstalled(n int, last string) {
	e.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if in := e.installed(); len(in) >= n && strings.HasPrefix(in[len(in)-1], last) && e.opensFor() > 3*24*time.Hour {
			return // and it has been written down
		}
	}
	e.t.Fatalf("install %d should be %q: %q\n%s\n%s", n, last, e.installed(), e.iosLog(), e.ok("ios"))
}

// An app is added from its project, and from then on kept signed: from its
// current source, or without it when that doesn't build; and when Xcode is
// signed out, everybody hears why, and it goes on once that is right.
func TestE2EIPhoneKeepsAnAppSigned(t *testing.T) {
	t.Parallel()
	e := aMac(t)
	if out := e.ok("ios"); !strings.Contains(out, "tshare ios add") {
		t.Errorf("with no app it should say how to begin:\n%s", out)
	}
	if there(e.home, ".tshare/ios/here/id") {
		t.Error("looking should leave nothing behind")
	}
	e.xcode("here", true)
	dir := e.project("one")
	if out := e.ok("ios", "add", dir); !strings.Contains(out, "✓ Demo is on the iPhone, and opens until") {
		t.Fatalf("ios add: %s", out)
	}
	e.waitInstalled(1, "one sig-")
	if out := e.ok("ios"); !strings.Contains(out, "Demo  opens until") || !strings.Contains(out, "Pocket") {
		t.Errorf("tshare ios: %s", out)
	}
	if out, _, _ := e.run("doctor"); !strings.Contains(out, "✓ iPhone apps: 1 kept signed") {
		t.Errorf("doctor: %s", out)
	}

	// it runs out in two days: a new one, from the source as it is now
	os.WriteFile(filepath.Join(dir, "version"), []byte("two"), 0o644)
	time.Sleep(time.Second)
	if n := len(e.installed()); n != 1 {
		t.Fatalf("nothing is due yet, and %d were installed\n%s", n, e.iosLog())
	}
	e.age(48 * time.Hour)
	e.waitInstalled(2, "two sig-")

	// the source is broken: what is installed is signed anew
	os.WriteFile(filepath.Join(dir, "version"), []byte("broken"), 0o644)
	e.age(48 * time.Hour)
	e.waitInstalled(3, "two again-")
	if log := e.iosLog(); !strings.Contains(log, "cannot find 'demo' in scope") {
		t.Errorf("the log should say why it didn't build:\n%s", log)
	}

	// Xcode is signed out: nothing is tried, and why is said everywhere
	os.WriteFile(filepath.Join(dir, "version"), []byte("three"), 0o644)
	e.xcode("signed-out", true)
	builds := e.recorded("ios/builds")
	e.age(20 * time.Hour)
	eventually(t, "the trouble to be told", 10*time.Second, func() bool { return strings.Contains(e.ok("ios"), "Xcode is signed out") })
	if out, _, _ := e.run("doctor"); !strings.Contains(out, "✗ iPhone apps") || !strings.Contains(out, "Settings › Apple Accounts") {
		t.Errorf("doctor: %s", out)
	}
	if out := e.ok("computers"); !strings.Contains(out, "⚠ Demo opens until") || !strings.Contains(out, "⚠ Xcode is signed out of your Apple ID") {
		t.Errorf("computers: %s", out)
	}
	eventually(t, "a notification", 5*time.Second, func() bool {
		return strings.Contains(e.recorded("osascript")+e.recorded("notify-send"), "Xcode is signed out")
	})
	if now := e.recorded("ios/builds"); now != builds {
		t.Errorf("signed out, nothing can be built:\n%s", now[len(builds):])
	}
	e.xcode("signed-out", false)
	e.waitInstalled(4, "three sig-")
	eventually(t, "the trouble to be over", 5*time.Second, func() bool { return !strings.Contains(e.ok("ios"), "signed out") })

	// by hand, and no more
	if out := e.ok("ios", "renew", "demo"); !strings.Contains(out, "installing…") {
		t.Errorf("renew should say each step:\n%s", out)
	}
	if out := e.ok("ios", "remove", "Demo"); !strings.Contains(out, "stays on the iPhone") || !strings.Contains(e.ok("ios"), "no iPhone app yet") {
		t.Errorf("remove: %s", out)
	}
}

// An install script of your own hands its app over with one line, and is what
// builds it from then on.
func TestE2EIPhoneFromAnInstallScript(t *testing.T) {
	t.Parallel()
	e := aMac(t)
	e.xcode("here", true)
	app := filepath.Join(e.work, "out", "Demo.app")
	makeApp(app, fakeBundle, "by hand")
	script := filepath.Join(e.work, "install.sh")
	os.WriteFile(script, []byte("#!/bin/sh\n[ \"$BUILD_ONLY\" = 1 ] && [ \"$TEAM\" = "+fakeTeam+" ] && [ \"$DEVICE\" = "+fakeUDID+" ] || exit 1\n"+
		"cd \"$(dirname \"$0\")\" && printf scripted > version && xcodebuild -derivedDataPath \"$PWD/dd\" && mkdir -p out && rm -rf out/Demo.app && mv dd/Build/Products/Release-iphoneos/Demo.app out/\n"), 0o755)
	if out := e.ok("ios", "record", app, fakeUDID, script); !strings.Contains(out, "Demo is kept signed") {
		t.Errorf("record: %s", out)
	}
	if out := e.ok("ios", "record", app, fakeUDID, script); out != "" {
		t.Errorf("the next time there is nothing to say: %q", out)
	}
	e.age(48 * time.Hour)
	e.waitInstalled(1, "scripted")
}

// The iPhone is elsewhere: tshare stands in for it here, and passes Xcode's
// tools on to it over Tailscale; when it is done, nothing is left of that.
func TestE2EIPhoneThroughTailscale(t *testing.T) {
	t.Parallel()
	e := aMac(t)
	e.xcode("here", true)
	e.ok("ios", "add", e.project("one"))
	e.waitInstalled(1, "one")

	e.xcode("here", false)
	phone := newFakePhone(t)
	file := filepath.Join(e.home, ".tshare", "ios", "phones.json")
	var phones map[string]iPhone
	b, _ := os.ReadFile(file)
	json.Unmarshal(b, &phones)
	p := phones[fakeUDID]
	if p.Instance != "F4KE-1NSTANCE" || p.Port != 49152 || len(p.TXT) != 2 {
		t.Fatalf("what was learned of the iPhone while it was here: %+v", p)
	}
	if _, errs, code := e.run("ios", "bridge"); code == 0 || !strings.Contains(errs, "turn Tailscale on there") {
		t.Errorf("with no tailnet address it should say what to do: %d %s", code, errs)
	}
	p.Addr, p.Port, p.Tailnet, p.Chosen = "::1", phone.port, "pocket", true
	phones[fakeUDID] = p
	b, _ = json.Marshal(phones)
	os.WriteFile(file, b, 0o600)

	os.WriteFile(filepath.Join(e.work, "Demo", "version"), []byte("far"), 0o644)
	e.age(48 * time.Hour)
	e.waitInstalled(2, "far")
	if log := e.iosLog(); !strings.Contains(log, "Pocket is being reached through Tailscale (pocket)") {
		t.Errorf("the log should say how it was reached:\n%s", log)
	}
	eventually(t, "the stand-in to be gone", 5*time.Second, func() bool { return !there(e.home, ".tshare/ios/herald") })
	announced := strings.Fields(e.recorded("ios/announced"))
	if c, err := net.DialTimeout("tcp", net.JoinHostPort(announced[8], announced[6]), time.Second); err == nil {
		c.Close()
		t.Error("the stand-in's port should be closed again")
	}

	// a command of your own, with the iPhone within its reach for as long
	if out, errs, code := e.run("ios", "bridge", "--", "sh", "-c", "xcrun devicectl device info lockState --json-output /dev/null && echo reached; exit 7"); code != 7 || !strings.Contains(out, "reached") {
		t.Errorf("bridge -- command: %d %s%s", code, out, errs)
	}
	// and an iPhone that is off says so
	for _, ln := range phone.lns[:1] {
		ln.Close()
	}
	os.Remove(filepath.Join(e.fakes, "ios", "announced"))
	if _, errs, code := e.run("ios", "bridge"); code == 0 || !strings.Contains(errs, "doesn't answer over Tailscale") {
		t.Errorf("an iPhone that is off: %d %s", code, errs)
	}
}
