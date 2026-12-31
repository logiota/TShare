//go:build unix && !noios

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// reaching an iPhone that isn't on this network
//
// Xcode's tools find an iPhone with Bonjour, which stays on the local network,
// and then tie the connection to the network they found it on. So its tailnet
// address alone is no use to them. What works is to stand in for the iPhone
// here: announce it on this network with this Mac's own address, and pass on
// whatever Xcode's tools send there to the iPhone, over Tailscale.
//
//	devicectl → remotepairingd ─(this Mac's address)→ tshare ─(Tailscale)→ iPhone
//
// Pairing, its check and the encryption stay between Apple's two ends; tshare
// passes bytes on and can't read them. Two connections are needed:
//
//   - the control connection, to a port tshare picks, since the announcement
//     names it;
//   - a tunnel for each piece of work, to a port the iPhone picks anew each
//     time and tells only remotepairingd, which connects within milliseconds.
//     Its log says which port that is. The first one is always missed; ports
//     are given out in order, so the next ones are opened ahead of time.
//
// The stand-in is up only while something is being installed (or for as long as
// `tshare ios bridge` runs), and takes connections from this Mac alone.
//
// The method, and what is known of Apple's side of it, comes from others who
// did it first: RoamRun (github.com/mh-mobile/RoamRun) and Kevin Paterson.

// iPhone is what is known of a paired iPhone, from when it was on this network.
type iPhone struct {
	UDID string    `json:"udid"`
	Name string    `json:"name"`           // as it calls itself
	Seen time.Time `json:"seen,omitempty"` // last on this network

	// how it announces itself for Xcode, to do the same in its place
	Instance string   `json:"instance,omitempty"`
	Port     int      `json:"port,omitempty"`
	TXT      []string `json:"txt,omitempty"`

	// where it is on the tailnet
	Addr    string `json:"addr,omitempty"`
	Tailnet string `json:"tailnet,omitempty"` // its name there
	Chosen  bool   `json:"chosen,omitempty"`  // a person said so (tshare ios phone)
}

// canBridge says why it can't be reached over Tailscale, nil when it can be tried.
func (p iPhone) canBridge() error {
	switch {
	case p.Instance == "":
		return fmt.Errorf("%s hasn't been on this network since tshare began to look", p.Name)
	case p.Addr == "":
		return fmt.Errorf("tshare doesn't know %s on your tailnet yet: turn Tailscale on there while it is on this network", p.Name)
	}
	return nil
}

func loadIPhones() map[string]iPhone {
	m := map[string]iPhone{}
	if b, err := os.ReadFile(iosPath("phones.json")); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

func changeIPhones(change func(map[string]iPhone)) error {
	if err := os.MkdirAll(iosPath(), 0o700); err != nil {
		return err
	}
	return locked(iosPath("phones.json.lock"), func() error {
		m := loadIPhones()
		change(m)
		return writeJSON(iosPath("phones.json"), m)
	})
}

// ---------------------------------------------------------------------------
// Xcode's device tool

// devicectl runs `xcrun devicectl <args>` and decodes the result it writes into v.
func devicectl(limit time.Duration, v any, args ...string) error {
	f, err := os.CreateTemp("", "tshare-ios-*.json")
	if err != nil {
		return err
	}
	f.Close()
	defer os.Remove(f.Name())
	ctx, cancel := context.WithTimeout(context.Background(), limit+10*time.Second)
	defer cancel()
	args = append([]string{"devicectl"}, append(args, "--timeout", strconv.Itoa(int(limit.Seconds())), "--json-output", f.Name())...)
	cmd := exec.CommandContext(ctx, "xcrun", args...)
	cmd.Env = xcodeEnv()
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return &toolError{string(out), err}
	}
	if v == nil {
		return nil
	}
	b, err := os.ReadFile(f.Name())
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &struct{ Result any }{v})
}

// toolError keeps all a tool said, and shows the line that matters.
type toolError struct {
	out string
	err error
}

func (e *toolError) Error() string {
	for _, l := range strings.Split(e.out, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "ERROR:") || strings.Contains(l, " error: ") {
			return shortened(strings.TrimSpace(strings.TrimPrefix(l, "ERROR:")), 200)
		}
	}
	if s := strings.TrimSpace(e.out); s != "" {
		return shortened(s[strings.LastIndexByte(s, '\n')+1:], 200)
	}
	return e.err.Error()
}

func shortened(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// xcodeEnv points Xcode's tools at Xcode itself where only the command line
// tools are selected: those have no devicectl.
func xcodeEnv() []string {
	const xcode = "/Applications/Xcode.app/Contents/Developer"
	if os.Getenv("DEVELOPER_DIR") == "" && isDir(xcode) {
		return append(os.Environ(), "DEVELOPER_DIR="+xcode)
	}
	return os.Environ()
}

// pairedIPhone is an iPhone as Xcode knows it.
type pairedIPhone struct {
	HardwareProperties   struct{ UDID, DeviceType string }
	DeviceProperties     struct{ Name string }
	ConnectionProperties struct {
		PairingState, TunnelState string
		PotentialHostnames        []string
	}
}

func pairedIPhones() ([]pairedIPhone, error) {
	var r struct{ Devices []pairedIPhone }
	if err := devicectl(10*time.Second, &r, "list", "devices"); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(r.Devices, func(d pairedIPhone) bool {
		return d.ConnectionProperties.PairingState != "paired" || d.HardwareProperties.UDID == ""
	}), nil
}

// lockState asks the iPhone itself, so an answer means it can be worked with.
func lockState(udid string, limit time.Duration) (locked bool, err error) {
	var r struct{ PasscodeRequired bool }
	err = devicectl(limit, &r, "device", "info", "lockState", "--device", udid)
	return r.PasscodeRequired, err
}

// ---------------------------------------------------------------------------
// getting to know the iPhones on this network

// announced is how one iPhone announces itself for Xcode.
type announced struct {
	instance, host string
	port           int
	txt            []string
}

var (
	srvLine = regexp.MustCompile(`(?m)^(\S+)\._remotepairing\._tcp\s+SRV\s+\d+\s+\d+\s+(\d+)\s+(\S+?)\.?(?:\s|$)`)
	txtLine = regexp.MustCompile(`(?m)^(\S+)\._remotepairing\._tcp\s+TXT\s+(.*)$`)
	txtItem = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
)

// parseZone reads what `dns-sd -Z _remotepairing._tcp` prints.
func parseZone(zone string) (out []announced) {
	txt := map[string][]string{}
	for _, m := range txtLine.FindAllStringSubmatch(zone, -1) {
		txt[m[1]] = nil
		for _, i := range txtItem.FindAllStringSubmatch(m[2], -1) {
			txt[m[1]] = append(txt[m[1]], i[1])
		}
	}
	for _, m := range srvLine.FindAllStringSubmatch(zone, -1) {
		port, _ := strconv.Atoi(m[2])
		if len(txt[m[1]]) > 0 && port > 0 {
			out = append(out, announced{instance: m[1], host: m[3], port: port, txt: txt[m[1]]})
		}
	}
	return out
}

func listenForIPhones(wait time.Duration) []announced {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, "dns-sd", "-Z", "_remotepairing._tcp", "local")
	cmd.WaitDelay = time.Second
	out, _ := cmd.Output() // it ends only by being stopped
	return parseZone(string(out))
}

// learnIPhones takes down how each paired iPhone on this network announces
// itself, and where it is on the tailnet.
func learnIPhones() error {
	paired, err := pairedIPhones()
	if err != nil {
		return err
	}
	found := map[string]iPhone{}
	heard := listenForIPhones(min(3*time.Second, iosPatience/4))
	for _, d := range paired {
		p := iPhone{UDID: d.HardwareProperties.UDID, Name: d.DeviceProperties.Name}
		var at []announced
		for _, a := range heard {
			// Pocket.local here is Pocket.coredevice.local there
			if slices.ContainsFunc(d.ConnectionProperties.PotentialHostnames, func(h string) bool {
				return strings.EqualFold(strings.TrimSuffix(h, ".coredevice.local"), strings.TrimSuffix(a.host, ".local"))
			}) {
				at = append(at, a)
			}
		}
		if len(at) == 1 { // of two with one name nobody can say which is which
			p.Instance, p.Port, p.TXT, p.Seen = at[0].instance, at[0].port, at[0].txt, time.Now()
			p.Addr, p.Tailnet = onTailnet(at[0].host)
		}
		found[p.UDID] = p
	}
	return changeIPhones(func(m map[string]iPhone) {
		for id, p := range found {
			old := m[id]
			if p.Instance == "" { // not here now: what was known of it still holds
				old.UDID, old.Name = p.UDID, p.Name
				m[id] = old
				continue
			}
			if p.Addr == "" || old.Chosen {
				p.Addr, p.Tailnet, p.Chosen = old.Addr, old.Tailnet, old.Chosen
			}
			m[id] = p
		}
	})
}

// tailnetPhone is an iPhone or iPad as Tailscale knows it.
type tailnetPhone struct {
	OS, DNSName, CurAddr string
	TailscaleIPs         []string
	Online               bool
}

func (n tailnetPhone) name() string { name, _, _ := strings.Cut(n.DNSName, "."); return name }
func (n tailnetPhone) ip() string {
	for _, ip := range n.TailscaleIPs {
		if !strings.Contains(ip, ":") {
			return ip
		}
	}
	return ""
}

func tailnetPhones() (out []tailnetPhone) {
	bin, err := tsBin(defaultConfig())
	if err != nil {
		return nil
	}
	b, err := exec.Command(bin, "status", "--json").Output()
	if err != nil {
		return nil
	}
	var st struct{ Peer map[string]tailnetPhone }
	json.Unmarshal(b, &st)
	for _, p := range st.Peer {
		if (p.OS == "iOS" || p.OS == "iPadOS") && p.ip() != "" {
			out = append(out, p)
		}
	}
	return out
}

var pongVia = regexp.MustCompile(` via ([0-9.]+):\d+ `)

// onTailnet finds the iPhone called host on this network among the tailnet's:
// it is the one Tailscale reaches at that same address.
func onTailnet(host string) (addr, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupHost(ctx, host)
	bin, err := tsBin(defaultConfig())
	if len(ips) == 0 || err != nil {
		return "", ""
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range tailnetPhones() {
		if !p.Online {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			at, _, _ := net.SplitHostPort(p.CurAddr)
			if at == "" { // nothing passes between the two now, so make it
				out, _ := exec.Command(bin, "ping", "--c", "2", "--timeout", "3s", p.ip()).Output()
				if m := pongVia.FindStringSubmatch(string(out)); m != nil {
					at = m[1]
				}
			}
			if at != "" && slices.Contains(ips, at) {
				mu.Lock()
				addr, name = p.ip(), p.name()
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return addr, name
}

// answers reports whether the iPhone's pairing service is there, by its opening
// words: other things live in the same range of ports.
func (p iPhone) answers() bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(p.Addr, strconv.Itoa(p.Port)), 4*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	const magic = "RPPairing"
	hello := `{"message":{"plain":{"_0":{"request":{"_0":{"handshake":{"_0":{"hostOptions":{"attemptPairVerify":true},"wireProtocolVersion":19}}}}}}},"originatedBy":"host","sequenceNumber":0}`
	c.Write(append([]byte(magic), append([]byte{byte(len(hello) >> 8), byte(len(hello))}, hello...)...))
	b := make([]byte, len(magic))
	_, err = io.ReadFull(c, b)
	return err == nil && string(b) == magic
}

// ---------------------------------------------------------------------------
// the stand-in

type iosLink struct {
	phone  iPhone
	ifname string
	ip     string // this Mac's on that network
	port   int    // where the control connection comes in

	mu      sync.Mutex
	closed  bool
	open    map[int]net.Listener // the tunnels' ports
	conns   map[net.Conn]bool
	helpers []*exec.Cmd // log stream, dns-sd
	herald  *exec.Cmd   // dns-sd, which holds the announcement
	control atomic.Int64
}

// tunnelsAhead is how many ports are opened from the one the iPhone named: it
// gives them out in order, one or two for each tunnel.
const tunnelsAhead = 24

var tunnelAt = regexp.MustCompile(`Got tunnel endpoint: '([0-9.]+)(?:%[^' :]*)?:(\d+)'`)

// lanAddress is this Mac's address on the network it is on.
func lanAddress() (ifname, ip string, err error) {
	if name, ip, ok := strings.Cut(os.Getenv("TSHARE_IOS_LAN"), "="); ok { // for tests, which stay off the network
		return name, ip, nil
	}
	ifs, _ := net.Interfaces()
	rank := func(i net.Interface) int { // Wi-Fi or Ethernet, not a virtual machine's bridge
		switch {
		case i.Name == "en0" || i.Name == "eth0":
			return 0
		case strings.HasPrefix(i.Name, "en") || strings.HasPrefix(i.Name, "eth") || strings.HasPrefix(i.Name, "wl"):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(ifs, func(a, b net.Interface) int { return cmp.Compare(rank(a), rank(b)) })
	for _, i := range ifs {
		if rank(i) > 1 || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || i.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
				return i.Name, n.IP.String(), nil
			}
		}
	}
	return "", "", errors.New("this Mac is on no network, Wi-Fi or Ethernet, to announce the iPhone on")
}

// bridgeTo makes Xcode's tools find p here. It returns once p has answered them.
func bridgeTo(p iPhone, say func(string, ...any)) (*iosLink, error) {
	if err := p.canBridge(); err != nil {
		return nil, err
	}
	if !p.answers() {
		return nil, fmt.Errorf("%s doesn't answer over Tailscale: it has to be awake and on some Wi-Fi, with Tailscale on", p.Name)
	}
	l := &iosLink{phone: p, open: map[int]net.Listener{}, conns: map[net.Conn]bool{}}
	var err error
	if l.ifname, l.ip, err = lanAddress(); err != nil {
		return nil, err
	}
	forgetHerald()
	ln, err := l.pass(0, p.Port, &l.control)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.open[0] = ln
	l.mu.Unlock()
	l.port = ln.Addr().(*net.TCPAddr).Port
	if err := l.watch(); err != nil {
		l.Close()
		return nil, err
	}
	if err := l.announce(); err != nil {
		l.Close()
		return nil, err
	}
	say("%s is being reached through Tailscale (%s)", p.Name, cmp.Or(p.Tailnet, p.Addr))
	// The first tunnel can't be caught, so a question is spent on it. An iPhone
	// that wasn't there a moment ago is noticed only when it announces itself anew.
	last := time.Now()
	for end := time.Now().Add(iosPatience); ; {
		if _, err = lockState(p.UDID, min(10*time.Second, iosPatience)); err == nil {
			return l, nil
		}
		if time.Now().After(end) {
			break
		}
		if l.control.Load() == 0 && time.Since(last) > iosPatience/6 {
			last = time.Now()
			if err := l.announce(); err != nil {
				break
			}
		}
		time.Sleep(min(time.Second, iosPatience/20))
	}
	n := l.control.Load()
	l.Close()
	if n == 0 {
		return nil, fmt.Errorf("Xcode's tools didn't take up %s's announcement: %v", p.Name, err)
	}
	return nil, fmt.Errorf("%s answers over Tailscale, but no tunnel came up: %v", p.Name, err)
}

// iosPatience is how long the stand-in may take to come up.
var iosPatience = func() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("TSHARE_IOS_PATIENCE")); err == nil && d > 0 { // for tests
		return d
	}
	return 75 * time.Second
}()

// pass listens on this Mac's port and passes connections on to the iPhone's.
func (l *iosLink) pass(port, to int, count *atomic.Int64) (net.Listener, error) {
	ln, err := net.Listen("tcp4", net.JoinHostPort(l.ip, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// this Mac alone: whoever else is on this network has no business here
			if from, _, _ := net.SplitHostPort(c.RemoteAddr().String()); from != l.ip || !l.track(c, true) {
				c.Close()
				continue
			}
			go func() {
				defer l.track(c, false)
				far, err := net.DialTimeout("tcp", net.JoinHostPort(l.phone.Addr, strconv.Itoa(to)), 10*time.Second)
				if err != nil || !l.track(far, true) {
					return
				}
				defer l.track(far, false)
				if count != nil {
					count.Add(1)
				}
				done := make(chan struct{}, 2)
				half := func(to, from net.Conn) {
					io.Copy(to, from)
					to.(*net.TCPConn).CloseWrite()
					done <- struct{}{}
				}
				go half(far, c)
				go half(c, far)
				<-done
				<-done
			}()
		}
	}()
	return ln, nil
}

// track remembers a connection until it is over; false when the link itself is.
func (l *iosLink) track(c net.Conn, on bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !on || l.closed {
		delete(l.conns, c)
		c.Close()
		return false
	}
	l.conns[c] = true
	return true
}

// watch follows remotepairingd's log for the ports of the tunnels it is about
// to open.
func (l *iosLink) watch() error {
	// Apple's own only: any program can be called remotepairingd and say such things
	cmd := exec.Command("log", "stream", "--style", "ndjson", "--predicate",
		`process == "remotepairingd" AND (processImagePath BEGINSWITH "/System/" OR processImagePath BEGINSWITH "/Library/Apple/") AND eventMessage CONTAINS "Got tunnel endpoint"`)
	errs := &heard{}
	cmd.Stderr = errs
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := l.help(cmd); err != nil {
		return err
	}
	up := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(nil, 1<<20)
		first := true
		for sc.Scan() {
			if first { // its heading: from here on nothing is missed
				first = false
				close(up)
			}
			var m struct{ EventMessage string }
			if json.Unmarshal(sc.Bytes(), &m) != nil {
				continue
			}
			if g := tunnelAt.FindStringSubmatch(m.EventMessage); g != nil && g[1] == l.ip {
				port, _ := strconv.Atoi(g[2])
				l.openFrom(port)
			}
		}
		if first {
			close(up)
		}
	}()
	select {
	case <-up:
	case <-time.After(5 * time.Second):
	}
	if s := strings.TrimSpace(errs.String()); strings.Contains(s, "admin") {
		return errors.New("only an administrator of this Mac can do this: it takes reading the system's log")
	}
	return nil
}

// heard is what a helper that still runs has said so far.
type heard struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (h *heard) Write(p []byte) (int, error) { h.mu.Lock(); defer h.mu.Unlock(); return h.b.Write(p) }
func (h *heard) String() string              { h.mu.Lock(); defer h.mu.Unlock(); return h.b.String() }

func isDir(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }

// openFrom opens the port of a tunnel, and those of the next ones.
func (l *iosLink) openFrom(port int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for p := port; p < port+tunnelsAhead && p < 65536 && !l.closed; p++ {
		if l.open[p] == nil {
			if ln, err := l.pass(p, p, nil); err == nil { // one that something else has is skipped
				l.open[p] = ln
			}
		}
	}
}

// announce puts the iPhone on this network, at this Mac's address; again, when
// it already is.
func (l *iosLink) announce() error {
	l.mu.Lock()
	old := l.herald
	l.mu.Unlock()
	if old != nil {
		old.Process.Kill()
		old.Wait()
	}
	// a name of its own: the iPhone's may still be remembered with its old address
	host := "tshare-" + strings.ToLower(l.phone.UDID[max(0, len(l.phone.UDID)-6):]) + ".local"
	args := []string{"-i", l.ifname, "-P", l.phone.Instance, "_remotepairing._tcp", "local", strconv.Itoa(l.port), host, l.ip}
	cmd := exec.Command("dns-sd", append(args, l.phone.TXT...)...)
	if err := l.help(cmd); err != nil {
		return err
	}
	l.mu.Lock()
	l.herald = cmd
	l.mu.Unlock()
	os.WriteFile(iosPath("herald"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	return nil
}

// forgetHerald ends an announcement that outlived a killed tshare: nothing is
// behind it any more, and Xcode's tools would go on trying it.
func forgetHerald() {
	b, _ := os.ReadFile(iosPath("herald"))
	pid, _ := strconv.Atoi(string(b))
	os.Remove(iosPath("herald"))
	if pid <= 1 || !pidAlive(pid) {
		return
	}
	out, _ := exec.Command("ps", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	if strings.Contains(string(out), "_remotepairing._tcp") { // and not whatever has that number now
		syscall.Kill(pid, syscall.SIGTERM)
	}
}

// help starts a helper that ends with the link.
func (l *iosLink) help(cmd *exec.Cmd) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("closed")
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	l.helpers = append(l.helpers, cmd)
	return nil
}

func (l *iosLink) Close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	for _, h := range l.helpers {
		h.Process.Kill()
	}
	for _, ln := range l.open {
		ln.Close()
	}
	for c := range l.conns {
		c.Close()
	}
	helpers := l.helpers
	l.mu.Unlock()
	for _, h := range helpers {
		h.Wait()
	}
	os.Remove(iosPath("herald"))
}

// ---------------------------------------------------------------------------
// reach

// reach makes sure Xcode's tools can work with the iPhone, here or through
// Tailscale, and says whether it is locked. done ends what it took.
func reach(udid string, say func(string, ...any)) (locked, far bool, done func(), err error) {
	done = func() {}
	if locked, err = lockState(udid, 12*time.Second); err == nil {
		return locked, false, done, nil
	}
	p, ok := loadIPhones()[udid]
	if !ok {
		return false, false, done, errors.New("the iPhone isn't on this network")
	}
	// one stand-in at a time: another tshare's makes the iPhone answer above
	f, lerr := os.OpenFile(iosPath("bridge.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if lerr != nil {
		return false, false, done, lerr
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return false, false, done, fmt.Errorf("another tshare is reaching for %s now", p.Name)
	}
	l, err := bridgeTo(p, say)
	if err != nil {
		f.Close()
		return false, false, done, err
	}
	locked, err = lockState(udid, 12*time.Second)
	return locked, true, func() { l.Close(); f.Close() }, err
}

// iosBridge is `tshare ios bridge [iPhone] [-- command]`.
func iosBridge(args []string) error {
	var run []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, run = args[:i], args[i+1:]
	}
	learnIPhones() // if it is here, it is known from now on
	p, err := pickIPhone(strings.Join(args, " "))
	if err != nil {
		return err
	}
	say := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "  "+f+"\n", a...) }
	_, far, done, err := reach(p.UDID, say)
	defer done()
	if err != nil {
		return err
	}
	if len(run) > 0 {
		cmd := exec.Command(run[0], run[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		stop := heed(func() {}) // Ctrl-C is for the command; the bridge ends after it
		defer stop()
		err := cmd.Run()
		if ee, ok := err.(*exec.ExitError); ok {
			done()
			os.Exit(max(1, ee.ExitCode()))
		}
		return err
	}
	if !far {
		say("%s is on this network: Xcode's tools reach it by themselves", p.Name)
		return nil
	}
	say("Xcode's tools can work with %s now, as if it were here. Ctrl-C ends it", p.Name)
	ended := make(chan struct{})
	var once sync.Once
	defer heed(func() { once.Do(func() { close(ended) }) })()
	<-ended
	return nil
}

// pickIPhone finds the paired iPhone that is meant; "" when there is only one.
func pickIPhone(word string) (iPhone, error) {
	all := loadIPhones()
	var fit []iPhone
	var names []string
	for _, p := range all {
		names = append(names, p.Name)
		if word == "" || strings.EqualFold(p.Name, word) || strings.EqualFold(p.UDID, word) || strings.EqualFold(p.Tailnet, word) {
			fit = append(fit, p)
		}
	}
	slices.Sort(names)
	switch {
	case len(all) == 0:
		return iPhone{}, errors.New("no iPhone is paired with this Mac: connect one with a cable once, tap Trust, and turn on Developer Mode there")
	case len(fit) == 1:
		return fit[0], nil
	case word == "":
		return iPhone{}, fmt.Errorf("which one? %s", strings.Join(names, ", "))
	}
	return iPhone{}, fmt.Errorf("no single iPhone %q among the paired ones: %s", word, strings.Join(names, ", "))
}

// iosPhone is `tshare ios phone [<iPhone>] <its name or address on the tailnet>`,
// for when tshare can't tell.
func iosPhone(args []string) error {
	if len(args) == 0 || len(args) > 2 {
		return errors.New("tshare ios phone [<iPhone>] <its name or address on your tailnet>")
	}
	learnIPhones()
	p, err := pickIPhone(strings.Join(args[:len(args)-1], ""))
	if err != nil {
		return err
	}
	want := args[len(args)-1]
	var names []string
	for _, n := range tailnetPhones() {
		names = append(names, n.name())
		if strings.EqualFold(n.name(), want) || n.ip() == want {
			if err := changeIPhones(func(m map[string]iPhone) {
				q := m[p.UDID]
				q.Addr, q.Tailnet, q.Chosen = n.ip(), n.name(), true
				m[p.UDID] = q
			}); err != nil {
				return err
			}
			fmt.Printf("  ✓ %s is %s on your tailnet\n", p.Name, n.name())
			return nil
		}
	}
	slices.Sort(names)
	return fmt.Errorf("no iPhone or iPad %q on your tailnet: %s", want, cmp.Or(strings.Join(names, ", "), "there is none"))
}

// heed calls do for each Ctrl-C or TERM, in place of ending there and then.
func heed(do func()) (stop func()) {
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		for range sigs {
			do()
		}
	}()
	return func() { signal.Stop(sigs); close(sigs) }
}

// iosLogf is how the background process says things.
func iosLogf(f string, a ...any) { log.Printf("ios: "+f, a...) }
