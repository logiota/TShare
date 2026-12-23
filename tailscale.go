//go:build unix

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// tailscale integration

type tsInfo struct {
	BackendState string
	Self         struct {
		DNSName string

		TailscaleIPs []string
		Addrs        []string // where other nodes find this one, its public address among them
	}
	CertDomains []string
}

func tsBin(c *config) (string, error) { return tailscaleBin(c.TSBin) }

// resolvesPublicly reports whether host has a public A/AAAA record, asking a
// public resolver directly (not the local one, which on a tailnet answers for
// *.ts.net via MagicDNS and would give a false positive). This is exactly what
// an off-tailnet visitor's resolver would return for a Funnel link.
func resolvesPublicly(host string) bool {
	for _, ns := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "udp", ns)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ips, err := r.LookupHost(ctx, host)
		cancel()
		if err == nil && len(ips) > 0 {
			return true
		}
	}
	return false
}

func tsStatus(c *config) (*tsInfo, error) {
	bin, err := tsBin(c)
	if err != nil {
		return nil, err
	}
	out, err := exec.Command(bin, "status", "--json").Output()
	if err != nil {
		return nil, fmt.Errorf("`tailscale status` failed: %v", err)
	}
	var info tsInfo
	if err := json.Unmarshal(out, &info); err != nil {
		return nil, err
	}
	if info.BackendState != "Running" {
		return &info, fmt.Errorf("tailscale is %q (run `tailscale up`)", info.BackendState)
	}
	return &info, nil
}

func tsMount(c *config, mount string, port int) (string, error) {
	bin, err := tsBin(c)
	if err != nil {
		return "", err
	}
	args := []string{verb(c), "--bg",
		"--https=" + strconv.Itoa(c.HTTPSPort),
		"--set-path=/" + mount,
		"http://127.0.0.1:" + strconv.Itoa(port)}
	out, err := tsChange(bin, args)
	return string(out), err
}

// tsChange runs a command that changes what Tailscale serves. Two at the same
// moment get in each other's way there: one is refused, having changed
// nothing, and is simply tried again.
func tsChange(bin string, args []string) (out []byte, err error) {
	for try := 0; ; try++ {
		out, err = exec.Command(bin, args...).CombinedOutput()
		if err == nil || try == 5 || !strings.Contains(string(out), "Another client is changing the serve config") {
			return out, err
		}
		time.Sleep(time.Duration(20+rand.IntN(80)) * time.Millisecond)
	}
}

// serveStatus is the part of `tailscale serve status --json` that is read here.
type serveStatus struct {
	Web map[string]struct {
		Handlers map[string]struct{ Proxy string }
	}
	AllowFunnel map[string]bool
}

func tsServing(c *config) (st serveStatus, err error) {
	bin, err := tsBin(c)
	if err != nil {
		return st, err
	}
	out, err := exec.Command(bin, "serve", "status", "--json").Output()
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(out, &st)
}

// mounts is what is served, as "<port>/<path>" ("443/" is the root) and the
// address behind it ("" for a file or a text).
func (st serveStatus) mounts() map[string]string {
	m := map[string]string{}
	for hostPort, web := range st.Web {
		_, port, err := net.SplitHostPort(hostPort)
		if err != nil {
			continue
		}
		for path, h := range web.Handlers {
			m[port+"/"+strings.TrimPrefix(path, "/")] = h.Proxy
		}
	}
	return m
}

// public: Funnel is on for this port, so everything mounted there is.
func (st serveStatus) public(httpsPort int) bool {
	for hostPort, on := range st.AllowFunnel {
		if on && strings.HasSuffix(hostPort, ":"+strconv.Itoa(httpsPort)) {
			return true
		}
	}
	return false
}

// tsMounted is what Tailscale serves now: one question to it, where taking
// several mounts down is one each. ok is false when it can't be asked.
func tsMounted(c *config) (mounts map[string]string, ok bool) {
	st, err := tsServing(c)
	return st.mounts(), err == nil
}

// rootTaken is why the root of this node can't be had: a mount replaces what
// is there, and taking it down afterwards doesn't bring that back. A mount
// with nothing listening behind it is left from a crash, and may go.
// ownPort keeps public and tailnet-only shares off each other's HTTPS ports.
// Funnel is on or off for a whole port: `tailscale serve` on one takes every
// public link there off the internet, and `tailscale funnel` puts every
// tailnet-only one on it. Unless a port was asked for, the share takes the next
// that fits; it returns what to say about that.
func ownPort(c *config) (note string, err error) {
	st, err := tsServing(c)
	if err != nil {
		return "", nil // the mount will say what is wrong
	}
	// Shares that would be public if Funnel could be had here don't count, nor
	// does the guard: it is as public as its port.
	wanted := map[string]bool{}
	for _, r := range loadStates() {
		if r.FellBack && recAlive(r) {
			wanted[fmt.Sprintf("%d/%s", r.HTTPSPort, r.Token)] = true
			wanted[fmt.Sprintf("%d/", r.HTTPSPort)] = r.RootMount
		}
	}
	used := map[int]bool{}
	for m, to := range st.mounts() {
		p, _, _ := strings.Cut(m, "/")
		n, _ := strconv.Atoi(p)
		used[n] = used[n] || !wanted[m] && !isGuard(n, to)
	}
	fits := func(p int) bool { return !used[p] || st.public(p) != c.Tailnet }
	if fits(c.HTTPSPort) {
		return "", nil
	}
	was, has, would := c.HTTPSPort, "tailnet-only", "put those on the internet"
	ports := []int{443, 8443, 10000} // the ones Funnel has
	if c.Tailnet {
		has, would = "public", "take those off the internet"
	}
	if was == 443 {
		for _, p := range ports {
			if fits(p) {
				c.HTTPSPort = p
				return fmt.Sprintf("port 443 has %s links, and this one there would %s: it is on port %d", has, would, p), nil
			}
		}
	}
	return "", fmt.Errorf("port %d has %s links, and this one there would %s — use another with --https-port, or stop those first (tshare ls)", was, has, would)
}

func rootTaken(c *config) error {
	if owner := rootInUse(); owner != "" {
		return fmt.Errorf("the funnel root is already served by share %s — stop it first (tshare rm %s)", owner, owner)
	}
	mounts, _ := tsMounted(c)
	to, there := mounts[fmt.Sprintf("%d/", c.HTTPSPort)]
	if !there || isGuard(c.HTTPSPort, to) || to != "" && !proxyAnswers(to) {
		return nil
	}
	return fmt.Errorf("the root of this node is already in use, and not by tshare: it serves %s\n"+
		"  use another port (--https-port 8443), or take that down first (tailscale serve --https=%d --set-path=/ off)",
		cmp.Or(to, "a file or a text"), c.HTTPSPort)
}

// proxyAnswers reports whether a mount's target accepts connections. Anything
// that isn't a loopback address can't be judged from here, so it counts as
// answering (and is left alone).
func proxyAnswers(target string) bool {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return true
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "https+insecure": "443"}[u.Scheme]
		if port == "" {
			port = "80"
		}
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return true
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 700*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// tsUnmount removes a funnel/serve mount. Most callers are best-effort
// cleanup and ignore the result; `tshare cleanup` checks it.
func tsUnmount(c *config, mount string) error {
	bin, err := tsBin(c)
	if err != nil {
		return err
	}
	args := []string{verb(c),
		"--https=" + strconv.Itoa(c.HTTPSPort),
		"--set-path=/" + mount, "off"}
	if out, err := tsChange(bin, args); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
