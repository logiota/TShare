//go:build unix

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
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
	Self         struct{ DNSName string }
	CertDomains  []string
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
	out, err := exec.Command(bin, args...).CombinedOutput()
	return string(out), err
}

// tsMounted is what Tailscale serves now, as "<port>/<path>" ("443/" is the
// root) and the address behind it ("" for a file or a text): one question to
// it, where taking several mounts down is one each. ok is false when it can't
// be asked.
func tsMounted(c *config) (mounts map[string]string, ok bool) {
	bin, err := tsBin(c)
	if err != nil {
		return nil, false
	}
	out, err := exec.Command(bin, "serve", "status", "--json").Output()
	if err != nil {
		return nil, false
	}
	var st struct {
		Web map[string]struct {
			Handlers map[string]struct{ Proxy string }
		}
	}
	if json.Unmarshal(out, &st) != nil {
		return nil, false
	}
	mounts = map[string]string{}
	for hostPort, web := range st.Web {
		_, port, err := net.SplitHostPort(hostPort)
		if err != nil {
			return nil, false // not what was expected: better to ask for each mount
		}
		for path, h := range web.Handlers {
			mounts[port+"/"+strings.TrimPrefix(path, "/")] = h.Proxy
		}
	}
	return mounts, true
}

// rootTaken is why the root of this node can't be had: a mount replaces what
// is there, and taking it down afterwards doesn't bring that back. A mount
// with nothing listening behind it is left from a crash, and may go.
func rootTaken(c *config) error {
	if owner := rootInUse(); owner != "" {
		return fmt.Errorf("the funnel root is already served by share %s — stop it first (tshare rm %s)", owner, owner)
	}
	mounts, _ := tsMounted(c)
	to, there := mounts[fmt.Sprintf("%d/", c.HTTPSPort)]
	if !there || to != "" && !proxyAnswers(to) {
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
	if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
