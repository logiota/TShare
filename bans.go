//go:build unix

package main

// Banned addresses, the way fail2ban does it: whoever guesses — at addresses,
// at a password, at a passkey — is counted, and after five different guesses
// in ten minutes gets no answer from any share here for a day.
//
// It is built in because fail2ban itself can't do it for a Funnel link: it
// blocks addresses in the firewall, and there every visitor has the address of
// Tailscale, which is where they come in. Who they are is only known in the
// request, so that is where they are turned away.
//
// One list, ~/.tshare/bans.json, is shared by every share: banned at one,
// banned at all. Ranges are banned like single addresses. An IPv6 address
// always stands for its /64, which is what one customer has.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/maphash"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	guessLimit  = 5                // this many different guesses…
	guessWindow = 10 * time.Minute // …within this
	banDefault  = 24 * time.Hour
	rangeLimit  = 3 // banned neighbours that make it the whole range
	guestFor    = 24 * time.Hour
	seenMost    = 4096 // visitors remembered at a time
	bansMost    = 5000 // automatic bans kept
)

type ban struct {
	Range netip.Prefix `json:"range"`
	Since time.Time    `json:"since"`
	Until time.Time    `json:"until"` // zero: until somebody lifts it
	Why   string       `json:"why"`
	Auto  bool         `json:"auto"`           // counted, not set by hand
	From  string       `json:"from,omitempty"` // the other machine it was made on (peer.go), "" for this one
}

func (b ban) over(now time.Time) bool { return !b.Until.IsZero() && !now.Before(b.Until) }

func bansFile() string { return filepath.Join(filepath.Dir(stateDir()), "bans.json") }

func loadBans() []ban {
	b, err := os.ReadFile(bansFile())
	if err != nil {
		return nil
	}
	var all, on []ban
	if json.Unmarshal(b, &all) != nil {
		return nil
	}
	now := time.Now()
	for _, x := range all {
		if x.Range.IsValid() && !x.over(now) {
			on = append(on, x)
		}
	}
	return on
}

// changeBans rewrites the list under a file lock: every share is a process of
// its own, and any of them can ban somebody.
func changeBans(change func([]ban) []ban) error {
	return locked(bansFile()+".lock", func() error {
		list := change(loadBans())
		if list == nil {
			list = []ban{}
		}
		return writeJSON(bansFile(), list)
	})
}

// locked does something while holding a lock file that other tshares wait for.
func locked(file string, do func() error) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // (which lets go of the lock)
	if err := flockWait(f); err != nil {
		return err
	}
	return do()
}

func flockWait(f *os.File) error {
	for {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != syscall.EINTR {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// the check every request goes through

// banSet is the list as it is looked up: by range, for each length there is.
type banSet struct {
	mod   time.Time
	size  int64
	until map[netip.Prefix]time.Time
	v4    []int
	v6    []int
}

// visitors is what this process knows about who comes: the ban list, and who
// has guessed or shown a secret lately.
type visitors struct {
	set    atomic.Pointer[banSet]
	looked atomic.Int64 // when the file was last looked at, in milliseconds

	mu   sync.Mutex
	seen map[netip.Prefix]*visitorRec
}

type visitorRec struct {
	guest   time.Time // when they last showed a secret: a link, a password
	guesses map[uint64]time.Time
}

var bouncer visitors

// look reads the list again when it has changed, and looks once a second.
func (v *visitors) look() {
	now, last := time.Now().UnixMilli(), v.looked.Load()
	if now-last < 1000 && last != 0 || !v.looked.CompareAndSwap(last, now) {
		return
	}
	v.read()
}

func (v *visitors) read() {
	fi, err := os.Stat(bansFile())
	if err != nil {
		v.set.Store(nil)
		return
	}
	if s := v.set.Load(); s != nil && s.mod.Equal(fi.ModTime()) && s.size == fi.Size() {
		return
	}
	s := &banSet{mod: fi.ModTime(), size: fi.Size(), until: map[netip.Prefix]time.Time{}}
	for _, b := range loadBans() {
		p := b.Range.Masked()
		if old, ok := s.until[p]; ok && (old.IsZero() || !b.Until.IsZero() && b.Until.Before(old)) {
			continue
		} else if !ok {
			lens := &s.v4
			if p.Addr().Is6() {
				lens = &s.v6
			}
			if !slices.Contains(*lens, p.Bits()) {
				*lens = append(*lens, p.Bits())
			}
		}
		s.until[p] = b.Until
	}
	v.set.Store(s)
}

// banned: this address is on the list, by itself or in a range.
func (v *visitors) banned(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	v.look()
	s := v.set.Load()
	if s == nil || len(s.until) == 0 {
		return false
	}
	lens := s.v4
	if a.Is6() {
		lens = s.v6
	}
	for _, n := range lens {
		if p, err := a.Prefix(n); err == nil {
			if until, ok := s.until[p]; ok && (until.IsZero() || time.Now().Before(until)) {
				return true
			}
		}
	}
	return false
}

// visitorAddr is the address a request comes from. Tailscale hands requests
// over on this machine and says who they are from in a header it writes
// itself; anywhere else that header is the visitor's own to fill in.
func visitorAddr(r *http.Request, viaTailscale bool) netip.Addr {
	a := addrOf(r.RemoteAddr)
	if viaTailscale && a.IsLoopback() {
		if fwd, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ","); fwd != "" {
			return addrOf(strings.TrimSpace(fwd))
		}
	}
	return a
}

func addrOf(s string) netip.Addr {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	a, _ := netip.ParseAddr(s)
	return a.Unmap().WithZone("")
}

// unitOf is what is counted and banned for one address: itself, or its /64.
func unitOf(a netip.Addr) netip.Prefix {
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

var tailnetRanges = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// countable: guesses from here are held against somebody. This machine and
// the owner's own tailnet are not strangers.
func countable(a netip.Addr) bool {
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	for _, p := range tailnetRanges {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func (v *visitors) recLocked(u netip.Prefix) *visitorRec {
	if v.seen == nil {
		v.seen = map[netip.Prefix]*visitorRec{}
	}
	rec := v.seen[u]
	if rec == nil {
		if len(v.seen) >= seenMost {
			v.sweepLocked()
		}
		rec = &visitorRec{}
		v.seen[u] = rec
	}
	return rec
}

// sweepLocked makes room: first whoever is of no more interest, then anybody.
func (v *visitors) sweepLocked() {
	now := time.Now()
	for u, rec := range v.seen {
		for g, t := range rec.guesses {
			if now.Sub(t) > guessWindow {
				delete(rec.guesses, g)
			}
		}
		if len(rec.guesses) == 0 && now.Sub(rec.guest) > guestFor {
			delete(v.seen, u)
		}
	}
	for u := range v.seen {
		if len(v.seen) < seenMost*3/4 {
			break
		}
		delete(v.seen, u)
	}
}

// welcome notes that a visitor has shown a secret. What they ask for beside it
// — a page's /style.css, a browser's /favicon.ico — isn't guessing.
func (v *visitors) welcome(a netip.Addr) {
	if !a.IsValid() {
		return
	}
	v.mu.Lock()
	rec, now := v.recLocked(unitOf(a)), time.Now()
	if now.Sub(rec.guest) > guestFor { // wrong addresses until now were a mistyped link; wrong passwords from now on count
		rec.guesses = nil
	}
	rec.guest = now
	v.mu.Unlock()
}

func (v *visitors) isGuest(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	rec := v.seen[unitOf(a)]
	return rec != nil && time.Since(rec.guest) < guestFor
}

var guessSeed = maphash.MakeSeed()

// guessed counts a guess and reports how many different ones this visitor has
// made lately. The same one again is a page reloading, not another guess. A
// guess is only compared, and kept as a hash: it may be nearly a password.
func (v *visitors) guessed(a netip.Addr, guess string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	rec, now := v.recLocked(unitOf(a)), time.Now()
	if rec.guesses == nil {
		rec.guesses = map[uint64]time.Time{}
	}
	for g, t := range rec.guesses {
		if now.Sub(t) > guessWindow {
			delete(rec.guesses, g)
		}
	}
	rec.guesses[maphash.String(guessSeed, guess)] = now
	return len(rec.guesses)
}

func (v *visitors) forget(a netip.Addr) {
	v.mu.Lock()
	if rec := v.seen[unitOf(a)]; rec != nil {
		rec.guesses = nil
	}
	v.mu.Unlock()
}

// ---------------------------------------------------------------------------
// banning

type guessKind string

const (
	guessAddress  guessKind = "addresses that aren't there"
	guessPassword guessKind = "wrong passwords"
	guessPasskey  guessKind = "passkeys that aren't trusted"
)

// banTime is how long --ban says, 0 for never.
func (c *config) banTime() (time.Duration, error) {
	if c.Ban == "" {
		return banDefault, nil
	}
	d, err := parseDuration(c.Ban)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("--ban %q isn't a time: 24h, 7d, or never", c.Ban)
	}
	return d, nil
}

// guess holds a wrong guess against a visitor, and bans them when it is one
// too many. desktop: worth a notification — a share's own visitors are, the
// scanners that find every public address are not.
func (s *share) guess(a netip.Addr, kind guessKind, what string, desktop bool) {
	d, _ := s.cfg.banTime()
	if d == 0 || !countable(a) || kind == guessAddress && bouncer.isGuest(a) {
		return
	}
	n := bouncer.guessed(a, string(kind)+"\x00"+what)
	if n < guessLimit {
		return
	}
	if kind == guessAddress && guestElsewhere(s.id, a) {
		bouncer.welcome(a)
		return
	}
	bouncer.forget(a)
	own := ownAddrs(s.cfg)
	for _, o := range own {
		if unitOf(o) == unitOf(a) { // locking the owner out is the one thing worse than a guess
			return
		}
	}
	b := ban{Range: unitOf(a), Since: time.Now(), Until: time.Now().Add(d), Auto: true,
		Why: fmt.Sprintf("%d %s", n, kind)}
	done, err := addAutoBan(b, own)
	if err != nil {
		log.Printf("warn: couldn't ban %s: %v", rangeText(b.Range), err)
		return
	}
	bouncer.looked.Store(0) // from the next request on
	msg := fmt.Sprintf("%s until %s: %s", rangeText(done.Range), done.Until.Format("Jan 2 15:04"), done.Why)
	if !s.cfg.Quiet {
		log.Printf("⛔ banned %s  (tshare unban %s)", msg, rangeText(done.Range))
	}
	if desktop {
		s.alert("tshare — banned", msg, true)
	}
}

// addAutoBan puts one more on the list — or, when enough of its neighbours are
// there already, their whole range in place of them all.
func addAutoBan(b ban, own []netip.Addr) (ban, error) {
	err := changeBans(func(list []ban) []ban {
		wide := widerOf(b.Range)
		n := 1
		for _, x := range list {
			if x.Auto && x.Range != b.Range && wide.Overlaps(x.Range) && x.Range.Bits() > wide.Bits() {
				n++
			}
		}
		for _, o := range own {
			if wide.Contains(o) {
				n = 0
			}
		}
		if n >= rangeLimit && !b.Range.Addr().IsPrivate() && !b.Range.Addr().IsLinkLocalUnicast() {
			b.Range, b.Why = wide, fmt.Sprintf("%d of its addresses were banned, the last for %s", n, b.Why)
		}
		out := list[:0:0]
		for _, x := range list {
			if x.Auto && b.Range.Overlaps(x.Range) && x.Range.Bits() >= b.Range.Bits() {
				continue // the new one covers it
			}
			out = append(out, x)
		}
		out = append(out, b)
		for i := 0; len(out) > bansMost && i < len(out); {
			if out[i].Auto {
				out = append(out[:i], out[i+1:]...) // the oldest go first
			} else {
				i++
			}
		}
		return out
	})
	return b, err
}

// widerOf is the range an address's neighbours are in.
func widerOf(p netip.Prefix) netip.Prefix {
	bits := 24
	if p.Addr().Is6() {
		bits = 48
	}
	w, _ := p.Addr().Prefix(bits)
	return w
}

// ownAddrs is every address this machine has: on its networks, on the tailnet,
// and the public one its router gives it, which Tailscale knows.
func ownAddrs(c *config) []netip.Addr {
	var out []netip.Addr
	if ifs, err := net.InterfaceAddrs(); err == nil {
		for _, i := range ifs {
			if p, err := netip.ParsePrefix(i.String()); err == nil {
				out = append(out, p.Addr().Unmap())
			}
		}
	}
	if c.Local {
		return out
	}
	if info, err := tsStatus(c); err == nil {
		for _, s := range info.Self.Addrs {
			if a := addrOf(s); a.IsValid() {
				out = append(out, a)
			}
		}
	}
	return out
}

// guestElsewhere asks the other shares here whether they know a visitor: a
// page of one that asks for /style.css asks it of the machine, not of the share.
func guestElsewhere(id string, a netip.Addr) bool {
	for _, r := range liveShares() {
		if r.ID == id {
			continue
		}
		client, err := ctlClient(r.ID)
		if err != nil {
			continue
		}
		client.Timeout = 500 * time.Millisecond
		resp, err := client.Get("http://tshare/guest?a=" + a.String())
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			return true
		}
	}
	return false
}

func ctlGuest(w http.ResponseWriter, r *http.Request) {
	if !bouncer.isGuest(addrOf(r.FormValue("a"))) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// tshare ban, tshare unban

func init() {
	register(cmdBan, "ban", "bans")
	register(cmdUnban, "unban")
}

// parseRange reads an address or a range; a single IPv6 address is its /64.
func parseRange(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return unitOf(a.Unmap().WithZone("")), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q isn't an address or a range (203.0.113.7, 203.0.113.0/24, 2001:db8::/32)", s)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return p, fmt.Errorf("%q isn't a range of one kind of address", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// rangeText is a range as people write it: one IPv4 address without its /32.
func rangeText(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// checkBan refuses the ranges nobody means to ban.
func checkBan(p netip.Prefix) error {
	switch {
	case p.Bits() == 0:
		return errors.New(p.String() + " is everybody: to stop sharing, use tshare rm")
	case p.Overlaps(netip.MustParsePrefix("127.0.0.0/8")) || p.Contains(netip.IPv6Loopback()):
		return errors.New(rangeText(p) + " has this computer in it")
	}
	return nil
}

// interleaved parses flags wherever they stand among the arguments.
func interleaved(fl *flag.FlagSet, args []string) (rest []string) {
	for {
		fl.Parse(args)
		if fl.NArg() == 0 {
			return rest
		}
		rest, args = append(rest, fl.Arg(0)), fl.Args()[1:]
	}
}

func cmdBan(args []string) {
	fl := flag.NewFlagSet("ban", flag.ExitOnError)
	span := fl.String("e", "never", "how long: 2h, 7d, never")
	fl.StringVar(span, "expires", "never", "how long: 2h, 7d, never")
	asJSON := fl.Bool("json", false, "the list as JSON")
	why := fl.String("why", "by hand", "a note for the list")
	names := interleaved(fl, args)
	if len(names) == 0 {
		listBans(*asJSON)
		return
	}
	d, err := parseDuration(*span)
	if err != nil || d < 0 {
		log.Fatalf("tshare: -e %q isn't a time: 2h, 7d, never", *span)
	}
	var add []ban
	for _, n := range names { // all of them, or none
		p, err := parseRange(n)
		if err == nil {
			err = checkBan(p)
		}
		if err != nil {
			log.Fatalf("tshare: nothing banned — %v", err)
		}
		b := ban{Range: p, Since: time.Now(), Why: *why}
		if d > 0 {
			b.Until = b.Since.Add(d)
		}
		add = append(add, b)
	}
	if err := changeBans(func(list []ban) []ban { return mergeBans(list, add) }); err != nil {
		log.Fatalf("tshare: %v", err)
	}
	for _, b := range add {
		fmt.Printf("  ⛔ %s gets no answer from any share here %s\n", rangeText(b.Range), untilText(b.Until))
	}
}

// mergeBans adds to the list; a range that is on it is replaced.
func mergeBans(list, add []ban) []ban {
	at := map[netip.Prefix]int{}
	for i, b := range list {
		at[b.Range] = i
	}
	for _, b := range add {
		if i, ok := at[b.Range]; ok {
			list[i] = b
			continue
		}
		at[b.Range] = len(list)
		list = append(list, b)
	}
	return list
}

func untilText(t time.Time) string {
	if t.IsZero() {
		return "until you lift it"
	}
	return "until " + t.Format("Jan 2 15:04")
}

func listBans(asJSON bool) {
	list := loadBans()
	sort.SliceStable(list, func(i, j int) bool { return list[i].Since.After(list[j].Since) })
	if asJSON {
		if list == nil {
			list = []ban{}
		}
		b, _ := json.MarshalIndent(list, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(list) == 0 {
		fmt.Printf("  nobody is banned. %d wrong guesses in %d minutes ban an address; tshare ban <address or range> does it by hand\n",
			guessLimit, int(guessWindow/time.Minute))
		return
	}
	width := 0
	for _, b := range list {
		width = max(width, len(rangeText(b.Range)))
	}
	for _, b := range list {
		why := strconv.QuoteToGraphic(b.Why) // the file is the owner's, but a note may be anybody's words
		from := ""
		if b.From != "" {
			from = "  (banned on " + b.From + ")"
		}
		fmt.Printf("  %-*s  %-20s %s%s\n", width, rangeText(b.Range), untilText(b.Until), why[1:len(why)-1], from)
	}
	fmt.Println("\n  lift one: tshare unban " + rangeText(list[0].Range))
}

func cmdUnban(args []string) {
	fl := flag.NewFlagSet("unban", flag.ExitOnError)
	all := fl.Bool("all", false, "lift every ban")
	names := interleaved(fl, args)
	if len(names) == 0 && !*all {
		log.Fatal("usage: tshare unban <address or range>… | --all     (the list: tshare ban)")
	}
	var lift []netip.Prefix
	for _, n := range names {
		p, err := parseRange(n)
		if err != nil {
			log.Fatalf("tshare: %v", err)
		}
		lift = append(lift, p)
	}
	var gone, kept []ban
	if err := changeBans(func(list []ban) []ban {
		gone, kept = liftBans(list, lift, *all)
		return kept
	}); err != nil {
		log.Fatalf("tshare: %v", err)
	}
	for _, b := range gone {
		fmt.Printf("  ✓ %s is let in again\n", rangeText(b.Range))
		if b.From != "" {
			fmt.Printf("    it was banned on %s, and comes back from there: lift it there too\n", b.From)
		}
	}
	missed := false
	for _, p := range lift {
		for _, b := range kept {
			if b.Range.Overlaps(p) { // wider than what was asked for: say so, don't guess
				fmt.Printf("  %s is in a range that is still banned: tshare unban %s\n", rangeText(p), rangeText(b.Range))
				missed = true
			}
		}
	}
	if len(gone) == 0 && !missed {
		fmt.Println("  that isn't banned (the list: tshare ban)")
	}
	if missed {
		os.Exit(1)
	}
}

// liftBans takes off the list whatever lies inside the ranges given.
func liftBans(list []ban, lift []netip.Prefix, all bool) (gone, kept []ban) {
	for _, b := range list {
		off := all
		for _, p := range lift {
			off = off || p.Bits() <= b.Range.Bits() && p.Overlaps(b.Range)
		}
		if off {
			gone = append(gone, b)
		} else {
			kept = append(kept, b)
		}
	}
	return gone, kept
}
