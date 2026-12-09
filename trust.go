//go:build unix

package main

// Trust, in one style. Three things can let someone in. Each has a letter,
// its flags start with that letter, and the terminal UI's key for one is the
// letter and then the first letter of the rest (k t is --k-trust):
//
//	s  the secret link         whoever holds the link     --s-name --s-len
//	r  a Reticulum address     a mesh identity (rns.go)   --r-send --r-notify --r-trust
//	k  a passkey               a device's key             --k-lock --k-only --k-trust --k-name
//	                           (passkeys.go)
//
// --r-trust and --k-trust are the same act for two kinds of identity: an
// offer, made in person as a QR code, that whoever takes it is trusted from
// then on. Both take the same limit — how long the offer stands, how often
// it can be taken, or both: 10m, 1x, "1d,5x". And both have the same three
// commands: `tshare r|k trust`, `trusted`, `untrust`.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// trustLimit is how long a trust offer stands and how often it can be taken.
type trustLimit struct {
	uses int           // 0: any number of times
	dur  time.Duration // 0: for as long as it's being offered
}

const trustLimitHelp = `a limit is a number of uses, a time, or both: 1x, 10m, "1d,5x"`

func parseTrustLimit(s string) (trustLimit, error) {
	var l trustLimit
	parts := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == '+' })
	for _, p := range parts {
		if n, ok := strings.CutSuffix(p, "x"); ok {
			u, err := strconv.Atoi(n)
			if err != nil || u < 1 || l.uses != 0 {
				return l, fmt.Errorf("bad limit %q: %s", s, trustLimitHelp)
			}
			l.uses = u
			continue
		}
		d, err := parseDuration(p)
		if err != nil || d <= 0 || l.dur != 0 {
			return l, fmt.Errorf("bad limit %q: %s", s, trustLimitHelp)
		}
		l.dur = d
	}
	if l.uses == 0 && l.dur == 0 {
		return l, fmt.Errorf("bad limit %q: %s", s, trustLimitHelp)
	}
	return l, nil
}

func (l trustLimit) String() string {
	var parts []string
	if l.uses == 1 {
		parts = append(parts, "1 use")
	} else if l.uses > 1 {
		parts = append(parts, fmt.Sprintf("%d uses", l.uses))
	}
	if l.dur > 0 {
		parts = append(parts, shortDur(l.dur))
	}
	return strings.Join(parts, " · ")
}

// shortDur is a duration the way a limit is typed: 30s, 10m, 2h, 1d, 1d12h.
func shortDur(d time.Duration) string {
	d = d.Round(time.Second)
	var b strings.Builder
	for _, u := range []struct {
		unit time.Duration
		name string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if n := d / u.unit; n > 0 {
			fmt.Fprintf(&b, "%d%s", n, u.name)
			d -= n * u.unit
		}
	}
	if b.Len() == 0 {
		return "0s"
	}
	return b.String()
}

// trustOffer is a standing offer: open until its time is up or its uses are
// taken, whichever comes first. onEnd runs once, when it closes.
type trustOffer struct {
	mu    sync.Mutex
	limit trustLimit
	left  int
	until time.Time
	ended bool
	onEnd func(reason string)
	timer *time.Timer
}

func newTrustOffer(l trustLimit, onEnd func(reason string)) *trustOffer {
	o := &trustOffer{limit: l, left: l.uses, onEnd: onEnd}
	if l.dur > 0 {
		o.until = time.Now().Add(l.dur)
		o.timer = time.AfterFunc(l.dur, func() { o.end("its time is up") })
	}
	return o
}

func (o *trustOffer) open() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return !o.ended && (o.until.IsZero() || time.Now().Before(o.until))
}

// take uses the offer once; false when it had already closed.
func (o *trustOffer) take() bool {
	if !o.open() {
		return false
	}
	o.mu.Lock()
	last := false
	if o.limit.uses > 0 {
		if o.left == 0 {
			o.mu.Unlock()
			return false
		}
		o.left--
		last = o.left == 0
	}
	o.mu.Unlock()
	if last {
		o.end("it has been used")
	}
	return true
}

func (o *trustOffer) end(reason string) {
	if o == nil {
		return
	}
	o.mu.Lock()
	if o.ended {
		o.mu.Unlock()
		return
	}
	o.ended = true
	if o.timer != nil {
		o.timer.Stop()
	}
	cb := o.onEnd
	o.mu.Unlock()
	if cb != nil {
		cb(reason)
	}
}

// remaining says what is left of the offer, for a person.
func (o *trustOffer) remaining() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var parts []string
	if o.limit.uses == 1 {
		parts = append(parts, "1 use")
	} else if o.limit.uses > 1 {
		parts = append(parts, fmt.Sprintf("%d of %d uses left", o.left, o.limit.uses))
	}
	if !o.until.IsZero() {
		parts = append(parts, shortDur(max(0, time.Until(o.until)))+" left")
	}
	return strings.Join(parts, " · ")
}

// trustDefault is the limit of a trust offer that names none: once, within
// ten minutes — long enough to hold a phone up to the screen.
const trustDefault = "1x,10m"

func init() { fixArgs = optionalLimits }

// optionalValue is a flag whose value may be left out: what it is then, and
// what reads as one when something follows.
type optionalValue struct {
	def string
	is  func(string) bool
}

var optionalValues = map[string]optionalValue{
	"k-trust": {trustDefault, isTrustLimit},
	"r-trust": {trustDefault, isTrustLimit},
}

func isTrustLimit(s string) bool { _, err := parseTrustLimit(s); return err == nil }

// optionalLimits writes the default in where a flag came without its value
// (--k-trust and --r-trust without a limit, -d without an idle time), so
// `tshare --k-trust` works on its own. What follows the flag is its value
// only if it reads as one: `--k-trust ~/album` locks the album, `--k-trust 5x
// ~/album` does it with a link good for five devices.
// Nothing after a bare -- is touched: that is someone else's command line.
func optionalLimits(args []string) []string {
	out := make([]string, 0, len(args)+1)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(out, args[i:]...)
		}
		name := strings.TrimLeft(a, "-")
		v, optional := optionalValues[name]
		if a == name || !optional {
			out = append(out, a)
			continue
		}
		if i+1 < len(args) && v.is(args[i+1]) {
			out = append(out, a, args[i+1])
			i++
			continue
		}
		out = append(out, "--"+name+"="+v.def)
	}
	return out
}

// trustCard prints an offer the way every kind of trust prints it: what it
// is, the thing to scan, and what it's good for.
func trustCard(w io.Writer, kind string, rows [][2]string, scan string, qr bool) {
	fmt.Fprintf(w, "\n  trust · %s\n\n", kind)
	for _, r := range rows {
		fmt.Fprintf(w, "  %-10s %s\n", r[0], r[1])
	}
	fmt.Fprintln(w)
	if qr && scan != "" {
		printQR(scan)
	}
}

// trustNames splits a list of names: "alice,bob".
func trustNames(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// trustName makes what someone typed a name: lower case, letters, digits, dot,
// dash and underscore, at most 32.
func trustName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
		if b.Len() >= 32 {
			break
		}
	}
	return strings.Trim(b.String(), "-.")
}

var errTrustClosed = errors.New("this trust link has been used, or its time is up")

// parseInterleaved lets flags come after positional arguments, as tshare's
// own flags do.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// cleanText makes text from the network safe to print: no terminal control
// sequences, no invalid UTF-8, and no more than max runes (0: no limit).
// Newlines and tabs stay.
func cleanText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "�") {
		if r == '\n' || r == '\t' {
		} else if unicode.IsControl(r) || r == utf8.RuneError || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		if max > 0 && n >= max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
