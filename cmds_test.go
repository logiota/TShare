//go:build unix

package main

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// recs are shares as `tshare ls` reads them, all alive (this process's pid).
func testRecs(pairs ...string) []stateRec {
	var out []stateRec
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, stateRec{ID: pairs[i], Title: pairs[i+1], Mode: "file", PID: os.Getpid(), Created: time.Now()})
	}
	return out
}

func ids(recs []stateRec) string {
	var s []string
	for _, r := range recs {
		s = append(s, r.ID)
	}
	return strings.Join(s, ",")
}

// A share is named by its id, by what it shares, or by the start of either.
// The whole of an id or a name beats the start of another, and the start of
// several is all of them: the caller then asks which.
func TestSharesAreNamedByIdOrByWhatTheyShare(t *testing.T) {
	recs := testRecs("aB3xYz", "report.pdf", "a9Kq1m", "Photos", "Zk81Lp", "a.txt", "Qq7TtR", "Report.pdf", "phx001", "demo")
	for arg, want := range map[string]string{
		"aB3xYz":     "aB3xYz",        // an id
		"aB":         "aB3xYz",        // the start of one
		"photos":     "a9Kq1m",        // a name, in any case
		"a.txt":      "Zk81Lp",        // a name in full, though two ids start with "a"
		"report.pdf": "aB3xYz,Qq7TtR", // two shares of that name
		"a":          "aB3xYz,a9Kq1m,Zk81Lp",
		"ph":         "a9Kq1m,phx001", // the start of a name and the start of an id
		"demo":       "phx001",
		"AB3":        "", // ids are as written
		"zzz":        "",
		"":           "",
		"hotos":      "", // the start, not the middle
	} {
		if got := ids(matchShares(recs, arg)); got != want {
			t.Errorf("matchShares(%q) = %q, want %q", arg, got, want)
		}
	}
	// an id is that share, even when another share is called the same
	if got := ids(matchShares(testRecs("aB3xYz", "report.pdf", "Zk81Lp", "aB3xYz"), "aB3xYz")); got != "aB3xYz" {
		t.Errorf("a whole id names one share, got %q", got)
	}
	if _, err := oneShare(recs, "a"); err == nil || !strings.Contains(err.Error(), "any of 3 shares") ||
		!strings.Contains(err.Error(), "Photos") || strings.Contains(err.Error(), "demo") {
		t.Errorf("a name that fits several must list them, and only them: %v", err)
	}
	if _, err := oneShare(recs, "zzz"); err == nil || !strings.Contains(err.Error(), `no share is called "zzz"`) || !strings.Contains(err.Error(), "demo") {
		t.Errorf("a name that fits none must say so and show what there is: %v", err)
	}
	if _, err := oneShare(nil, "zzz"); err == nil || !strings.Contains(err.Error(), "none is running") {
		t.Errorf("with nothing running: %v", err)
	}
	if r, err := oneShare(recs, "demo"); err != nil || r.ID != "phx001" {
		t.Errorf("oneShare(demo) = %v, %v", r.ID, err)
	}
}

// The share a command is about needn't be named when one is running, and an
// argument that names no share can be the first of the rest (`extend 2d`).
func TestTheShareNeedsNoNameWhenOneIsRunning(t *testing.T) {
	isTime := func(a string) bool { d, err := parseDuration(a); return err == nil && d > 0 }
	put := func(recs ...stateRec) {
		des, _ := os.ReadDir(stateDir())
		for _, de := range des {
			os.Remove(stateDir() + "/" + de.Name())
		}
		for _, r := range recs {
			if err := writeJSON(stateFile(r.ID), r); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer put()

	put()
	if _, _, err := theShare(nil, nil); err == nil || !strings.Contains(err.Error(), "no share is running") {
		t.Errorf("nothing running: %v", err)
	}

	one := testRecs("aB3xYz", "report.pdf")
	put(one...)
	if r, rest, err := theShare([]string{"-e", "2d"}, nil); err != nil || r.ID != "aB3xYz" || strings.Join(rest, " ") != "-e 2d" {
		t.Errorf("set -e 2d with one share: %v %v %v", r.ID, rest, err)
	}
	if r, rest, err := theShare([]string{"2d"}, isTime); err != nil || r.ID != "aB3xYz" || len(rest) != 1 || rest[0] != "2d" {
		t.Errorf("extend 2d with one share: %v %v %v", r.ID, rest, err)
	}
	if r, rest, err := theShare([]string{"report.pdf", "2d"}, isTime); err != nil || r.ID != "aB3xYz" || len(rest) != 1 {
		t.Errorf("extend report.pdf 2d: %v %v %v", r.ID, rest, err)
	}
	if _, _, err := theShare([]string{"nope", "-e", "2d"}, nil); err == nil || !strings.Contains(err.Error(), `no share is called "nope"`) {
		t.Errorf("a name that fits nothing is an error, not the only share: %v", err)
	}
	if r, _, err := theShare(nil, nil); err != nil || r.ID != "aB3xYz" {
		t.Errorf("info with one share: %v %v", r.ID, err)
	}

	two := testRecs("aB3xYz", "report.pdf", "2dXy12", "Photos")
	put(two...)
	if _, _, err := theShare([]string{"-e", "2d"}, nil); err == nil || !strings.Contains(err.Error(), "2 shares are running") || !strings.Contains(err.Error(), "Photos") {
		t.Errorf("two shares and no name: %v", err)
	}
	if r, rest, err := theShare([]string{"2d"}, isTime); err != nil || r.ID != "2dXy12" || len(rest) != 0 {
		t.Errorf("a share comes before a time: %v %v %v", r.ID, rest, err) // `extend 2d` where an id starts with 2d
	}
	dead := two[1]
	dead.PID = 0 // not running: not what a command means
	put(two[0], dead)
	if r, _, err := theShare(nil, nil); err != nil || r.ID != "aB3xYz" {
		t.Errorf("a dead share isn't one of the running ones: %v %v", r.ID, err)
	}
}

func TestChangeWords(t *testing.T) {
	for in, want := range map[string]string{
		"-p secret":             "password=secret",
		"--password=s3 -e 2d":   "expires=2d&password=s3",
		"--no-password":         "password=",
		"-e never -n 5":         "expires=never&max=5",
		"--expires 1w --max 0":  "expires=1w&max=0",
		"-x":                    "extend=double",
		"-x 2d":                 "extend=2d",
		"--extend=3h -p -dash-": "extend=3h&password=-dash-",
		"-x -n 3":               "extend=double&max=3",
		"":                      "",
	} {
		form, err := parseChanges(strings.Fields(in), false)
		if err != nil || form.Encode() != want {
			t.Errorf("parseChanges(%q) = %q, %v; want %q", in, form.Encode(), err, want)
		}
	}
	for _, bad := range []string{"-p", "-e", "-n", "--once", "report.pdf", "-e 2d -x", "x 2d", "extend"} {
		if form, err := parseChanges(strings.Fields(bad), false); err == nil {
			t.Errorf("parseChanges(%q) = %q, want an error", bad, form.Encode())
		}
	}
	// at the share itself, x and extend need no dash; nothing else is a bare word
	for in, want := range map[string]string{"x": "extend=double", "extend 2d": "extend=2d", "-x 1h": "extend=1h"} {
		if form, err := parseChanges(strings.Fields(in), true); err != nil || form.Encode() != want {
			t.Errorf("typed %q = %q, %v; want %q", in, form.Encode(), err, want)
		}
	}
	if _, err := parseChanges([]string{"password", "x"}, true); err == nil {
		t.Error("a bare word that is no change must be refused")
	}
}

// Changes are made all together or not at all, and say what they did.
func TestApplyChangesIsAllOrNothing(t *testing.T) {
	c := defaultConfig()
	c.Quiet = true
	s := &share{cfg: c, shutdown: make(chan string, 1), password: "old"}
	s.expiresAt = time.Now().Add(time.Hour)
	s.maxDL.Store(7)

	for _, bad := range []url.Values{
		{"password": {"new"}, "expires": {"soon"}},
		{"password": {"new"}, "max": {"-1"}},
		{"password": {"new"}, "max": {"many"}},
		{"password": {"new"}, "extend": {"-2d"}},
	} {
		if changed, err := s.applyChanges(bad); err == nil {
			t.Errorf("%v: changed %v, want an error", bad, changed)
		}
		if s.getPassword() != "old" || s.maxDL.Load() != 7 {
			t.Fatalf("%v: half of it was applied (password %q, max %d)", bad, s.getPassword(), s.maxDL.Load())
		}
	}

	changed, err := s.applyChanges(url.Values{"password": {""}, "max": {"3"}, "extend": {"double"}})
	if err != nil || len(changed) != 3 {
		t.Fatalf("applyChanges: %v %v", changed, err)
	}
	if s.getPassword() != "" || s.maxDL.Load() != 3 {
		t.Errorf("password %q, max %d", s.getPassword(), s.maxDL.Load())
	}
	if left := time.Until(s.getExpires()); left < 119*time.Minute || left > 121*time.Minute {
		t.Errorf("-x doubles what's left: %v", left)
	}
	if got := strings.Join(changed, "; "); !strings.Contains(got, "password cleared") || !strings.Contains(got, "stops after 3 downloads") {
		t.Errorf("what it says: %q", got)
	}
	if changed, _ := s.applyChanges(url.Values{"expires": {"never"}, "max": {"0"}}); strings.Join(changed, "; ") != "never expires; no download limit" {
		t.Errorf("what it says: %q", changed)
	}
	if !s.getExpires().IsZero() {
		t.Error("-e never")
	}
}
