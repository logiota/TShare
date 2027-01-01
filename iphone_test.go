//go:build unix && !noios

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseZone(t *testing.T) {
	// what `dns-sd -Z _remotepairing._tcp local` prints, but for the names
	zone := `; To direct clients to browse a different domain, substitute that domain in place of '@'
lb._dns-sd._udp                                 PTR     @

_remotepairing._tcp                             PTR     AAAA-1111._remotepairing._tcp
AAAA-1111._remotepairing._tcp                   SRV     0 0 49152 Pocket.local. ; Replace with unicast FQDN of target host
AAAA-1111._remotepairing._tcp                   TXT     "identifier=AAAA-1111" "authTag=a\"b=" "ver=24"

_remotepairing._tcp                             PTR     BBBB-2222._remotepairing._tcp
BBBB-2222._remotepairing._tcp                   SRV     0 0 60570 iPhone.local. ; Replace with unicast FQDN of target host
`
	got := parseZone(zone)
	if len(got) != 1 || got[0].instance != "AAAA-1111" || got[0].host != "Pocket.local" || got[0].port != 49152 || len(got[0].txt) != 3 || got[0].txt[2] != "ver=24" {
		t.Errorf("one iPhone is announced in full: %+v", got)
	}
}

func TestTunnelLine(t *testing.T) {
	for line, want := range map[string]string{
		"Got tunnel endpoint: '192.168.1.5%en0:52341'": "192.168.1.5 52341",
		"Got tunnel endpoint: '192.168.1.5:52341'":     "192.168.1.5 52341",
		"Got tunnel endpoint: 'fe80::1%en0.52341'":     "",
	} {
		got := ""
		if m := tunnelAt.FindStringSubmatch(line); m != nil {
			got = m[1] + " " + m[2]
		}
		if got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

func TestReadProfile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "x.mobileprovision")
	os.WriteFile(file, []byte("0\x82\x01signed<?xml version=\"1.0\"?>\n<plist><dict>\n\t<key>ApplicationIdentifierPrefix</key>\n\t<array>\n\t<string>OTHER</string>\n\t</array>\n"+
		"\t<key>Entitlements</key>\n\t<dict>\n\t\t<key>application-identifier</key>\n\t\t<string>TEAM1.com.example.x</string>\n\t</dict>\n"+
		"\t<key>ExpirationDate</key>\n\t<date>2027-01-07T04:05:06Z</date>\n\t<key>ProvisionedDevices</key>\n\t<array>\n\t\t<string>A-1</string>\n\t\t<string>B-2</string>\n\t</array>\n"+
		"\t<key>TeamIdentifier</key>\n\t<array>\n\t\t<string>TEAM1</string>\n\t</array>\n</dict></plist>\x00\x01"), 0o600)
	p, err := readProfile(file)
	if err != nil || p.team != "TEAM1" || p.app != "TEAM1.com.example.x" || !slices.Equal(p.devices, []string{"A-1", "B-2"}) || p.all || p.until.Unix() != 1799294706 {
		t.Errorf("%+v %v", p, err)
	}
	os.WriteFile(file, []byte("nothing of the kind"), 0o600)
	if _, err := readProfile(file); err == nil {
		t.Error("a file that says nothing is no profile")
	}
}

// iosHome is a home of its own, in which each computer has said what is given.
func iosHome(t *testing.T, computers map[string]iosComputer, cards map[string]iosCard) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	os.MkdirAll(iosHere(), 0o700)
	os.WriteFile(iosHere("id"), []byte("me"), 0o600)
	for id, c := range computers {
		os.MkdirAll(iosPath("shared", id), 0o700)
		writeJSON(iosPath("shared", id, "computer.json"), c)
	}
	for id, c := range cards {
		dir := iosPath("shared", id, "apps", c.ID)
		os.MkdirAll(filepath.Join(dir, "v", "X.app"), 0o700)
		writeJSON(filepath.Join(dir, "app.json"), c)
	}
}

// What each computer wrote down makes one app: the last install counts, the
// newest build is first, and those that can renew it take turns.
func TestIPhoneAppsFromSeveralComputers(t *testing.T) {
	now := time.Now()
	able := iosComputer{Name: "x", Seen: now, Xcode: true, Account: "yes", Phones: []string{"P"}}
	old, out := able, able
	old.Seen = now.Add(-4 * time.Hour)
	out.Account = "no"
	card := func(made, until, installed time.Duration, source bool) iosCard {
		return iosCard{ID: "a.b", Name: "App", Phone: "P", Dir: "v", File: "X.app", Made: now.Add(made), Until: now.Add(until), Source: source,
			Installed: iosInstalled{At: now.Add(installed), Until: now.Add(until), Made: now.Add(made)}}
	}
	iosHome(t, map[string]iosComputer{"me": able, "src": able}, map[string]iosCard{
		"me": card(-9*time.Hour, 50*time.Hour, -time.Hour, false), "src": card(-time.Hour, 90*time.Hour, -2*time.Hour, true)})
	a := iosApps()[0]
	if a.By != "me" || len(a.Builds) != 2 || !strings.Contains(a.Builds[0].Path, "/src/") {
		t.Errorf("the last install is mine, the newest build the other's: by %s, %+v", a.By, a.Builds)
	}
	turn := func(all map[string]iosComputer) int { return a.turn(all) }
	if n := turn(map[string]iosComputer{"me": able, "src": able}); n != 1 {
		t.Errorf("the one with the source comes first: turn %d", n)
	}
	for why, c := range map[string]iosComputer{"not heard of for hours": old, "signed out": out, "another iPhone's": {Seen: now, Xcode: true, Phones: []string{"Q"}}} {
		if n := turn(map[string]iosComputer{"me": able, "src": c}); n != 0 {
			t.Errorf("%s, it can't be counted on: turn %d", why, n)
		}
	}

	// removed on one computer, it is gone on all
	c := card(-time.Hour, 90*time.Hour, -2*time.Hour, true)
	c.Removed = now
	iosHome(t, nil, map[string]iosCard{"me": card(-9*time.Hour, 50*time.Hour, -time.Hour, false), "src": c})
	if got := iosApps(); len(got) != 0 {
		t.Errorf("removed there, it should be gone here: %+v", got)
	}
	// what somebody else wrote never leads out of the folder
	c = card(-time.Hour, 90*time.Hour, -2*time.Hour, true)
	c.Dir = "../../../.."
	iosHome(t, nil, map[string]iosCard{"src": c})
	if got := iosApps(); len(got) != 1 || len(got[0].Builds) != 0 {
		t.Errorf("a path isn't a name: %+v", got)
	}
}

func TestToolErrorSaysTheLineThatMatters(t *testing.T) {
	for out, want := range map[string]string{
		"working…\nERROR: The device is gone. (com.apple.x error 4016)\n  more": "The device is gone. (com.apple.x error 4016)",
		"a\nmain.swift:3:1: error: no such module\nb":                           "main.swift:3:1: error: no such module",
		"first\nlast": "last",
	} {
		if got := (&toolError{out, os.ErrInvalid}).Error(); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
	if !deadLink(&toolError{"ERROR: x (error 4016)", os.ErrInvalid}) || deadLink(os.ErrInvalid) {
		t.Error("only 4016 is a dead link")
	}
}
