//go:build unix && !noios

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// tshare ios: your own iPhone apps, kept signed and up to date
//
// An app you build yourself stops opening when its signature ends: after 7 days
// with a free Apple ID, a year with a paid one. A process in the background
// (state.go) sees to it before that. It builds the app from its current
// source; when that doesn't build, it signs the version that is installed anew.
// Then it installs it with Xcode's own tools, which leaves the app's data alone,
// whether the iPhone is on this network or elsewhere on the tailnet
// (reach).
//
// Several computers can do this for one iPhone. What they need of each other is
// in one folder, ~/.tshare/ios/shared, which Syncthing keeps the same on all of
// them (computers.go adds one): every computer writes under a name of its own
// there and only reads the rest, so nothing can conflict.
//
//	shared/<computer>/computer.json       what it can do, and what is wrong there
//	shared/<computer>/apps/<app>/app.json what it knows of the app
//	shared/<computer>/apps/<app>/<made>/  the app, if it built or signed it last
//
// They take turns: the one with the source first, and the next one when that
// one is off or can't. How an app is built is a command of this machine alone
// (here/, never shared): nothing that comes in from another one is run.
//
// Optional: build with -tags noios to leave it out.

func init() {
	register(cmdIOS, "ios", "iphone")
	iosRuns.Check = iosCheck
	residents = append(residents, iosRuns)
	specialFolders = append(specialFolders, specialFolder{Prefix: "tshare-ios-", Label: "tshare iPhone apps",
		Offer: "keep your iPhone's apps signed and up to date",
		Needs: "a Mac with Xcode, signed in to the same Apple ID, and the iPhone connected to it by cable once",
		Dir:   func() string { return iosPath("shared") }, Make: iosMake, Joined: iosJoined})
	computerSources = append(computerSources, iosComputers)
	newsSources = append(newsSources, iosNews)
	updateNow = &computerWork{Label: "update the iPhone's apps now", Doing: "updating the iPhone's apps", Any: func() bool { return len(iosApps()) > 0 },
		Do: func(say func(string, ...any)) error { return iosRenewAll(iosApps(), say) }}
}

// iosRuns is the process that does it: `tshare ios run`. It has something to do
// as long as there is an app, or another computer that may bring one.
var iosRuns = &resident{Name: "ios", Wanted: func() bool {
	return runtime.GOOS == "darwin" && fileExists(iosHere("id")) && (len(iosApps()) > 0 || fileExists(iosHere("shared")))
}}

const (
	iosEnough = 5 * 24 * time.Hour // a signature good for less is replaced before installing
	iosRetry  = 6 * time.Hour      // after a failed build, unless something was wrong that is right now
	iosAlive  = 3 * time.Hour      // another computer heard of since then is counted on
)

// iosTurns is what an app has left when the first computer renews it, the
// second when that one hasn't, and any others.
var iosTurns = [...]time.Duration{72 * time.Hour, 48 * time.Hour, 36 * time.Hour}

// iosTick is how often the process looks.
var iosTick = func() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("TSHARE_IOS_TICK")); err == nil && d > 0 { // for tests
		return d
	}
	return 2 * time.Minute
}()

func iosPath(parts ...string) string {
	return filepath.Join(append([]string{filepath.Dir(stateDir()), "ios"}, parts...)...)
}
func iosHere(parts ...string) string { return iosPath(append([]string{"here"}, parts...)...) }

// iosShare is the folder all the computers have, made when it isn't there.
func iosShare() string {
	dir := iosPath("shared")
	os.MkdirAll(dir, 0o700)
	if f := filepath.Join(dir, ".stignore"); !fileExists(f) {
		os.WriteFile(f, []byte("(?d).DS_Store\n(?d)*.tmp\n"), 0o600)
	}
	return dir
}

// iosMake makes this computer one of several that keep the apps signed.
func iosMake() {
	iosShare()
	iosMe()
	os.WriteFile(iosHere("shared"), nil, 0o600)
}

// iosMe is what this computer goes by in the shared folder.
func iosMe() string {
	if b, err := os.ReadFile(iosHere("id")); err == nil && plainName(string(b)) {
		return string(b)
	}
	os.MkdirAll(iosHere(), 0o700)
	id := "c" + strings.ToLower(stripTo(randToken(24), "abcdefghijklmnopqrstuvwxyz0123456789"))
	os.WriteFile(iosHere("id"), []byte(id), 0o600)
	return id
}

func stripTo(s, set string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(set, r) {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// plainName: safe as the name of a file. What others write in the shared folder
// is only ever used as one after this.
func plainName(s string) bool {
	if s == "" || len(s) > 200 || s[0] == '.' || strings.ContainsAny(s, "/\\\x00\n") {
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// what is in the shared folder

// iosCard is what one computer knows of an app.
type iosCard struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Phone string `json:"phone"` // the UDID it is for

	Dir   string    `json:"dir,omitempty"`  // the app is <Dir>/<File> beside this
	File  string    `json:"file,omitempty"` // Chargers.app
	Made  time.Time `json:"made,omitempty"` // when its source was built: a new signature doesn't change that
	Until time.Time `json:"until,omitempty"`
	Kept  time.Time `json:"kept,omitempty"` // when it was put here

	Source    bool         `json:"source,omitempty"` // it is built there
	Installed iosInstalled `json:"installed"`        // by this computer, last
	Trouble   string       `json:"trouble,omitempty"`
	Removed   time.Time    `json:"removed,omitempty"`
}

type iosInstalled struct {
	At    time.Time `json:"at,omitempty"`
	Until time.Time `json:"until,omitempty"`
	Made  time.Time `json:"made,omitempty"`
}

// iosComputer is what one computer says of itself.
type iosComputer struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Names   []string  `json:"names,omitempty"`  // what else it is known by (computers.go)
	Device  string    `json:"device,omitempty"` // …and for certain: its Syncthing device ID
	Seen    time.Time `json:"seen"`
	Xcode   bool      `json:"xcode"`
	Account string    `json:"account,omitempty"` // Xcode is signed in: "yes", "no", or "" when it doesn't say
	Phones  []string  `json:"phones,omitempty"`  // the paired ones' UDIDs
	Trouble string    `json:"trouble,omitempty"`
}

// able: it can be counted on to renew apps for that iPhone.
func (c iosComputer) able(phone string) bool {
	return time.Since(c.Seen) < iosAlive && c.Xcode && c.Account != "no" && slices.Contains(c.Phones, phone)
}

// iosApp is an app, put together from what every computer knows of it.
type iosApp struct {
	ID, Name, Phone string
	On              iosInstalled // what is on the iPhone
	By              string       // the computer that put it there
	Builds          []iosBuild   // newest first
	Cards           map[string]iosCard
}

type iosBuild struct {
	Path              string
	By                string // the computer that has it
	Made, Until, Kept time.Time
}

func readSmall(file string, v any) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func iosComputersHere() map[string]iosComputer {
	out := map[string]iosComputer{}
	des, _ := os.ReadDir(iosPath("shared"))
	for _, de := range des {
		var c iosComputer
		if id := de.Name(); plainName(id) && readSmall(iosPath("shared", id, "computer.json"), &c) == nil {
			c.ID, c.Name = id, oneLineName(cmp.Or(c.Name, id))
			out[id] = c
		}
	}
	return out
}

func oneLineName(s string) string {
	return shortened(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s), 60)
}

func iosApps() []iosApp {
	byID := map[string]*iosApp{}
	cards, _ := filepath.Glob(iosPath("shared", "*", "apps", "*", "app.json"))
	gone := map[string]time.Time{}
	for _, file := range cards {
		dir := filepath.Dir(file)
		id, computer := filepath.Base(dir), filepath.Base(filepath.Dir(filepath.Dir(dir)))
		var c iosCard
		if !plainName(id) || !plainName(computer) || readSmall(file, &c) != nil || c.ID != id {
			continue
		}
		a := byID[id]
		if a == nil {
			a = &iosApp{ID: id, Cards: map[string]iosCard{}}
			byID[id] = a
		}
		a.Cards[computer] = c
		if c.Removed.After(gone[id]) {
			gone[id] = c.Removed
		}
		if a.Name == "" || c.Source {
			a.Name = oneLineName(cmp.Or(c.Name, id))
		}
		if a.Phone == "" || c.Source {
			a.Phone = c.Phone
		}
		if c.Installed.At.After(a.On.At) {
			a.On, a.By = c.Installed, computer
		}
		if c.Dir != "" && plainName(c.Dir) && plainName(c.File) && strings.HasSuffix(c.File, ".app") {
			p := filepath.Join(dir, c.Dir, c.File)
			if fi, err := os.Lstat(p); err == nil && fi.IsDir() { // or it is still on its way here
				a.Builds = append(a.Builds, iosBuild{p, computer, c.Made, c.Until, c.Kept})
			}
		}
	}
	var out []iosApp
	for id, a := range byID {
		slices.SortFunc(a.Builds, func(x, y iosBuild) int {
			return cmp.Or(y.Made.Compare(x.Made), y.Until.Compare(x.Until))
		})
		if t := gone[id]; !t.IsZero() && t.After(a.On.At) && (len(a.Builds) == 0 || t.After(a.Builds[0].Made)) {
			continue
		}
		out = append(out, *a)
	}
	slices.SortFunc(out, func(x, y iosApp) int { return cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)) })
	return out
}

// left is how long the app on the iPhone still opens.
func (a iosApp) left() time.Duration { return time.Until(a.On.Until) }

// turn is this computer's place in line for the app: 0 is first.
func (a iosApp) turn(all map[string]iosComputer) int {
	me := iosMe()
	rank := func(id string) string { // those with the source first
		if a.Cards[id].Source {
			return "0" + id
		}
		return "1" + id
	}
	n := 0
	for id, c := range all {
		if id != me && rank(id) < rank(me) && c.able(a.Phone) && a.Cards[id].Trouble == "" {
			n++
		}
	}
	return n
}

// change edits this computer's card of an app.
func iosChange(id string, change func(*iosCard)) error {
	dir := iosPath("shared", iosMe(), "apps", id)
	iosShare()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	os.MkdirAll(iosHere(id), 0o700)
	return locked(iosHere(id, "card.lock"), func() error {
		var c iosCard
		readSmall(filepath.Join(dir, "app.json"), &c)
		c.ID = id
		change(&c)
		return writeJSON(filepath.Join(dir, "app.json"), c)
	})
}

// keep puts a signed app in the shared folder in place of what this computer
// had there. It is a folder of its own each time: on the other computers the
// old one stays whole until the new one is.
func (a iosApp) keep(app string, made time.Time, change func(*iosCard)) error {
	p, err := readProfile(app)
	if err != nil {
		return err
	}
	base := iosPath("shared", iosMe(), "apps", a.ID)
	dir := strconv.FormatInt(time.Now().UnixMilli(), 36)
	if err := os.MkdirAll(filepath.Join(base, dir), 0o700); err != nil {
		return err
	}
	if err := copyApp(app, filepath.Join(base, dir, filepath.Base(app))); err != nil {
		return err
	}
	old := ""
	err = iosChange(a.ID, func(c *iosCard) {
		old = c.Dir
		c.Name, c.Phone, c.Dir, c.File, c.Made, c.Until, c.Trouble = a.Name, a.Phone, dir, filepath.Base(app), made, p.until, ""
		c.Kept = time.Now()
		if change != nil {
			change(c)
		}
	})
	if err == nil && old != "" && plainName(old) && old != dir {
		os.RemoveAll(filepath.Join(base, old))
	}
	return err
}

func copyApp(from, to string) error {
	if out, err := exec.Command("cp", "-R", from, to).CombinedOutput(); err != nil {
		return fmt.Errorf("copying %s: %v %s", filepath.Base(from), err, bytes.TrimSpace(out))
	}
	return nil
}

// ---------------------------------------------------------------------------
// this computer's part

// iosSource is how this computer builds an app.
type iosSource struct {
	Script string `json:"script,omitempty"` // a script of yours: run with BUILD_ONLY=1, it leaves the app at App
	App    string `json:"app,omitempty"`

	Project string `json:"project,omitempty"` // or a folder with an Xcode project
	Scheme  string `json:"scheme,omitempty"`
	Team    string `json:"team,omitempty"`
}

func (a iosApp) source() (s iosSource, ok bool) {
	err := readSmall(iosHere(a.ID, "source.json"), &s)
	return s, err == nil && (s.Script != "" || s.Project != "")
}

// profile is what an app's embedded profile says.
type profile struct {
	until   time.Time
	team    string
	app     string // <team>.<bundle ID>
	devices []string
	all     bool // a paid account's, for devices it needn't list
}

var (
	profileUntil   = regexp.MustCompile(`<key>ExpirationDate</key>\s*<date>([^<]+)</date>`)
	profileTeam    = regexp.MustCompile(`<key>TeamIdentifier</key>\s*<array>\s*<string>([^<]+)</string>`)
	profileApp     = regexp.MustCompile(`<key>application-identifier</key>\s*<string>([^<]+)</string>`)
	profileDevices = regexp.MustCompile(`(?s)<key>ProvisionedDevices</key>\s*<array>(.*?)</array>`)
	plistString    = regexp.MustCompile(`<string>([^<]*)</string>`)
)

// readProfile reads an app's profile, or a .mobileprovision: a signed envelope
// with a property list in plain text inside.
func readProfile(path string) (p profile, err error) {
	if strings.HasSuffix(path, ".app") {
		path = filepath.Join(path, "embedded.mobileprovision")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	first := func(re *regexp.Regexp) string {
		if m := re.FindSubmatch(b); m != nil {
			return string(m[1])
		}
		return ""
	}
	if p.until, err = time.Parse(time.RFC3339, first(profileUntil)); err != nil {
		return p, fmt.Errorf("%s doesn't say when it ends", filepath.Base(path))
	}
	p.team, p.app = first(profileTeam), first(profileApp)
	for _, m := range plistString.FindAllStringSubmatch(first(profileDevices), -1) {
		p.devices = append(p.devices, m[1])
	}
	p.all = bytes.Contains(b, []byte("<key>ProvisionsAllDevices</key>"))
	return p, nil
}

func bundleID(app string) string {
	out, _ := exec.Command("plutil", "-extract", "CFBundleIdentifier", "raw", filepath.Join(app, "Info.plist")).Output()
	return strings.TrimSpace(string(out))
}

func appName(app string) string {
	for _, k := range []string{"CFBundleDisplayName", "CFBundleName"} {
		if out, err := exec.Command("plutil", "-extract", k, "raw", filepath.Join(app, "Info.plist")).Output(); err == nil && len(bytes.TrimSpace(out)) > 0 {
			return oneLineName(strings.TrimSpace(string(out)))
		}
	}
	return strings.TrimSuffix(filepath.Base(app), ".app")
}

// usable says what is wrong with a signed app, nil when it can go on the iPhone.
func usable(app, id, phone string, enough time.Duration) error {
	p, err := readProfile(app)
	switch {
	case err != nil:
		return err
	case bundleID(app) != id:
		return fmt.Errorf("%s isn't %s", filepath.Base(app), id)
	case !p.all && !slices.Contains(p.devices, phone):
		return errors.New("its profile isn't for this iPhone")
	case time.Until(p.until) < enough:
		return fmt.Errorf("its signature is only good until %s", stampText(p.until))
	}
	if out, err := exec.Command("codesign", "--verify", "--strict", app).CombinedOutput(); err != nil {
		return fmt.Errorf("its signature isn't whole: %s", bytes.TrimSpace(out))
	}
	return nil
}

var errSignedOut = errors.New("Xcode is signed out of your Apple ID: sign in again under Xcode › Settings › Apple Accounts")

// xcodeAccount: "yes" when Xcode is signed in, "no" when not, "" when it doesn't say.
func xcodeAccount() string {
	out, err := exec.Command("sh", "-c", "defaults export com.apple.dt.Xcode - | plutil -extract DVTDeveloperAccountManagerAppleIDLists json -o - -").Output()
	var lists map[string][]any
	if err != nil || json.Unmarshal(out, &lists) != nil || len(lists) == 0 {
		return ""
	}
	for _, l := range lists {
		if len(l) > 0 {
			return "yes"
		}
	}
	return "no"
}

func haveXcode() bool {
	cmd := exec.Command("xcrun", "--find", "devicectl")
	cmd.Env = xcodeEnv()
	return cmd.Run() == nil
}

func xcodeProfiles() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Developer", "Xcode", "UserData", "Provisioning Profiles")
}

// runLogged runs a command with all it says going to a file.
func runLogged(w io.Writer, limit time.Duration, dir string, env []string, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = dir, append(xcodeEnv(), env...)
	cmd.WaitDelay = 5 * time.Second
	var tail bytes.Buffer
	cmd.Stdout = io.MultiWriter(w, &tail)
	cmd.Stderr = cmd.Stdout
	if err := cmd.Run(); err != nil {
		return &toolError{tail.String(), err}
	}
	return nil
}

// renew makes a newly signed version of the app: from its source if this
// computer has it and it builds, else from the newest version there is. say
// tells how it went; an error leaves everything as it was.
func (a iosApp) renew(say func(string, ...any)) error {
	os.MkdirAll(iosHere(a.ID), 0o700)
	return locked(iosHere(a.ID, "lock"), func() error { return a.renewLocked(say) })
}

func (a iosApp) renewLocked(say func(string, ...any)) (err error) {
	if xcodeAccount() == "no" {
		return errSignedOut
	}
	src, hasSource := a.source()
	if !hasSource && len(a.Builds) == 0 {
		return errors.New("neither its source nor the app itself is on this computer")
	}
	team := src.Team
	if len(a.Builds) > 0 {
		if p, err := readProfile(a.Builds[0].Path); err == nil {
			team = cmp.Or(team, p.team)
		}
	}
	if team = cmp.Or(team, signingTeam()); team == "" {
		return errors.New("no Apple Development certificate on this computer: sign in under Xcode › Settings › Apple Accounts")
	}
	next := iosHere(a.ID, "next")
	os.RemoveAll(next)
	if err := os.MkdirAll(next, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(next)
	// Xcode uses a profile until it has ended: set aside, it asks for a new one
	putBack := setProfilesAside(team+"."+a.ID, iosHere(a.ID, "old-profiles"))
	defer func() {
		if err != nil {
			putBack()
		}
	}()

	var whyNot error
	if hasSource {
		began := time.Now()
		logf, lerr := os.Create(iosHere(a.ID, "build.log"))
		if lerr != nil {
			return lerr
		}
		built, berr := src.build(logf, a.ID, team, a.Phone)
		if berr == nil {
			berr = usable(built, a.ID, a.Phone, iosEnough)
		}
		if berr == nil {
			berr = copyApp(built, filepath.Join(next, filepath.Base(built)))
		}
		logf.Close()
		if berr == nil {
			if err := a.keep(filepath.Join(next, filepath.Base(built)), began, func(c *iosCard) { c.Source = true }); err != nil {
				return err
			}
			say("%s: built from its current source", a.Name)
			return nil
		}
		whyNot = berr
		if len(a.Builds) == 0 {
			return fmt.Errorf("it didn't build: %v (all of it: %s)", berr, iosHere(a.ID, "build.log"))
		}
		say("%s: its source didn't build (%v; all of it: %s), so the version you have gets a new signature", a.Name, berr, iosHere(a.ID, "build.log"))
	}

	logf, err := os.Create(iosHere(a.ID, "sign.log"))
	if err != nil {
		return err
	}
	defer logf.Close()
	b := a.Builds[0]
	signed := filepath.Join(next, filepath.Base(b.Path))
	if err := copyApp(b.Path, signed); err != nil {
		return err
	}
	if err := signAgain(logf, signed, a.ID, team, iosHere(a.ID, "stub")); err != nil {
		return fmt.Errorf("it couldn't be signed: %w", err)
	}
	if err := usable(signed, a.ID, a.Phone, iosEnough); err != nil {
		return fmt.Errorf("signed anew, but %v", err)
	}
	if err := a.keep(signed, b.Made, nil); err != nil {
		return err
	}
	if whyNot != nil {
		notify("iPhone apps", a.Name+" didn't build from its source, so the version you have was renewed instead.")
	}
	say("%s: signed anew", a.Name)
	return nil
}

// setProfilesAside moves Xcode's profiles for an app out of its way.
func setProfilesAside(app, to string) (putBack func()) {
	files, _ := filepath.Glob(filepath.Join(xcodeProfiles(), "*.mobileprovision"))
	os.MkdirAll(to, 0o700)
	moved := map[string]string{}
	for _, f := range files {
		if p, err := readProfile(f); err == nil && p.app == app {
			if aside := filepath.Join(to, filepath.Base(f)); os.Rename(f, aside) == nil {
				moved[aside] = f
			}
		}
	}
	return func() {
		for aside, f := range moved {
			if !fileExists(f) {
				os.Rename(aside, f)
			}
		}
	}
}

// signingTeam is the team of this Mac's newest development certificate.
func signingTeam() (team string) {
	out, _ := exec.Command("security", "find-certificate", "-a", "-c", "Apple Development", "-p").Output()
	var newest time.Time
	for {
		var b *pem.Block
		if b, out = pem.Decode(out); b == nil {
			return team
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err == nil && c.NotAfter.After(newest) && len(c.Subject.OrganizationalUnit) > 0 {
			newest, team = c.NotAfter, c.Subject.OrganizationalUnit[0]
		}
	}
}

// awake is a command that keeps the Mac from falling asleep halfway.
func awake(argv ...string) (string, []string) {
	if haveExec("caffeinate") {
		return "caffeinate", append([]string{"-i"}, argv...)
	}
	return argv[0], argv[1:]
}

// build makes the app from its source, and returns where it is.
func (s iosSource) build(w io.Writer, id, team, phone string) (string, error) {
	if s.Script != "" {
		if s.App != "" { // or a failed build would hand in the previous one
			if isDir(s.App) && strings.HasSuffix(s.App, ".app") {
				os.RemoveAll(s.App)
			}
		}
		name, args := awake(s.Script)
		if err := runLogged(w, 2*time.Hour, filepath.Dir(s.Script), []string{"BUILD_ONLY=1", "DEVICE=" + phone,
			"DESTINATION=generic/platform=iOS", "TEAM=" + team}, name, args...); err != nil {
			return "", err
		}
		if !isDir(s.App) {
			return "", fmt.Errorf("%s left no %s", filepath.Base(s.Script), filepath.Base(s.App))
		}
		return s.App, nil
	}
	if fileExists(filepath.Join(s.Project, "project.yml")) && haveExec("xcodegen") {
		if err := runLogged(w, 5*time.Minute, s.Project, nil, "xcodegen", "generate", "--quiet"); err != nil {
			return "", err
		}
	}
	what, err := xcodeProject(s.Project)
	if err != nil {
		return "", err
	}
	out := iosHere("builds", filepath.Base(s.Project)+"-"+hashOf(s.Project)[:8])
	products := filepath.Join(out, "Build", "Products", "Release-iphoneos")
	old, _ := filepath.Glob(filepath.Join(products, "*.app"))
	for _, o := range old {
		os.RemoveAll(o)
	}
	name, args := awake(append(append([]string{"xcodebuild"}, what...), "-scheme", s.Scheme, "-configuration", "Release",
		"-destination", "generic/platform=iOS", "-derivedDataPath", out, "-allowProvisioningUpdates", "-allowProvisioningDeviceRegistration",
		"DEVELOPMENT_TEAM="+team, "CODE_SIGN_STYLE=Automatic", "build")...)
	if err := runLogged(w, 2*time.Hour, s.Project, nil, name, args...); err != nil {
		return "", err
	}
	apps, _ := filepath.Glob(filepath.Join(products, "*.app"))
	for _, a := range apps {
		if id == "" && len(apps) == 1 || id != "" && bundleID(a) == id {
			return a, nil
		}
	}
	return "", fmt.Errorf("the scheme %s made %d apps, and none of them is the one", s.Scheme, len(apps))
}

// xcodeProject is the folder's workspace or project, as xcodebuild takes it.
func xcodeProject(dir string) ([]string, error) {
	for flag, glob := range map[string]string{"-workspace": "*.xcworkspace"} {
		if m, _ := filepath.Glob(filepath.Join(dir, glob)); len(m) == 1 {
			return []string{flag, m[0]}, nil
		}
	}
	m, _ := filepath.Glob(filepath.Join(dir, "*.xcodeproj"))
	switch len(m) {
	case 1:
		return []string{"-project", m[0]}, nil
	case 0:
		return nil, fmt.Errorf("no Xcode project in %s", shortHome(dir))
	}
	return nil, fmt.Errorf("%d Xcode projects in %s: tshare can't tell which", len(m), shortHome(dir))
}

func shortHome(p string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, home+"/") {
		return "~" + p[len(home):]
	}
	return p
}

// ---------------------------------------------------------------------------
// installing

var (
	errLocked = errors.New("the iPhone is locked: unlock it")
	errFull   = errors.New("the iPhone has the 3 self-built apps a free Apple ID allows already: delete one first")
)

// place puts the newest version that is whole on the iPhone, and takes that down.
func (a iosApp) place() error {
	var why error = errors.New("a newer version of it isn't here yet")
	for _, b := range a.Builds {
		if b.Made.Before(a.On.Made) || b.Made.Equal(a.On.Made) && !b.Until.After(a.On.Until) {
			continue // what is on the iPhone is newer: this one's successor is still on its way here
		}
		if why = usable(b.Path, a.ID, a.Phone, time.Hour); why != nil {
			continue // still on its way here, say
		}
		err := devicectl(10*time.Minute, nil, "device", "install", "app", "--device", a.Phone, b.Path)
		if err != nil {
			said := err.Error()
			if te := (*toolError)(nil); errors.As(err, &te) {
				said = te.out
			}
			switch {
			case strings.Contains(said, "maximum number"):
				return errFull
			case strings.Contains(said, "locked"):
				return errLocked
			}
			return err
		}
		return iosChange(a.ID, func(c *iosCard) {
			c.Name, c.Phone, c.Trouble = a.Name, a.Phone, ""
			c.Installed = iosInstalled{At: time.Now(), Until: b.Until, Made: b.Made}
		})
	}
	return why
}

// deadLink: this Mac's own helper holds on to a connection that is gone. It
// comes back by itself, afresh.
func deadLink(err error) bool {
	var te *toolError
	return errors.As(err, &te) && strings.Contains(te.out, "error 4016")
}

func freshHelper() {
	exec.Command("pkill", "-x", "remotepairingd").Run()
	time.Sleep(min(5*time.Second, iosTick))
}

// ---------------------------------------------------------------------------
// the process

func iosRun() {
	lock := iosRuns.begin()
	if lock == nil {
		return
	}
	defer lock.Close()
	forgetHerald()
	w := &iosWorker{me: programMark(), said: map[string]string{}, failed: map[string]time.Time{}, wait: map[string]time.Time{}}
	for {
		w.round()
		if !iosRuns.Wanted() {
			log.Printf("ios: nothing to do any more")
			return
		}
		iosRuns.follow(w.me)
		time.Sleep(iosTick)
	}
}

type iosWorker struct {
	me      string
	said    map[string]string    // what was said last about an app, to say it once
	failed  map[string]time.Time // an app's last failed renewal
	wait    map[string]time.Time // an iPhone away from here isn't tried again before
	learned time.Time
	carded  iosComputer
	fixed   bool // the helper was started afresh, this time round
}

func (w *iosWorker) say(f string, a ...any) { iosLogf(f, a...) }

// trouble is what keeps an app from being renewed: in the log once, on the
// app's card for the other computers, and to the person once a day.
func (w *iosWorker) trouble(a iosApp, err error, tell bool) {
	why := ""
	if err != nil {
		why = err.Error()
	}
	if w.said[a.ID] != why {
		w.said[a.ID] = why
		if why != "" {
			w.say("%s: %s", a.Name, why)
		}
		if c, ok := a.Cards[iosMe()]; why != "" || ok && c.Trouble != "" {
			iosChange(a.ID, func(c *iosCard) { c.Name, c.Phone, c.Trouble = a.Name, a.Phone, why })
		}
	}
	if why == "" || !tell {
		return
	}
	told := iosHere("told")
	if fi, err := os.Stat(told); err == nil && time.Since(fi.ModTime()) < 24*time.Hour {
		return
	}
	os.WriteFile(told, nil, 0o600)
	notify("iPhone apps", fmt.Sprintf("%s %s. %s.", a.Name, opensText(a.On.Until), capital(why)))
}

func (w *iosWorker) round() {
	w.fixed = false
	if time.Since(w.learned) > 30*time.Minute {
		if learnIPhones() == nil {
			w.learned = time.Now()
		}
	}
	w.card()
	apps, all := iosApps(), iosComputersHere()
	ready := map[string][]iosApp{} // by iPhone
	for _, a := range apps {
		if a.Phone == "" {
			continue
		}
		turn := a.turn(all)
		due := a.left() < iosTurns[min(turn, len(iosTurns)-1)]
		fresh := len(a.Builds) > 0 && a.Builds[0].Made.After(a.On.Made)
		if len(a.Builds) > 0 && (fresh || due) {
			// one that another computer has just made is that one's to install, too
			if b := a.Builds[0]; b.By != iosMe() && time.Since(b.Kept) < 10*iosTick && all[b.By].able(a.Phone) {
				continue
			}
		}
		if !due && !fresh {
			w.trouble(a, nil, false)
			continue
		}
		if len(a.Builds) == 0 || time.Until(a.Builds[0].Until) < iosEnough && due {
			if t := w.failed[a.ID]; time.Since(t) < iosRetry && w.said[a.ID] != errSignedOut.Error() {
				continue
			}
			w.failed[a.ID] = time.Now()
			if err := a.renew(w.say); err != nil {
				w.trouble(a, err, true)
				continue
			}
			delete(w.failed, a.ID)
			for _, b := range iosApps() { // as it is now
				if b.ID == a.ID {
					a = b
				}
			}
		}
		ready[a.Phone] = append(ready[a.Phone], a)
	}
	for phone, list := range ready {
		w.deliver(phone, list)
	}
}

func (w *iosWorker) deliver(phone string, list []iosApp) {
	if time.Now().Before(w.wait[phone]) {
		return
	}
	locked, far, done, err := reach(phone, w.say)
	if deadLink(err) && !w.fixed {
		w.fixed = true
		freshHelper()
		locked, far, done, err = reach(phone, w.say)
	}
	defer done()
	if err == nil && locked {
		err = errLocked
	}
	if err != nil || far {
		w.wait[phone] = time.Now().Add(5 * iosTick) // getting through to it from afar takes more than a look
	}
	for _, a := range list {
		e := err
		if e == nil {
			if e = a.place(); e == nil {
				w.trouble(a, nil, false)
				os.Remove(iosHere("told"))
				for _, b := range iosApps() {
					if b.ID == a.ID {
						w.say("%s: installed, %s", a.Name, opensText(b.On.Until))
					}
				}
				continue
			}
		}
		w.trouble(a, e, a.left() < 24*time.Hour || errors.Is(e, errFull))
	}
}

// card keeps what this computer says of itself up to date: at once when it
// changes, and now and then to say it is still there.
func (w *iosWorker) card() {
	c := iosComputer{ID: iosMe(), Name: computerName(), Names: w.carded.Names, Xcode: haveXcode()}
	for _, n := range computerAliases() { // one that can't be asked for now stays
		if !slices.Contains(c.Names, n) {
			c.Names = append(slices.Clone(c.Names), n)
		}
	}
	if c.Device = w.carded.Device; c.Device == "" && computerID != nil {
		c.Device = computerID()
	}
	if c.Xcode {
		c.Account = xcodeAccount()
	}
	for id := range loadIPhones() {
		c.Phones = append(c.Phones, id)
	}
	slices.Sort(c.Phones)
	switch {
	case !c.Xcode:
		c.Trouble = "Xcode isn't installed there"
	case c.Account == "no":
		c.Trouble = "Xcode is signed out of your Apple ID there"
	case len(c.Phones) == 0:
		c.Trouble = "no iPhone is paired with it yet"
	}
	seen := w.carded.Seen
	w.carded.Seen = time.Time{}
	if sameAs(w.carded, c) && time.Since(seen) < iosAlive/3 {
		w.carded.Seen = seen
		return
	}
	c.Seen = time.Now()
	dir := filepath.Join(iosShare(), c.ID)
	os.MkdirAll(dir, 0o700)
	if writeJSON(filepath.Join(dir, "computer.json"), c) == nil {
		w.carded = c
	}
}

func sameAs(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// ---------------------------------------------------------------------------
// the command

func cmdIOS(args []string) {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	var err error
	if runtime.GOOS != "darwin" && sub != "" && sub != "--json" {
		err = errors.New("only a Mac with Xcode can sign and install iPhone apps")
		sub = "none"
	}
	switch sub {
	case "none":
	case "", "status", "ls", "--json":
		iosShow(sub == "--json" || slices.Contains(args, "--json"))
	case "add":
		err = iosAdd(args)
	case "record":
		err = iosRecord(args)
	case "renew", "now":
		err = iosRenew(args)
	case "remove", "rm", "forget":
		err = iosRemove(args)
	case "bridge":
		err = iosBridge(args)
	case "phone":
		err = iosPhone(args)
	case "run":
		iosRun()
	default:
		err = fmt.Errorf("there is no `tshare ios %s` (tshare help ios)", sub)
	}
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

func stampText(t time.Time) string {
	if d := time.Until(t); d > 300*24*time.Hour || d < -300*24*time.Hour {
		return t.Local().Format("2 Jan 2006")
	}
	return t.Local().Format("Mon 2 Jan 15:04")
}

func opensText(until time.Time) string {
	switch {
	case until.IsZero():
		return "isn't on the iPhone yet"
	case time.Now().After(until):
		return "stopped opening " + stampText(until)
	}
	return "opens until " + stampText(until)
}

// findIOS finds an app by its name, its bundle ID, or the start or end of either.
func findIOS(word string) (iosApp, error) {
	var fit []iosApp
	var names []string
	w := strings.ToLower(word)
	for _, a := range iosApps() {
		names = append(names, a.Name)
		n, id := strings.ToLower(a.Name), strings.ToLower(a.ID)
		if n == w || id == w {
			return a, nil
		}
		if strings.HasPrefix(n, w) || strings.HasPrefix(id, w) || strings.HasSuffix(id, "."+w) {
			fit = append(fit, a)
		}
	}
	if len(fit) == 1 {
		return fit[0], nil
	}
	return iosApp{}, fmt.Errorf("no single app %q: %s", word, cmp.Or(strings.Join(names, ", "), "there is none yet (tshare ios add)"))
}

// iosRecord is `tshare ios record <App.app> <iPhone's UDID> <script>`, for the end
// of an install script of your own: what it installed is kept signed from then on.
// --waiting: it is built, but couldn't be installed yet.
func iosRecord(args []string) error {
	waiting := slices.Contains(args, "--waiting")
	args = slices.DeleteFunc(args, func(s string) bool { return s == "--waiting" })
	if len(args) != 3 {
		return errors.New("tshare ios record <App.app> <the iPhone's UDID> <your install script> [--waiting]")
	}
	app, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	script, err := filepath.Abs(args[2])
	if err != nil {
		return err
	}
	if !fileExists(script) {
		return fmt.Errorf("%s isn't there", args[2])
	}
	return iosTake(app, args[1], iosSource{Script: script, App: app}, waiting)
}

// iosTake makes an app that was just built one that is kept signed.
func iosTake(app, phone string, src iosSource, waiting bool) error {
	id := bundleID(app)
	if !plainName(id) {
		return fmt.Errorf("%s has no bundle ID", app)
	}
	known := false
	for _, a := range iosApps() {
		known = known || a.ID == id
	}
	if err := os.MkdirAll(iosHere(id), 0o700); err != nil {
		return err
	}
	if err := writeJSON(iosHere(id, "source.json"), src); err != nil {
		return err
	}
	p, err := readProfile(app)
	if err != nil {
		return err
	}
	a := iosApp{ID: id, Name: appName(app), Phone: phone}
	now := time.Now()
	if err := a.keep(app, now, func(c *iosCard) {
		c.Source, c.Removed = true, time.Time{}
		if !waiting {
			c.Installed = iosInstalled{At: now, Until: p.until, Made: now}
		}
	}); err != nil {
		return err
	}
	iosMe()
	if !known {
		fmt.Printf("  ✓ %s is kept signed and up to date from now on (tshare ios)\n", a.Name)
	}
	iosRuns.atLogin()
	iosRuns.start()
	return nil
}

// iosAdd is `tshare ios add <folder with an Xcode project>`.
func iosAdd(args []string) error {
	var src iosSource
	phone, dir := "", ""
	for i := 0; i < len(args); i++ {
		to := map[string]*string{"--scheme": &src.Scheme, "--team": &src.Team, "--phone": &phone}[args[i]]
		switch {
		case to != nil && i+1 < len(args):
			i++
			*to = args[i]
		case strings.HasPrefix(args[i], "-") || dir != "":
			return errors.New("tshare ios add <folder with an Xcode project> [--scheme name] [--phone name] [--team id]")
		default:
			dir = args[i]
		}
	}
	dir, err := filepath.Abs(expandHome(cmp.Or(dir, ".")))
	if err != nil {
		return err
	}
	src.Project = dir
	if xcodeAccount() == "no" {
		return errSignedOut
	}
	if err := learnIPhones(); err != nil {
		return err
	}
	p, err := pickIPhone(phone)
	if err != nil {
		return err
	}
	if fileExists(filepath.Join(dir, "project.yml")) && haveExec("xcodegen") {
		if err := runLogged(io.Discard, 5*time.Minute, dir, nil, "xcodegen", "generate", "--quiet"); err != nil {
			return err
		}
	}
	if src.Scheme == "" {
		if src.Scheme, err = onlyScheme(dir); err != nil {
			return err
		}
	}
	team := cmp.Or(src.Team, signingTeam())
	if team == "" {
		return errors.New("no Apple Development certificate on this computer: sign in under Xcode › Settings › Apple Accounts")
	}
	fmt.Printf("  building %s…\n", src.Scheme)
	os.MkdirAll(iosHere(), 0o700)
	logf, err := os.Create(iosHere("add.log"))
	if err != nil {
		return err
	}
	app, err := src.build(logf, "", team, p.UDID)
	logf.Close()
	if err != nil {
		return fmt.Errorf("it didn't build: %v (all of it: %s)", err, shortHome(iosHere("add.log")))
	}
	id := bundleID(app)
	if err := usable(app, id, p.UDID, time.Hour); err != nil {
		return err
	}
	if err := iosTake(app, p.UDID, src, true); err != nil {
		return err
	}
	a, err := findIOS(id)
	if err != nil {
		return err
	}
	return iosDeliver([]iosApp{a}, func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) })
}

func onlyScheme(dir string) (string, error) {
	what, err := xcodeProject(dir)
	if err != nil {
		return "", err
	}
	cmd := exec.Command("xcodebuild", append(what, "-list", "-json")...)
	cmd.Env = xcodeEnv()
	out, err := cmd.Output()
	var l struct{ Project, Workspace struct{ Schemes []string } }
	if i := bytes.IndexByte(out, '{'); err != nil || i < 0 || json.Unmarshal(out[i:], &l) != nil {
		return "", fmt.Errorf("xcodebuild can't list the schemes of %s: %v", shortHome(dir), err)
	}
	s := append(l.Project.Schemes, l.Workspace.Schemes...)
	name := strings.TrimSuffix(filepath.Base(what[1]), filepath.Ext(what[1]))
	switch {
	case len(s) == 1:
		return s[0], nil
	case slices.Contains(s, name):
		return name, nil
	}
	return "", fmt.Errorf("which scheme? --scheme one of: %s", strings.Join(s, ", "))
}

// iosDeliver installs apps now, with somebody watching: a locked iPhone gets a
// moment to be unlocked. What can't be done is left to the process.
func iosDeliver(apps []iosApp, say func(string, ...any)) error {
	byPhone := map[string][]iosApp{}
	for _, a := range apps {
		byPhone[a.Phone] = append(byPhone[a.Phone], a)
	}
	var failed error
	for phone, list := range byPhone {
		say("reaching %s…", cmp.Or(loadIPhones()[phone].Name, "the iPhone"))
		locked, _, done, err := reach(phone, say)
		for end, asked := time.Now().Add(iosPatience), false; err == nil && locked && time.Now().Before(end); {
			if !asked {
				asked = true
				say("unlock the iPhone…")
			}
			time.Sleep(min(3*time.Second, iosPatience/10))
			locked, err = lockState(phone, 12*time.Second)
		}
		if err == nil && locked {
			err = errLocked
		}
		for _, a := range list {
			e := err
			if e == nil {
				say("%s: installing…", a.Name)
				e = a.place()
			}
			if e != nil {
				say("✗ %s isn't installed yet: %v", a.Name, e)
				failed = errors.New("it goes on trying in the background (tshare ios)")
				continue
			}
			if b, ferr := findIOS(a.ID); ferr == nil {
				say("✓ %s is on the iPhone, and %s", b.Name, opensText(b.On.Until))
			}
		}
		done()
	}
	return failed
}

func iosRenew(args []string) error {
	apps := iosApps()
	if len(args) > 0 {
		apps = nil
		for _, w := range args {
			a, err := findIOS(w)
			if err != nil {
				return err
			}
			apps = append(apps, a)
		}
	}
	return iosRenewAll(apps, func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) })
}

// iosRenewAll renews apps now and puts them on the iPhone, saying each step.
func iosRenewAll(apps []iosApp, say func(string, ...any)) error {
	if len(apps) == 0 {
		return errors.New("no app yet: tshare ios add <folder with an Xcode project>")
	}
	if xcodeAccount() == "no" {
		return errSignedOut
	}
	var ready []iosApp
	var failed error
	for _, a := range apps {
		say("%s: building and signing…", a.Name)
		if err := a.renew(say); err != nil {
			if errors.Is(err, errSignedOut) {
				return err
			}
			say("✗ %s: %v", a.Name, err)
			failed = errors.New("not everything was renewed")
			continue
		}
		if b, err := findIOS(a.ID); err == nil {
			ready = append(ready, b)
		}
	}
	if err := iosDeliver(ready, say); err != nil {
		return err
	}
	return failed
}

func iosRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("tshare ios remove <app>")
	}
	a, err := findIOS(args[0])
	if err != nil {
		return err
	}
	base := iosPath("shared", iosMe(), "apps", a.ID)
	old := ""
	if err := iosChange(a.ID, func(c *iosCard) {
		old = c.Dir
		*c = iosCard{ID: a.ID, Name: a.Name, Phone: a.Phone, Removed: time.Now()}
	}); err != nil {
		return err
	}
	if old != "" && plainName(old) {
		os.RemoveAll(filepath.Join(base, old))
	}
	os.RemoveAll(iosHere(a.ID))
	fmt.Printf("  ✓ %s is not renewed any more, by any computer. It stays on the iPhone, and %s\n", a.Name, opensText(a.On.Until))
	return nil
}

// iosJoined: this computer has just been given the shared folder.
func iosJoined(say func(string, ...any)) {
	iosMake()
	if runtime.GOOS != "darwin" {
		say("⚠ keeping an iPhone's apps signed takes a Mac with Xcode: this computer only keeps the copies")
		return
	}
	learnIPhones()
	(&iosWorker{}).card()
	needs := iosNeeds()
	if len(needs) == 0 {
		say("✓ this Mac helps to keep your iPhone's apps signed from now on (tshare ios)")
	} else {
		say("this Mac can help to keep your iPhone's apps signed as soon as you:")
		for _, l := range needs {
			say("  ○ %s", l)
		}
	}
	iosRuns.atLogin()
	iosRuns.start()
}

// iosNeeds is what is left to do on this Mac before it can.
func iosNeeds() (out []string) {
	switch account := xcodeAccount(); {
	case !haveXcode():
		return []string{"install Xcode from the App Store, and open it once"}
	case account == "no":
		out = append(out, "sign in to the same Apple ID: Xcode › Settings › Apple Accounts")
	}
	if len(loadIPhones()) == 0 {
		out = append(out, "connect the iPhone to this Mac with a cable once, tap Trust, and turn on Developer Mode there")
	}
	return out
}

func iosCheck() (ok bool, line string) {
	apps := iosApps()
	if len(apps) == 0 {
		return true, ""
	}
	ok = true
	first, why := apps[0], ""
	for _, a := range apps {
		if a.On.Until.Before(first.On.Until) {
			first = a
		}
		if c := a.Cards[iosMe()]; c.Trouble != "" && why == "" {
			why = c.Trouble
		}
	}
	if !iosRuns.running() {
		why = cmp.Or(why, "the process that renews them isn't running (tshare resume)")
	}
	line = fmt.Sprintf("iPhone apps: %d kept signed; %s %s", len(apps), first.Name, opensText(first.On.Until))
	if why != "" || first.left() < 0 {
		ok = false
		if why != "" {
			line += " · " + why
		}
	}
	return ok, line + " · tshare ios"
}

func iosShow(asJSON bool) {
	apps, all, phones := iosApps(), iosComputersHere(), loadIPhones()
	if asJSON {
		type app struct {
			ID      string    `json:"id"`
			Name    string    `json:"name"`
			Phone   string    `json:"phone"`
			Until   time.Time `json:"opens_until"`
			Trouble string    `json:"trouble,omitempty"`
		}
		out := struct {
			Apps      []app             `json:"apps"`
			Phones    map[string]iPhone `json:"phones"`
			Computers []iosComputer     `json:"computers"`
		}{Apps: []app{}, Phones: phones, Computers: []iosComputer{}}
		for _, a := range apps {
			out.Apps = append(out.Apps, app{a.ID, a.Name, a.Phone, a.On.Until, a.Cards[iosMe()].Trouble})
		}
		for _, c := range all {
			out.Computers = append(out.Computers, c)
		}
		for id, p := range out.Phones { // what it announces itself with is between it and Xcode
			p.TXT, p.Instance = nil, ""
			out.Phones[id] = p
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return
	}
	if len(apps) == 0 {
		fmt.Println("  no iPhone app yet. An app you build yourself stops opening after 7 days (a free")
		fmt.Println("  Apple ID) or a year; tshare can keep it signed and up to date:")
		fmt.Println("    tshare ios add <folder with an Xcode project>")
		return
	}
	iosRuns.start()
	fmt.Println()
	for _, l := range iosLines(apps, all, phones) {
		fmt.Println("  " + l)
	}
	fmt.Println("\n  now: tshare ios renew [app] · another computer for this: tshare computers add --iphone")
}

// iosLines is how the apps and their iPhones are doing, for a person.
func iosLines(apps []iosApp, all map[string]iosComputer, phones map[string]iPhone) (out []string) {
	w := 0
	for _, a := range apps {
		w = max(w, len([]rune(a.Name)))
	}
	me := iosMe()
	used := map[string]bool{}
	troubles := map[string][]string{}
	for _, a := range apps {
		used[a.Phone] = true
		line := fmt.Sprintf("%-*s  %s", w, a.Name, opensText(a.On.Until))
		if len(a.Builds) > 0 && a.Builds[0].Made.After(a.On.Made) && !a.On.At.IsZero() {
			line += " · a newer version is waiting"
		}
		if c, ok := all[a.By]; ok && a.By != me {
			line += " · by " + c.Name
		}
		out = append(out, line)
		if why := a.Cards[me].Trouble; why != "" {
			troubles[why] = append(troubles[why], a.Name)
		}
	}
	for why, names := range troubles {
		slices.Sort(names)
		out = append(out, fmt.Sprintf("⚠ %s: %s", strings.Join(names, ", "), why))
	}
	for id := range used {
		p, ok := phones[id]
		if !ok {
			continue
		}
		far := "also through Tailscale (" + cmp.Or(p.Tailnet, p.Addr) + "), on any Wi-Fi"
		if err := p.canBridge(); err != nil {
			far = "only on this network: " + err.Error()
		}
		out = append(out, fmt.Sprintf("📱 %s: %s", p.Name, far))
	}
	return out
}

// iosComputers is what each computer does for this (computers.go).
func iosComputers() (out []computerRow) {
	if !fileExists(iosHere("id")) {
		return nil
	}
	apps, me := iosApps(), iosMe()
	for id, c := range iosComputersHere() {
		r := computerRow{ID: c.Device, Names: append([]string{c.Name}, c.Names...), Self: id == me, Seen: c.Seen, Here: time.Since(c.Seen) < iosAlive/2,
			Part: computerPart{Icon: "📱", Todo: c.Trouble}}
		if id == me && c.Trouble != "" {
			r.Part.Todo = strings.TrimSuffix(c.Trouble, " there")
		}
		n := 0
		for _, a := range apps {
			if a.Cards[id].Source {
				n++
			}
		}
		switch {
		case n > 0:
			r.Part.Does = fmt.Sprintf("builds and signs %d iPhone %s", n, plural(n, "app", "apps"))
		case len(apps) == 0:
			r.Part.Does = "ready for iPhone apps: none has been added yet"
		default:
			r.Part.Does = "signs the iPhone apps when the others can't"
		}
		out = append(out, r)
	}
	return out
}

// iosNews is how the apps are doing, a line each.
func iosNews() (out []newsLine) {
	for _, a := range iosApps() {
		n := newsLine{"✓", a.Name + " " + opensText(a.On.Until)}
		if why := a.Cards[iosMe()].Trouble; why != "" {
			n.Mark, n.Text = "⚠", n.Text+": "+why
		} else if a.left() < 0 {
			n.Mark = "⚠"
		}
		out = append(out, n)
	}
	return out
}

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

// signAgain gives an app a new signature without its source: Xcode makes a
// little app by the same name, only so that Apple hands out a new profile, and
// the app is signed with that.
func signAgain(w io.Writer, app, id, team, stub string) error {
	if m, _ := filepath.Glob(filepath.Join(app, "PlugIns", "*.appex")); len(m) > 0 {
		return errors.New("it has extensions, which need a profile each: only its source can renew it")
	}
	os.RemoveAll(stub)
	defer os.RemoveAll(stub)
	proj := filepath.Join(stub, "Stub.xcodeproj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		return err
	}
	os.WriteFile(filepath.Join(stub, "main.c"), []byte("int main(void) { return 0; }\n"), 0o600)
	if err := os.WriteFile(filepath.Join(proj, "project.pbxproj"), []byte(strings.NewReplacer("{{ID}}", id, "{{TEAM}}", team).Replace(stubProject)), 0o600); err != nil {
		return err
	}
	name, args := awake("xcodebuild", "-project", proj, "-target", "Stub", "-configuration", "Release", "-sdk", "iphoneos",
		"-allowProvisioningUpdates", "-allowProvisioningDeviceRegistration", "SYMROOT="+filepath.Join(stub, "out"), "OBJROOT="+filepath.Join(stub, "tmp"), "build")
	if err := runLogged(w, 20*time.Minute, stub, nil, name, args...); err != nil {
		return err
	}
	made := filepath.Join(stub, "out", "Release-iphoneos", "Stub.app")
	b, err := os.ReadFile(filepath.Join(made, "embedded.mobileprovision"))
	if err != nil {
		return err
	}
	// what the app may do stays as it is; the certificate is the one Xcode took
	rights, err := exec.Command("codesign", "-d", "--entitlements", "-", "--xml", app).Output()
	if err != nil || len(rights) == 0 {
		return fmt.Errorf("reading its entitlements: %v", err)
	}
	ent := filepath.Join(stub, "entitlements.plist")
	if err := os.WriteFile(ent, rights, 0o600); err != nil {
		return err
	}
	if err := runLogged(w, time.Minute, stub, nil, "codesign", "-d", "--extract-certificates="+filepath.Join(stub, "cert"), made); err != nil {
		return err
	}
	der, err := os.ReadFile(filepath.Join(stub, "cert0"))
	if err != nil {
		return err
	}
	cert := sha1Hex(der)
	if err := os.WriteFile(filepath.Join(app, "embedded.mobileprovision"), b, 0o644); err != nil {
		return err
	}
	inside, _ := filepath.Glob(filepath.Join(app, "Frameworks", "*"))
	for _, f := range inside { // from the inside out: another computer may have signed these
		if strings.HasSuffix(f, ".framework") || strings.HasSuffix(f, ".dylib") {
			if err := runLogged(w, time.Minute, stub, nil, "codesign", "--force", "--sign", cert, "--preserve-metadata=identifier,entitlements", f); err != nil {
				return err
			}
		}
	}
	return runLogged(w, 5*time.Minute, stub, nil, "codesign", "--force", "--sign", cert, "--entitlements", ent, "--generate-entitlement-der", app)
}

func sha1Hex(b []byte) string { // how codesign names a certificate
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:])
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// stubProject is the least Xcode project that makes an app: one C file, signed
// automatically. Only its profile is of use (signAgain).
const stubProject = `// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		A00000000000000000000001 = {isa = PBXProject; attributes = {LastUpgradeCheck = 1600; }; buildConfigurationList = A00000000000000000000002; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; hasScannedForEncodings = 0; knownRegions = (en, Base); mainGroup = A00000000000000000000003; productRefGroup = A00000000000000000000004; projectDirPath = ""; projectRoot = ""; targets = (A00000000000000000000005); };
		A00000000000000000000002 = {isa = XCConfigurationList; buildConfigurations = (A00000000000000000000006); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		A00000000000000000000003 = {isa = PBXGroup; children = (A00000000000000000000007, A00000000000000000000004); sourceTree = "<group>"; };
		A00000000000000000000004 = {isa = PBXGroup; children = (A00000000000000000000008); name = Products; sourceTree = "<group>"; };
		A00000000000000000000005 = {isa = PBXNativeTarget; buildConfigurationList = A00000000000000000000009; buildPhases = (A0000000000000000000000A); buildRules = (); dependencies = (); name = Stub; productName = Stub; productReference = A00000000000000000000008; productType = "com.apple.product-type.application"; };
		A00000000000000000000006 = {isa = XCBuildConfiguration; buildSettings = {SDKROOT = iphoneos; }; name = Release; };
		A00000000000000000000007 = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = main.c; sourceTree = "<group>"; };
		A00000000000000000000008 = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Stub.app; sourceTree = BUILT_PRODUCTS_DIR; };
		A00000000000000000000009 = {isa = XCConfigurationList; buildConfigurations = (A0000000000000000000000B); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		A0000000000000000000000A = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (A0000000000000000000000C); runOnlyForDeploymentPostprocessing = 0; };
		A0000000000000000000000B = {isa = XCBuildConfiguration; buildSettings = {CODE_SIGN_STYLE = Automatic; DEVELOPMENT_TEAM = "{{TEAM}}"; GENERATE_INFOPLIST_FILE = YES; IPHONEOS_DEPLOYMENT_TARGET = 16.0; PRODUCT_BUNDLE_IDENTIFIER = "{{ID}}"; PRODUCT_NAME = "$(TARGET_NAME)"; TARGETED_DEVICE_FAMILY = "1,2"; }; name = Release; };
		A0000000000000000000000C = {isa = PBXBuildFile; fileRef = A00000000000000000000007; };
	};
	rootObject = A00000000000000000000001;
}
`
