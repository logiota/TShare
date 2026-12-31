//go:build unix && !noios

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// tshare ios: your own iPhone apps, kept signed and up to date
//
// An app you build yourself stops opening when its signature ends: after 7 days
// with a free Apple ID, a year with a paid one. A process in the background
// (resident.go) sees to it before that. It builds the app from its current
// source; when that doesn't build, it signs the version that is installed anew.
// Then it installs it with Xcode's own tools, which leaves the app's data alone,
// whether the iPhone is on this network or elsewhere on the tailnet
// (iphone_link.go).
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
