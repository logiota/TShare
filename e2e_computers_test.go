//go:build unix && e2e && !noios && !nosyncthing

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// standInSync does what Syncthing does with the shared folder: what one
// computer writes under its own name turns up on the other.
func standInSync(t *testing.T, a, b *env) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	share := func(e *env) string { return filepath.Join(e.home, ".tshare", "ios", "shared") }
	own := func(e *env) string {
		id, _ := os.ReadFile(filepath.Join(e.home, ".tshare", "ios", "here", "id"))
		return string(id)
	}
	go func() {
		for {
			for _, way := range [][2]*env{{a, b}, {b, a}} {
				id := own(way[0])
				if id == "" || own(way[1]) == "" {
					continue
				}
				from, to := filepath.Join(share(way[0]), id), filepath.Join(share(way[1]), id)
				exec.Command("rsync", "-a", "--delete", from+"/", to+"/").Run()
			}
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()
}

// Two Macs keep one iPhone's app signed. The second is added with the one
// command `tshare computers add` prints, has no tshare before that, and takes
// over when the first can't: with the app it got from there, not its source.
func TestE2EComputersKeepAnIPhoneGoing(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"curl", "rsync"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	first, second := aMac(t), aMac(t)
	host := newFakeSyncthing(t, "desk")
	if _, errs, code := first.run("computers", "add", "--iphone"); code == 0 || !strings.Contains(errs, "brew install syncthing") {
		t.Errorf("without Syncthing it should say what is missing: %d %s", code, errs)
	}
	host.lives(first.home)
	me := newFakeSyncthing(t, "couch")
	me.lives(second.home)
	first.xcode("here", true)
	first.ok("ios", "add", first.project("one"))

	if _, errs, code := first.run("computers", "add"); code == 0 || !strings.Contains(errs, "--iphone") {
		t.Errorf("with nothing to give it should ask what it is for: %d %s", code, errs)
	}
	out := first.ok("computers", "add", "--iphone")
	if !strings.Contains(out, "curl -fsS https://"+fakeHost) || !strings.Contains(out, "/join.sh | sh") || !strings.Contains(out, "Good once") {
		t.Fatalf("computers add should print the one command:\n%s", out)
	}
	var rec stateRec
	recs, _ := filepath.Glob(filepath.Join(first.home, ".tshare", "shares", "*.json"))
	for _, f := range recs {
		b, _ := os.ReadFile(f)
		json.Unmarshal(b, &rec)
	}
	f := host.folders[len(host.folders)-1]
	if !strings.HasPrefix(stStr(f, "id"), "tshare-ios-") || stStr(f, "path") != filepath.Join(first.home, ".tshare", "ios", "shared") {
		t.Fatalf("the shared folder on the first: %v", f)
	}
	// a plain invite doesn't hand it on, and an old tshare refuses this one
	if _, body := httpGet(rec.LAN + "invite.json"); !strings.Contains(body, `"tshare_syncthing":0`) || !strings.Contains(body, `"tshare_computers":1`) {
		t.Errorf("invite.json: %s", body)
	}

	// on the other Mac, which has no tshare: the command puts it there
	second.xcode("signed-out", true)
	second.xcode("here", true)
	cmd := exec.Command("sh", "-c", "curl -fsS '"+strings.TrimRight(rec.LAN, "/")+"/join.sh' | sh")
	cmd.Env, cmd.Dir = append(second.vars, "PATH="+second.fakes+":/usr/bin:/bin:/usr/sbin:/sbin"), second.work
	b, err := cmd.CombinedOutput()
	out = string(b)
	if err != nil {
		t.Fatalf("curl … | sh: %v\n%s", err, out)
	}
	for _, want := range []string{"1 putting tshare on this computer", "2 joining desk", "✓ added the device desk", "✓ desk has this device now", "sign in to the same Apple ID"} {
		if !strings.Contains(out, want) {
			t.Errorf("the command should say %q:\n%s", want, out)
		}
	}
	if fi, err := os.Stat(filepath.Join(second.home, ".local", "bin", "tshare")); err != nil || fi.Mode()&0o111 == 0 {
		t.Errorf("tshare on the second: %v", err)
	}
	if g := me.folder(stStr(f, "id")); g == nil || g["path"] != filepath.Join(second.home, ".tshare", "ios", "shared") || g["type"] != "sendreceive" {
		t.Errorf("the shared folder on the second: %v", g)
	}
	if with := host.sharedWith(stStr(f, "id")); with[len(with)-1] != me.id {
		t.Errorf("the first should share it with the second: %v", with)
	}
	standInSync(t, first, second)

	defer func() {
		if t.Failed() {
			ls, _ := exec.Command("find", filepath.Join(first.home, ".tshare", "ios"), filepath.Join(second.home, ".tshare", "ios")).Output()
			t.Logf("%s\nfirst: %s\nsecond: %s\n%s", ls, first.iosLog(), second.iosLog(), out)
		}
	}()
	// each sees the other, and what is left to do there
	eventually(t, "the first to hear from the second", 15*time.Second, func() bool {
		out = first.ok("computers")
		return strings.Contains(out, "couch") && strings.Contains(out, "⚠ Xcode is signed out of your Apple ID there")
	})
	var list []computer
	if json.Unmarshal([]byte(first.ok("computers", "--json")), &list); len(list) != 2 || !list[0].Self {
		t.Errorf("two computers, this one first, whatever each part calls them:\n%s", out)
	}
	second.xcode("signed-out", false)
	eventually(t, "the second to be ready", 15*time.Second, func() bool { return !strings.Contains(first.ok("computers"), "signed out") })

	// the first is signed out: the second signs what it has, and installs it
	first.xcode("signed-out", true)
	eventually(t, "the first to say so", 15*time.Second, func() bool { return strings.Contains(second.ok("computers"), "signed out") })
	first.age(40 * time.Hour)
	second.waitInstalled(1, "one again-")
	eventually(t, "the first to know the app opens again", 15*time.Second, func() bool { return first.opensFor() > 3*24*time.Hour })
	if out := first.ok("ios"); !strings.Contains(out, "by "+strings.TrimSuffix(hostnameOf(t), ".local")) {
		t.Errorf("tshare ios on the first should say who did it:\n%s", out)
	}
	if n := len(first.installed()); n != 1 {
		t.Errorf("the first installed %d times; the last was the second's to do", n)
	}
}

func hostnameOf(t *testing.T) string {
	name, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	return name
}
