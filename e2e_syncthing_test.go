//go:build unix && e2e && !nosyncthing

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

// Syncthing invites with the real binary on every device: a stand-in
// Syncthing behind each, found through the config.xml in that device's own
// HOME. One command on the device that joins, and both ends are set up.
func TestE2ESyncthing(t *testing.T) {
	studio, laptop := newEnv(t), newEnv(t)
	host := stStudio(t)
	host.lives(studio.home)
	me := newFakeSyncthing(t, "laptop")
	me.lives(laptop.home)

	// a device with no Syncthing can't invite, and says what would help
	if _, errs, code := newEnv(t).tryShare(nil, "syncthing", "-l"); code == 0 || !strings.Contains(errs, "no Syncthing found") {
		t.Errorf("without Syncthing: exit %d\n%s", code, errs)
	}

	r := studio.share("syncthing", "-l")
	link := strings.TrimSuffix(r.URL, "/") + "/"
	if r.Mode != "syncthing" || r.Title != "Syncthing · studio" || !strings.Contains(r.Target, "2 folders: Notes, ") {
		t.Errorf("the share's record: %+v", r)
	}
	if ls := studio.ok("ls"); !strings.Contains(ls, " syncthing ") || !strings.Contains(ls, "Syncthing invite · 2 folders") {
		t.Errorf("ls should list the invite:\n%s", ls)
	}
	code, body := httpGet(link + "invite.json")
	var doc stInviteDoc
	if json.Unmarshal([]byte(body), &doc) != nil || code != 200 || doc.Device != host.id || len(doc.Folders) != 2 || !doc.Introducer {
		t.Fatalf("invite.json: %d %s", code, body)
	}
	if code, page := httpGet(link, "Accept", "text/html"); code != 200 || !strings.Contains(page, host.id) || !strings.Contains(page, "join.sh") {
		t.Errorf("the page behind the link: %d", code)
	}

	// the laptop: tshare syncthing join <link> <where>
	sync := filepath.Join(laptop.work, "Sync")
	out := laptop.ok("syncthing", "join", link, sync)
	if d := me.device(host.id); d == nil || d["name"] != "studio" || d["introducer"] != true {
		t.Errorf("the studio on the laptop: %v\n%s", d, out)
	}
	if f := me.folder("notes-abcde"); f == nil || f["path"] != filepath.Join(sync, "Notes") || f["markerName"] != ".stfolder" {
		t.Errorf("Notes on the laptop: %v", f)
	}
	if d := host.device(me.id); d == nil || d["name"] != "laptop" {
		t.Errorf("the laptop in the studio: %v", d)
	}
	for _, id := range []string{"notes-abcde", "pics"} {
		if with := host.sharedWith(id); with[len(with)-1] != me.id {
			t.Errorf("%s should be shared with the laptop: %v", id, with)
		}
	}
	if !strings.Contains(out, "✓ studio has this device now") {
		t.Errorf("the laptop should say it is done:\n%s", out)
	}
	eventually(t, "the join to be counted", 10*time.Second, func() bool {
		rec, _ := studio.state(r.ID)
		return rec.Downloads == 1
	})
	if log := studio.shareLog(r.ID); !strings.Contains(log, "laptop joined") {
		t.Errorf("the studio's log should say who joined:\n%s", log)
	}

	// a third device, with no tshare at all: the command the invite prints
	if _, err := exec.LookPath("curl"); err == nil {
		tablet := newEnv(t)
		pad := newFakeSyncthing(t, "tablet")
		pad.lives(tablet.home)
		cmd := exec.Command("sh", "-c", "curl -fsS '"+link+"join.sh' | sh")
		cmd.Env, cmd.Dir = tablet.vars, tablet.work
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("curl … | sh: %v\n%s", err, out)
		}
		if f := pad.folder("notes-abcde"); f == nil || f["path"] != filepath.Join(tablet.home, "Notes") || pad.device(host.id) == nil {
			t.Errorf("Notes on the tablet: %v", f)
		}
		// everybody is on the folder in the studio — which, as the introducer, is how they meet
		if with := strings.Join(host.sharedWith("notes-abcde"), " "); with != host.id+" "+me.id+" "+pad.id {
			t.Errorf("the studio's Notes should be shared with both: %s", with)
		}
	}
	for name, f := range map[string]*fakeSyncthing{"studio": host, "laptop": me} {
		if _, replaced := f.log(); len(replaced) != 0 {
			t.Errorf("on the %s something was replaced: %v", name, replaced)
		}
	}
	studio.ok("rm", r.ID)

	// one named folder, for one device: the invite is gone once it is used
	notes := filepath.Join(studio.work, "Journal")
	os.Mkdir(notes, 0o755)
	one := studio.share("--syncthing", "-l", "-n", "1", "--syncthing-solo", "--ro", notes)
	if rec, _ := studio.state(one.ID); !strings.Contains(rec.Target, "1 folder: Journal") {
		t.Errorf("a folder Syncthing didn't have should be added and offered: %+v", rec)
	}
	laptop.ok("syncthing", "join", one.URL)
	var journal stObj
	me.mu.Lock()
	for _, f := range me.folders {
		if stStr(f, "label") == "Journal" {
			journal = f
		}
	}
	me.mu.Unlock()
	if journal == nil || journal["type"] != "receiveonly" || journal["path"] != filepath.Join(laptop.home, "Journal") {
		t.Errorf("Journal on the laptop, to receive: %v", journal)
	}
	eventually(t, "the invite to end after its one use", 30*time.Second, func() bool {
		_, running := studio.state(one.ID)
		return !running
	})
	if _, errs, code := laptop.run("syncthing", "join", one.URL); code == 0 || !strings.Contains(errs, "isn't answering") {
		t.Errorf("a used-up invite: exit %d\n%s", code, errs)
	}
}

// In a terminal the invite prints the one command, the tshare one, and what
// to do where there is no shell.
func TestE2ESyncthingAnnounces(t *testing.T) {
	studio := newEnv(t)
	host := stStudio(t)
	host.lives(studio.home)
	p := studio.start("syncthing", "-l", "--no-qr", "--no-copy", "--no-notify", "--no-open", "--no-repl")
	cmd := p.waitFor(t, "  curl  ")
	if !strings.HasPrefix(cmd, "curl -fsS 'http") || !strings.Contains(cmd, "/join.sh' | sh") {
		t.Errorf("the one command: %q", cmd)
	}
	p.waitFor(t, "devices that join meet each other")
	out := p.output()
	for _, want := range []string{"Syncthing invite · 2 folders: Notes, ", "🔄 run the curl line on each device that joins studio", "with tshare there    tshare syncthing join http", "with no shell there"} {
		if !strings.Contains(out, want) {
			t.Errorf("it should print %q:\n%s", want, out)
		}
	}
	t.Logf("what `tshare syncthing` prints:\n%s", out)
}
