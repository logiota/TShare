//go:build unix && !nosyncthing

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// a stand-in for Syncthing: the part of its REST API an invite uses, with
// its rules — a POST of something that exists replaces it, a PATCH swaps the
// children it is given, an ID has check letters. No test goes near a real one.

const stAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// stCheck is the check letter Syncthing puts after 13 letters of a device ID.
func stCheck(s string) byte {
	factor, sum := 1, 0
	for i := 0; i < len(s); i++ {
		add := factor * strings.IndexByte(stAlphabet, s[i])
		factor = 3 - factor
		sum += add/32 + add%32
	}
	return stAlphabet[(32-sum%32)%32]
}

// stTestID is a device ID as Syncthing writes one: 8 groups of 7.
func stTestID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	raw := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])
	var full string
	for i := 0; i < 52; i += 13 {
		full += raw[i:i+13] + string(stCheck(raw[i:i+13]))
	}
	return stChunk(full)
}

func stChunk(full string) string {
	var groups []string
	for i := 0; i < len(full); i += 7 {
		groups = append(groups, full[i:i+7])
	}
	return strings.Join(groups, "-")
}

// stCanon is what /rest/svc/deviceid does: any way of writing an ID, checked,
// and written the one way.
func stCanon(id string) (string, error) {
	id = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(id))
	if len(id) != 56 {
		return "", fmt.Errorf("device ID invalid: incorrect length")
	}
	for i := 0; i < 56; i += 14 {
		if strings.Trim(id[i:i+14], stAlphabet) != "" || stCheck(id[i:i+13]) != id[i+13] {
			return "", fmt.Errorf("device ID invalid: check digit incorrect")
		}
	}
	return stChunk(id), nil
}

const (
	// Syncthing's default folder as a fresh install has it: this device is on it
	stFolderDefaults = `{
  "id": "",
  "label": "",
  "filesystemType": "basic",
  "path": "~",
  "type": "sendreceive",
  "devices": [
    {
      "deviceID": "%s",
      "introducedBy": "",
      "encryptionPassword": ""
    }
  ],
  "rescanIntervalS": 3600,
  "fsWatcherEnabled": true,
  "minDiskFree": {
    "value": 1,
    "unit": "%%"
  },
  "paused": false,
  "markerName": ".stfolder"
}`
	// the same with nobody on it
	stFolderDefaultsBare = `{
  "id": "",
  "label": "",
  "filesystemType": "basic",
  "path": "~",
  "type": "sendreceive",
  "devices": [],
  "rescanIntervalS": 3600,
  "fsWatcherEnabled": true,
  "paused": false,
  "markerName": ".stfolder"
}`
	// one laid out so that taking the folder's own lines out leaves bad JSON
	stFolderDefaultsOdd = `{
  "id": "",
  "label": "",
  "path": "~",
  "devices": [],
  "rescanIntervalS": 3600,
  "type": "sendreceive"
}`
	stDeviceDefaults = `{
  "deviceID": "",
  "name": "",
  "addresses": [
    "dynamic"
  ],
  "compression": "metadata",
  "introducer": false,
  "paused": false,
  "autoAcceptFolders": false
}`
)

type fakeSyncthing struct {
	t        *testing.T
	srv      *httptest.Server
	id, key  string
	defaults string // its default folder, as text; "" is a Syncthing too old to have one

	mu       sync.Mutex
	devices  []stObj
	folders  []stObj
	writes   []string // every request that changed something
	replaced []string // …and every one that put something in the place of what was there
	denied   int
}

func newFakeSyncthing(t *testing.T, name string) *fakeSyncthing {
	t.Helper()
	f := &fakeSyncthing{t: t, id: stTestID(name), key: "key-of-" + name}
	f.defaults = fmt.Sprintf(stFolderDefaults, f.id)
	f.devices = []stObj{{"deviceID": f.id, "name": name, "addresses": []any{"dynamic"}, "compression": "metadata"}}
	f.folders = []stObj{} // none is [], as Syncthing says it
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSyncthing) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-API-Key") != f.key {
		f.denied++
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	send := func(v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		b, _ := json.MarshalIndent(v, "", "  ") // as Syncthing writes it
		w.Write(b)
	}
	text := func(s string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, s)
	}
	read := func() stObj {
		var o stObj
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil || o == nil {
			http.Error(w, "invalid character in the body", http.StatusBadRequest)
			return nil
		}
		return o
	}
	path := strings.TrimPrefix(r.URL.Path, "/rest/")
	if r.Method != "GET" {
		f.writes = append(f.writes, r.Method+" "+path)
	}
	kind, id, one := strings.Cut(strings.TrimPrefix(path, "config/"), "/")
	list, idKey := &f.folders, "id"
	if kind == "devices" {
		list, idKey = &f.devices, "deviceID"
	}
	find := func(id string) int {
		for i, o := range *list {
			if stStr(o, idKey) == id {
				return i
			}
		}
		return -1
	}
	switch {
	case path == "system/status" && r.Method == "GET":
		send(stObj{"myID": f.id, "uptime": 12, "startTime": "2026-01-02T03:04:05Z"})
	case path == "svc/deviceid" && r.Method == "GET":
		if id, err := stCanon(r.URL.Query().Get("id")); err != nil {
			send(stObj{"error": err.Error()})
		} else {
			send(stObj{"id": id})
		}
	case path == "config/defaults/folder" && r.Method == "GET" && f.defaults != "":
		text(f.defaults)
	case path == "config/defaults/device" && r.Method == "GET" && f.defaults != "":
		text(stDeviceDefaults)
	case strings.HasPrefix(path, "config/") && (kind == "devices" || kind == "folders") && !one:
		switch r.Method {
		case "GET":
			send(*list)
		case "POST":
			o := read()
			if o == nil {
				return
			}
			if i := find(stStr(o, idKey)); i >= 0 {
				f.replaced = append(f.replaced, kind+" "+stStr(o, idKey))
				(*list)[i] = o
			} else {
				*list = append(*list, o)
			}
		default:
			f.replaced = append(f.replaced, r.Method+" "+path)
		}
	case strings.HasPrefix(path, "config/") && (kind == "devices" || kind == "folders") && one:
		i := find(id)
		if i < 0 {
			http.Error(w, "No "+strings.TrimSuffix(kind, "s")+" with given ID", http.StatusNotFound)
			return
		}
		switch r.Method {
		case "GET":
			send((*list)[i])
		case "PATCH":
			o := read()
			if o == nil {
				return
			}
			var keys []string
			for k, v := range o {
				(*list)[i][k] = v
				keys = append(keys, k)
			}
			sort.Strings(keys)
			f.writes[len(f.writes)-1] += " " + strings.Join(keys, ",")
		default:
			f.replaced = append(f.replaced, r.Method+" "+path)
		}
	default:
		http.NotFound(w, r)
	}
}

// has adds a folder to the stand-in, as its owner would have: on this device,
// and whatever else the test says about it.
func (f *fakeSyncthing) has(id, label, path string, more stObj) {
	o := stObj{"id": id, "label": label, "path": path, "type": "sendreceive", "devices": []any{map[string]any{"deviceID": f.id}}}
	for k, v := range more {
		o[k] = v
	}
	f.mu.Lock()
	f.folders = append(f.folders, o)
	f.mu.Unlock()
}

func (f *fakeSyncthing) get(list []stObj, key, id string) stObj {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range list {
		if stStr(o, key) == id {
			b, _ := json.Marshal(o) // a copy: the test reads it while requests go on
			var c stObj
			json.Unmarshal(b, &c)
			return c
		}
	}
	return nil
}

func (f *fakeSyncthing) device(id string) stObj { return f.get(f.devices, "deviceID", id) }
func (f *fakeSyncthing) folder(id string) stObj { return f.get(f.folders, "id", id) }

// sharedWith is the devices a folder is shared with, in order.
func (f *fakeSyncthing) sharedWith(id string) []string {
	var out []string
	list, _ := f.folder(id)["devices"].([]any)
	for _, d := range list {
		out = append(out, stStr(d.(map[string]any), "deviceID"))
	}
	return out
}

func (f *fakeSyncthing) log() (writes, replaced []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.writes...), append([]string(nil), f.replaced...)
}

// configXML is the config.xml this Syncthing would have: its API's address
// and key are in <gui>, after a device that has an <address> of its own.
func (f *fakeSyncthing) configXML(addr string, tls bool) string {
	if addr == "" {
		addr = strings.TrimPrefix(strings.TrimPrefix(f.srv.URL, "http://"), "https://")
	}
	return stConfigXML(f.id, f.key, addr, tls)
}

func stConfigXML(id, key, addr string, tls bool) string {
	return fmt.Sprintf(`<configuration version="37">
    <folder id="default" label="Default Folder" path="~/Sync" type="sendreceive">
        <device id="%[1]s" introducedBy=""></device>
    </folder>
    <device id="%[1]s" name="this one" compression="metadata" introducer="false">
        <address>dynamic</address>
        <paused>false</paused>
    </device>
    <gui enabled="true" tls="%[2]t" debugging="false">
        <address>%[3]s</address>
        <apikey>%[4]s</apikey>
        <theme>default</theme>
    </gui>
    <options>
        <listenAddress>default</listenAddress>
    </options>
</configuration>
`, id, tls, addr, key)
}

// stHome is a home folder of the test's own: nothing in it, and nothing in
// the environment, leads to a Syncthing on this machine.
func stHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, v := range []string{"STCONFDIR", "STHOMEDIR", "XDG_STATE_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(v, "")
	}
	return home
}

// lives puts the stand-in's config.xml where Syncthing keeps it under home.
func (f *fakeSyncthing) lives(home string) {
	f.t.Helper()
	dir := filepath.Join(home, ".local", "state", "syncthing")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.xml"), []byte(f.configXML("", false)), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// stInviteOf sets up an invite to a stand-in Syncthing, as `tshare syncthing`
// would, and serves it the way its share does: behind the secret path.
func stInviteOf(t *testing.T, host *fakeSyncthing, edit func(*config)) (s *share, link string, err error) {
	t.Helper()
	c := defaultConfig()
	c.Quiet, c.NoNotify, c.Local, c.Syncthing = true, true, true, true
	c.SyncthingURL, c.SyncthingKey = host.srv.URL, host.key
	if edit != nil {
		edit(c)
	}
	s = &share{cfg: c, token: "tok", password: c.Password, shutdown: make(chan string, 1)}
	s.maxDL.Store(c.MaxDL)
	if took, err := setupSyncthing(c, s); !took || err != nil {
		return s, "", err
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.baseURL = srv.URL + "/tok"
	stServers[s] = srv
	return s, s.baseURL + "/", nil
}

// stServers is the server behind each invite, for a test that ends one.
var stServers = map[*share]*httptest.Server{}

// stInviteOf2 is an invite and the server it is behind.
func stInviteOf2(t *testing.T, host *fakeSyncthing) (*httptest.Server, string) {
	t.Helper()
	s, link := stInvited(t, host, nil)
	return stServers[s], link
}

func stInvited(t *testing.T, host *fakeSyncthing, edit func(*config)) (*share, string) {
	t.Helper()
	s, link, err := stInviteOf(t, host, edit)
	if err != nil {
		t.Fatalf("the invite: %v", err)
	}
	return s, link
}

func stAsk(t *testing.T, method, link string, form url.Values, hdr ...string) (int, string, http.Header) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, link, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "@basic" { // curl -u :password
			req.SetBasicAuth("", hdr[i+1])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

// a studio with three folders: one plain, one whose name is trouble for a
// shell, and one it only stores encrypted.
const stTrouble = "Tom's \"pics\" & `touch BACKTICK` $(touch DOLLAR) \\ ;\ntouch NEWLINE"

// …and the folder it goes in on a device that joins: no backslash, one line
var stTroubleDir = strings.NewReplacer("\\", "-", "\n", "-").Replace(stTrouble)

func stStudio(t *testing.T) *fakeSyncthing {
	t.Helper()
	host := newFakeSyncthing(t, "studio")
	host.has("notes-abcde", "Notes", "/studio/Notes", stObj{"rescanIntervalS": 77})
	host.has("pics", stTrouble, "/studio/pics", stObj{"devices": []any{
		map[string]any{"deviceID": host.id},
		map[string]any{"deviceID": stTestID("nas"), "introducedBy": "", "encryptionPassword": "kept"}}})
	host.has("vault", "Vault", "/studio/vault", stObj{"type": "receiveencrypted"})
	return host
}

// ---------------------------------------------------------------------------

// The stand-in checks IDs as Syncthing does: the ID in Syncthing's own
// documentation passes, and a letter out of place doesn't.
func TestSyncthingStandInKnowsAnID(t *testing.T) {
	const doc = "P56IOI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICQ2"
	if got, err := stCanon(strings.ToLower(strings.ReplaceAll(doc, "-", " "))); err != nil || got != doc {
		t.Errorf("the documented ID: %q, %v", got, err)
	}
	if _, err := stCanon("Q" + doc[1:]); err == nil {
		t.Error("an ID with a wrong letter should fail its check")
	}
	if id := stTestID("x"); len(id) != 63 {
		t.Errorf("a made-up ID: %q", id)
	} else if got, err := stCanon(id); err != nil || got != id {
		t.Errorf("a made-up ID should pass: %q, %v", got, err)
	}
}

// tshare finds Syncthing where Syncthing keeps its config.xml, in the order
// Syncthing looks itself, and reads the API's address and key out of it.
func TestSyncthingFindsItsConfig(t *testing.T) {
	home := stHome(t)
	c := defaultConfig()
	if _, err := stLocal(c); err == nil || !strings.Contains(err.Error(), "no Syncthing found") || !strings.Contains(err.Error(), "--syncthing-url") {
		t.Fatalf("with no Syncthing there should be an error that says what to do: %v", err)
	}
	f := newFakeSyncthing(t, "laptop")
	put := func(dir, addr, key string, tls bool) {
		t.Helper()
		os.MkdirAll(dir, 0o755)
		if err := os.WriteFile(filepath.Join(dir, "config.xml"), []byte(stConfigXML(f.id, key, addr, tls)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found := func(wantBase, wantKey string) {
		t.Helper()
		st, err := stLocal(c)
		if err != nil || st.base != wantBase || st.key != wantKey {
			t.Errorf("found %+v (%v), want %s with key %s", st, err, wantBase, wantKey)
		}
	}
	// before 1.27 it was the config folder; since, the state folder — which wins
	put(filepath.Join(home, ".config", "syncthing"), "127.0.0.1:8384", "old", false)
	found("http://127.0.0.1:8384", "old")
	put(filepath.Join(home, ".local", "state", "syncthing"), "0.0.0.0:8385", "new", true)
	found("https://127.0.0.1:8385", "new") // a bind address isn't somewhere to connect to; tls is https
	// Syncthing's own variable outranks both
	t.Setenv("STCONFDIR", filepath.Join(home, "elsewhere"))
	put(filepath.Join(home, "elsewhere"), "[::]:8386", "env", false)
	found("http://127.0.0.1:8386", "env")
	// the flags outrank the file, each on its own
	c.SyncthingURL = "localhost:9999/"
	found("http://localhost:9999", "env")
	c.SyncthingKey = "mine"
	found("http://localhost:9999", "mine")
	c.SyncthingURL = "ftp://localhost"
	if _, err := stLocal(c); err == nil {
		t.Error("an address that isn't http should be refused")
	}
	// this machine's key is for this machine's Syncthing: it goes nowhere else
	c.SyncthingURL, c.SyncthingKey = "http://nas.example:8384", ""
	if st, err := stLocal(c); err == nil || !strings.Contains(err.Error(), "--syncthing-key") {
		t.Errorf("a Syncthing elsewhere needs its own key, not this one's: %+v %v", st, err)
	}
	c.SyncthingKey = "the nas's"
	found("http://nas.example:8384", "the nas's")
	// a socket is not an address tshare can use
	c = defaultConfig()
	put(filepath.Join(home, "elsewhere"), "/var/run/syncthing.sock", "sock", false)
	if _, err := stLocal(c); err == nil || !strings.Contains(err.Error(), "--syncthing-url") {
		t.Errorf("a unix socket should be an error that says what to do: %v", err)
	}

	// and what it found is what it talks to: the right key gets an answer
	t.Setenv("STCONFDIR", "")
	os.RemoveAll(filepath.Join(home, ".local"))
	os.RemoveAll(filepath.Join(home, ".config"))
	f.lives(home)
	st, err := stLocal(c)
	if err != nil {
		t.Fatal(err)
	}
	if id, name, err := st.who(); err != nil || id != f.id || name != "laptop" {
		t.Errorf("who: %q %q %v", id, name, err)
	}
	st.key = "wrong"
	if _, _, err := st.who(); err == nil || !strings.Contains(err.Error(), "--syncthing-key") {
		t.Errorf("a wrong key should say so: %v", err)
	}
	f.srv.Close()
	st.key = f.key
	if _, _, err := st.who(); err == nil || !strings.Contains(err.Error(), "is it running?") {
		t.Errorf("a Syncthing that is down should say so: %v", err)
	}
}

// The invite offers the folders Syncthing has; a device that says it joined
// becomes a device here and the folders are shared with it — and nothing that
// was there is replaced.
func TestSyncthingInvite(t *testing.T) {
	host := stStudio(t)
	s, link := stInvited(t, host, nil)
	if s.mode != "syncthing" || s.title() != "Syncthing · studio" || !strings.Contains(s.describe(), "2 folders: Notes, ") {
		t.Errorf("the share: mode %q, title %q, %q", s.mode, s.title(), s.describe())
	}
	if hint := s.curlHint(); !strings.Contains(hint, "curl -fsS '"+link+"join.sh' | sh") {
		t.Errorf("the hint should be the one command: %s", hint)
	}

	// the invite as data: this device, and the folders it can hand on
	code, body, _ := stAsk(t, "GET", link+"invite.json", nil)
	var doc stInviteDoc
	if err := json.Unmarshal([]byte(body), &doc); code != 200 || err != nil {
		t.Fatalf("invite.json: %d %v\n%s", code, err, body)
	}
	want := stInviteDoc{Version: 1, Device: host.id, Name: "studio", Introducer: true, Folders: []stOffer{
		{ID: "notes-abcde", Label: "Notes", Type: "sendreceive"}, {ID: "pics", Label: stTrouble, Type: "sendreceive"}}}
	if fmt.Sprint(doc) != fmt.Sprint(want) {
		t.Errorf("the invite is\n %+v, want\n %+v", doc, want)
	}

	// a phone says it joined, its ID typed any old way
	phone := stTestID("phone")
	typed := strings.ToLower(strings.ReplaceAll(phone, "-", " "))
	code, body, _ = stAsk(t, "POST", link+"__join", url.Values{"device": {typed}, "name": {"  my\nphone  "}})
	if code != 200 || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, host.id) {
		t.Fatalf("joining: %d %s", code, body)
	}
	d := host.device(phone)
	if d == nil || d["name"] != "myphone" || d["compression"] != "metadata" || d["introducer"] != false {
		t.Errorf("the phone should be a device there, from Syncthing's defaults, and no introducer: %v", d)
	}
	for _, id := range []string{"notes-abcde", "pics"} {
		if with := host.sharedWith(id); with[len(with)-1] != phone {
			t.Errorf("%s should be shared with the phone: %v", id, with)
		}
	}
	if with := host.sharedWith("vault"); len(with) != 1 {
		t.Errorf("a folder that isn't on offer is nobody's: %v", with)
	}
	// what was there is as it was: a setting, another device's password
	if f := host.folder("notes-abcde"); f["rescanIntervalS"] != float64(77) || f["path"] != "/studio/Notes" {
		t.Errorf("the folder's own settings changed: %v", f)
	}
	if nas := host.folder("pics")["devices"].([]any)[1].(map[string]any); nas["encryptionPassword"] != "kept" {
		t.Errorf("another device's entry changed: %v", nas)
	}
	writes, replaced := host.log()
	if len(replaced) != 0 {
		t.Errorf("nothing that exists may be replaced: %v", replaced)
	}
	if got := strings.Join(writes, " | "); got != "POST config/devices | PATCH config/folders/notes-abcde devices | PATCH config/folders/pics devices" {
		t.Errorf("the changes made: %s", got)
	}
	if s.dl.Load() != 1 {
		t.Errorf("a join counts as a use of the link: %d", s.dl.Load())
	}

	// joining again changes nothing, and uses nothing up
	code, _, _ = stAsk(t, "POST", link+"__join", url.Values{"device": {phone}})
	if again, _ := host.log(); code != 200 || len(again) != len(writes) || s.dl.Load() != 1 {
		t.Errorf("a second join: %d, changes %v, uses %d", code, again[len(writes):], s.dl.Load())
	}

	// what isn't a device ID, and this device's own, are refused
	for name, id := range map[string]string{"nonsense": "not-an-id", "a wrong letter": "Q" + phone[1:], "its own": host.id, "none": ""} {
		code, body, _ := stAsk(t, "POST", link+"__join", url.Values{"device": {id}})
		if code != 400 || !strings.Contains(body, `"ok":false`) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if after, _ := host.log(); len(after) != len(writes) {
		t.Errorf("a refused join changed something: %v", after[len(writes):])
	}

	// the rest of the link
	for path, want := range map[string]int{"__join": 405, "nope": 404, "invite.json/x": 404} {
		if code, _, _ := stAsk(t, "GET", link+path, nil); code != want {
			t.Errorf("GET %s: %d, want %d", path, code, want)
		}
	}
	if resp, err := http.Get(strings.Replace(link, "/tok/", "/", 1) + "invite.json"); err == nil {
		t.Errorf("without the secret path there is no answer: %d", resp.StatusCode)
	}
	if resp, err := http.PostForm(strings.Replace(link, "/tok/", "/guess/", 1)+"__join", url.Values{"device": {stTestID("stranger")}}); err == nil {
		t.Errorf("a stranger can't join, and isn't told so: %d", resp.StatusCode)
	}
	if after, _ := host.log(); len(after) != len(writes) {
		t.Errorf("a stranger changed something: %v", after[len(writes):])
	}
}

// The page behind the link, for a person: the command, this device's ID, and
// where a device with no shell says its own. Folder names are text, not HTML.
func TestSyncthingPageAndScript(t *testing.T) {
	host := stStudio(t)
	_, link := stInvited(t, host, nil)
	code, page, hdr := stAsk(t, "GET", link, nil, "Accept", "text/html,application/xhtml+xml")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("the page: %d %s", code, hdr.Get("Content-Type"))
	}
	for _, want := range []string{"Sync with studio", host.id, "curl -fsS &#39;" + link + "join.sh&#39; | sh", "tshare syncthing join " + link,
		`data-to="` + link + `__join"`, "Tom&#39;s &#34;pics&#34; &amp; `touch BACKTICK`", "Devices that join meet each other"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page should have %q", want)
		}
	}
	if csp := hdr.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'nonce-") {
		t.Errorf("the page's policy: %q", csp)
	}
	// curl gets the script: at join.sh, and at the link itself
	for _, path := range []string{"join.sh", ""} {
		code, script, hdr := stAsk(t, "GET", link+path, nil, "Accept", "*/*")
		if code != 200 || !strings.HasPrefix(script, "#!/bin/sh\n") || !strings.HasPrefix(hdr.Get("Content-Type"), "text/x-shellscript") ||
			!strings.Contains(script, "LINK='"+link+"'") || !strings.Contains(script, "HOST_ID='"+host.id+"'") {
			t.Errorf("GET %q should be the script: %d %s\n%.200s", path, code, hdr.Get("Content-Type"), script)
		}
		if hdr.Get("Cache-Control") != "no-store" {
			t.Errorf("an invite isn't to be kept: %q", hdr.Get("Cache-Control"))
		}
	}
}

// What is on offer: every folder, or the ones named — a folder Syncthing
// doesn't have yet is added to it. --ro hands out copies to receive; -n ends
// the invite after that many devices; --syncthing-solo introduces nobody.
func TestSyncthingWhatIsOffered(t *testing.T) {
	offered := func(s *share) string {
		var ids []string
		for _, f := range s.srvProxy.(*stInvite).doc.Folders {
			ids = append(ids, f.ID+":"+f.Type)
		}
		return strings.Join(ids, " ")
	}
	dir := t.TempDir()
	notes, fresh, file := filepath.Join(dir, "Notes"), filepath.Join(dir, "Fresh Folder"), filepath.Join(dir, "a.txt")
	os.Mkdir(notes, 0o755)
	os.Mkdir(fresh, 0o755)
	os.WriteFile(file, []byte("x"), 0o644)

	host := newFakeSyncthing(t, "studio")
	if _, _, err := stInviteOf(t, host, nil); err == nil || !strings.Contains(err.Error(), "no folders yet") {
		t.Errorf("with no folders there is nothing to invite to: %v", err)
	}
	host.has("notes-abcde", "Notes", notes+"/", nil) // as Syncthing may write it: with a slash
	host.has("other", "Other", "/studio/other", nil)

	s, _ := stInvited(t, host, func(c *config) { c.ReadOnly, c.SyncthingSolo = true, true })
	if got := offered(s); got != "notes-abcde:receiveonly other:receiveonly" || s.srvProxy.(*stInvite).doc.Introducer {
		t.Errorf("--ro --syncthing-solo offers %q (introducer %v)", got, s.srvProxy.(*stInvite).doc.Introducer)
	}
	// a folder named is the one Syncthing has at that path
	s, _ = stInvited(t, host, func(c *config) { c.Paths = []string{notes, notes} })
	if got := offered(s); got != "notes-abcde:sendreceive" {
		t.Errorf("naming a folder offers %q", got)
	}
	if writes, _ := host.log(); len(writes) != 0 {
		t.Errorf("an invite to what is there changes nothing: %v", writes)
	}
	// one it doesn't have is added there first, from its defaults
	s, _ = stInvited(t, host, func(c *config) { c.Paths = []string{fresh} })
	inv := s.srvProxy.(*stInvite)
	if len(inv.doc.Folders) != 1 || !regexp.MustCompile(`^[a-z0-9]{5}-[a-z0-9]{5}$`).MatchString(inv.doc.Folders[0].ID) || inv.doc.Folders[0].Label != "Fresh Folder" {
		t.Fatalf("a new folder should be offered under an ID like Syncthing's: %+v", inv.doc.Folders)
	}
	if f := host.folder(inv.doc.Folders[0].ID); f == nil || f["path"] != fresh || f["type"] != "sendreceive" || f["markerName"] != ".stfolder" || len(host.sharedWith(stStr(f, "id"))) != 1 {
		t.Errorf("the new folder there: %v", f)
	}
	if _, replaced := host.log(); len(replaced) != 0 {
		t.Errorf("replaced: %v", replaced)
	}
	// a file isn't a folder
	if _, _, err := stInviteOf(t, host, func(c *config) { c.Paths = []string{file} }); err == nil || !strings.Contains(err.Error(), "isn't a folder") {
		t.Errorf("a file: %v", err)
	}

	// -n 1: the first device to join is the last
	s, link := stInvited(t, host, func(c *config) { c.MaxDL = 1 })
	if code, _, _ := stAsk(t, "POST", link+"__join", url.Values{"device": {stTestID("phone")}}); code != 200 {
		t.Fatalf("joining: %d", code)
	}
	select {
	case why := <-s.shutdown:
		if !strings.Contains(why, "used 1 time") {
			t.Errorf("the invite should end because it was used: %q", why)
		}
	default:
		t.Error("-n 1 should end the invite after one device")
	}
}

// `tshare syncthing join <link> [dir]`: the device that joins adds the
// inviting one and its folders, and tells it — one command, both ends done.
func TestSyncthingJoin(t *testing.T) {
	host := stStudio(t)
	_, link := stInvited(t, host, nil)
	home := stHome(t)
	me := newFakeSyncthing(t, "laptop")
	me.lives(home)
	base := filepath.Join(home, "Sync")

	c := defaultConfig()
	c.Paths = []string{link + "join.sh", base} // the link as it was pasted, script and all
	var out bytes.Buffer
	if err := stJoinCmd(c, &out); err != nil {
		t.Fatalf("join: %v\n%s", err, out.String())
	}
	// here: the studio is a device, an introducer, and both folders are under ~/Sync
	if d := me.device(host.id); d == nil || d["name"] != "studio" || d["introducer"] != true || d["compression"] != "metadata" {
		t.Errorf("the studio here: %v", d)
	}
	for id, dir := range map[string]string{"notes-abcde": "Notes", "pics": stTroubleDir} {
		f := me.folder(id)
		if f == nil || f["path"] != filepath.Join(base, dir) || f["type"] != "sendreceive" || f["markerName"] != ".stfolder" || f["fsWatcherEnabled"] != true {
			t.Errorf("%s here: %v", id, f)
		}
		if with := strings.Join(me.sharedWith(id), " "); with != me.id+" "+host.id {
			t.Errorf("%s should be shared with the studio, once: %s", id, with)
		}
	}
	if me.folder("pics")["label"] != stTrouble {
		t.Errorf("the label should arrive as it is: %q", me.folder("pics")["label"])
	}
	// there: this device, and the folders shared with it
	if d := host.device(me.id); d == nil || d["name"] != "laptop" {
		t.Errorf("this device there: %v", d)
	}
	if with := host.sharedWith("notes-abcde"); with[len(with)-1] != me.id {
		t.Errorf("there, Notes should be shared with this device: %v", with)
	}
	for _, want := range []string{"✓ added the device studio", "✓ Notes → " + filepath.Join(base, "Notes"), "✓ studio has this device now"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("it should say %q:\n%s", want, out.String())
		}
	}

	// again: nothing to do, on either side
	mine, _ := me.log()
	theirs, _ := host.log()
	out.Reset()
	if err := stJoinCmd(c, &out); err != nil {
		t.Fatalf("joining again: %v", err)
	}
	mine2, replaced := me.log()
	theirs2, replaced2 := host.log()
	if len(mine2) != len(mine) || len(theirs2) != len(theirs) || len(replaced)+len(replaced2) != 0 {
		t.Errorf("a second join changed: here %v, there %v (replaced %v %v)", mine2[len(mine):], theirs2[len(theirs):], replaced, replaced2)
	}
	if !strings.Contains(out.String(), "· studio is a device here already") || !strings.Contains(out.String(), "· Notes is shared with studio here already") {
		t.Errorf("it should say there was nothing to do:\n%s", out.String())
	}
}

// What a device already has stays as it is: a device it knows keeps its
// settings, a folder it has stays where it is and only gains the new device.
func TestSyncthingJoinKeepsWhatIsThere(t *testing.T) {
	host := stStudio(t)
	_, link := stInvited(t, host, func(c *config) { c.ReadOnly = true })
	home := stHome(t)
	me := newFakeSyncthing(t, "laptop")
	me.lives(home)
	me.mu.Lock()
	me.devices = append(me.devices, stObj{"deviceID": host.id, "name": "the old studio", "introducer": false, "addresses": []any{"tcp://10.0.0.5:22000"}})
	me.mu.Unlock()
	me.has("notes-abcde", "My notes", "/laptop/notes", stObj{"rescanIntervalS": 5, "type": "sendonly"})

	c := defaultConfig()
	c.Paths = []string{link}
	var out bytes.Buffer
	if err := stJoinCmd(c, &out); err != nil {
		t.Fatalf("join: %v\n%s", err, out.String())
	}
	if d := me.device(host.id); d["name"] != "the old studio" || d["introducer"] != false || fmt.Sprint(d["addresses"]) != "[tcp://10.0.0.5:22000]" {
		t.Errorf("a device that was there changed: %v", d)
	}
	f := me.folder("notes-abcde")
	if f["path"] != "/laptop/notes" || f["label"] != "My notes" || f["type"] != "sendonly" || f["rescanIntervalS"] != float64(5) {
		t.Errorf("a folder that was there changed: %v", f)
	}
	if with := strings.Join(me.sharedWith("notes-abcde"), " "); with != me.id+" "+host.id {
		t.Errorf("it should only have gained the studio: %s", with)
	}
	// the one that is new: under the home folder, and — the invite is --ro — to receive
	if p := me.folder("pics"); p == nil || p["type"] != "receiveonly" || !strings.HasPrefix(stStr(p, "path"), home+"/") {
		t.Errorf("the new folder: %v", p)
	}
	writes, replaced := me.log()
	if len(replaced) != 0 || strings.Join(writes, " | ") != "PATCH config/folders/notes-abcde devices | POST config/folders" {
		t.Errorf("changes here: %v, replaced %v", writes, replaced)
	}
	if !strings.Contains(out.String(), "is here already (/laptop/notes): now shared with studio") {
		t.Errorf("it should say the folder was there:\n%s", out.String())
	}
}

// What can go wrong when joining says so, and leaves Syncthing alone.
func TestSyncthingJoinRefuses(t *testing.T) {
	host := stStudio(t)
	_, link := stInvited(t, host, func(c *config) { c.Password = "s3cret" })
	home := stHome(t)
	join := func(args ...string) error {
		c := defaultConfig()
		c.Paths = args
		return stJoinCmd(c, io.Discard)
	}
	if err := join(); err == nil || !strings.Contains(err.Error(), "usage: tshare syncthing join") {
		t.Errorf("no link: %v", err)
	}
	if err := join("Notes"); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Errorf("a folder is not a link: %v", err)
	}
	// the invite has a password
	if err := join(link); err == nil || !strings.Contains(err.Error(), "-p <password>") {
		t.Errorf("without the password: %v", err)
	}
	withPassword := func(home string) error {
		c := defaultConfig()
		c.Paths, c.Password = []string{link}, "s3cret"
		return stJoinCmd(c, io.Discard)
	}
	// no Syncthing on this device
	if err := withPassword(home); err == nil || !strings.Contains(err.Error(), "no Syncthing found") {
		t.Errorf("without Syncthing: %v", err)
	}
	// the inviting device itself
	host.lives(home)
	before, _ := host.log()
	if err := withPassword(home); err == nil || !strings.Contains(err.Error(), "from this device itself") {
		t.Errorf("its own invite: %v", err)
	}
	if after, _ := host.log(); len(after) != len(before) {
		t.Errorf("its own invite changed something: %v", after)
	}
	// with the password, another device gets in
	me := newFakeSyncthing(t, "laptop")
	me.lives(home)
	if err := withPassword(home); err != nil || me.device(host.id) == nil || host.device(me.id) == nil {
		t.Errorf("with the password it should join: %v", err)
	}
	// a link that isn't an invite
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<html>hello</html>") }))
	defer other.Close()
	if err := join(other.URL + "/x/"); err == nil || !strings.Contains(err.Error(), "isn't a tshare Syncthing invite") {
		t.Errorf("some other link: %v", err)
	}
	other.Close()
	if err := join(other.URL + "/x/"); err == nil || !strings.Contains(err.Error(), "isn't answering") {
		t.Errorf("a dead link: %v", err)
	}
}

// ---------------------------------------------------------------------------
// the one command: curl <link>join.sh | sh, with a real sh and a real curl

type stShell struct {
	t        *testing.T
	home     string // the joining device's home: its Syncthing's config.xml is under it
	cwd      string
	password string // the invite's, to fetch the script with
	shell    string // what the script is piped to: sh
}

func newStShell(t *testing.T) *stShell {
	t.Helper()
	for _, tool := range []string{"sh", "curl", "sed", "grep", "tr"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here: the script can't be run", tool)
		}
	}
	return &stShell{t: t, home: t.TempDir(), cwd: t.TempDir(), shell: "sh"}
}

// run fetches the script the way the command does and pipes it to sh.
func (sh *stShell) run(link string, env []string, args ...string) (string, error) {
	sh.t.Helper()
	return sh.pipe(sh.fetch(link), env, args...)
}

func (sh *stShell) fetch(link string) string {
	sh.t.Helper()
	hdr := []string{"Accept", "*/*"}
	if sh.password != "" {
		hdr = append(hdr, "@basic", sh.password)
	}
	code, script, _ := stAsk(sh.t, "GET", link+"join.sh", nil, hdr...)
	if code != 200 {
		sh.t.Fatalf("fetching the script: %d %s", code, script)
	}
	return script
}

func (sh *stShell) pipe(script string, env []string, args ...string) (string, error) {
	sh.t.Helper()
	cmd := exec.Command(sh.shell, append([]string{"-s", "--"}, args...)...)
	cmd.Stdin, cmd.Dir = strings.NewReader(script), sh.cwd
	// only what a login would have: nothing that leads to a Syncthing on this machine
	cmd.Env = append([]string{"HOME=" + sh.home, "PATH=" + os.Getenv("PATH"), "LANG=C"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (sh *stShell) litter() []string {
	var names []string
	for _, dir := range []string{sh.cwd, sh.home} {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if !strings.HasPrefix(e.Name(), ".") {
				names = append(names, e.Name())
			}
		}
	}
	return names
}

// The script is plain sh: it runs the same under whatever sh is here, and
// under dash, which is sh on Debian and Ubuntu.
func TestSyncthingJoinScript(t *testing.T) {
	for _, shell := range []string{"sh", "dash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		t.Run(shell, func(t *testing.T) {
			sh := newStShell(t)
			sh.shell = shell
			host := stStudio(t)
			host.has("odd id/α", "Odd one", "/studio/odd", nil) // an ID a script can't put in a URL
			_, link := stInvited(t, host, nil)
			me := newFakeSyncthing(t, "laptop")
			me.lives(sh.home)
			base := filepath.Join(sh.home, "My Sync")

			out, err := sh.run(link, nil, base)
			if err != nil {
				t.Fatalf("the script failed: %v\n%s", err, out)
			}
			// here: the studio, an introducer; the folders, from this Syncthing's defaults, under the folder given
			if d := me.device(host.id); d == nil || d["name"] != "studio" || d["introducer"] != true || fmt.Sprint(d["addresses"]) != "[dynamic]" {
				t.Errorf("the studio here: %v", d)
			}
			for id, dir := range map[string]string{"notes-abcde": "Notes", "pics": stTroubleDir} {
				f := me.folder(id)
				if f == nil || f["path"] != filepath.Join(base, dir) || f["type"] != "sendreceive" || f["markerName"] != ".stfolder" || f["rescanIntervalS"] != float64(3600) {
					t.Errorf("%s here: %v", id, f)
				}
				if with := strings.Join(me.sharedWith(id), " "); with != host.id {
					t.Errorf("%s should be shared with the studio: %s", id, with)
				}
			}
			if me.folder("pics")["label"] != stTrouble {
				t.Errorf("the label should arrive as it is: %q", me.folder("pics")["label"])
			}
			// a name is a name: nothing in it ran
			if junk := sh.litter(); len(junk) != 0 {
				t.Errorf("a folder's name ran as a command, or left something behind: %v", junk)
			}
			// a folder with an awkward ID is left to Syncthing's own question
			if me.folder("odd id/α") != nil || !strings.Contains(out, "! Odd one: accept it in Syncthing") {
				t.Errorf("an ID a script can't check should be left alone:\n%s", out)
			}
			// there: this device, with every folder on offer — the odd one too
			name, _ := os.Hostname()
			if d := host.device(me.id); d == nil || d["name"] != name {
				t.Errorf("this device there: %v (want the name %q)", d, name)
			}
			for _, id := range []string{"notes-abcde", "pics", "odd id/α"} {
				if with := host.sharedWith(id); with[len(with)-1] != me.id {
					t.Errorf("there, %s should be shared with this device: %v", id, with)
				}
			}
			for _, want := range []string{"✓ added the device studio", "✓ Notes → " + filepath.Join(base, "Notes"), "✓ studio has this device now", "tshare syncthing join " + link} {
				if !strings.Contains(out, want) {
					t.Errorf("it should say %q:\n%s", want, out)
				}
			}
			_, replaced := me.log()
			_, replaced2 := host.log()
			if len(replaced)+len(replaced2) != 0 {
				t.Errorf("replaced: here %v, there %v", replaced, replaced2)
			}

			// the same command again: nothing changes, anywhere
			mine, _ := me.log()
			theirs, _ := host.log()
			out, err = sh.run(link, nil, base)
			if err != nil {
				t.Fatalf("the script, again: %v\n%s", err, out)
			}
			mine2, replaced := me.log()
			theirs2, replaced2 := host.log()
			if len(mine2) != len(mine) || len(theirs2) != len(theirs) || len(replaced)+len(replaced2) != 0 {
				t.Errorf("a second run changed: here %v, there %v", mine2[len(mine):], theirs2[len(theirs):])
			}
			if !strings.Contains(out, "· studio is a device here already") || !strings.Contains(out, "· Notes is shared with studio here already") {
				t.Errorf("it should say there was nothing to do:\n%s", out)
			}
		})
	}
}

// The script keeps what a device has, exactly as the command does — and it
// says what is left for Syncthing to ask.
func TestSyncthingJoinScriptKeepsWhatIsThere(t *testing.T) {
	sh := newStShell(t)
	host := stStudio(t)
	_, link := stInvited(t, host, func(c *config) { c.ReadOnly, c.SyncthingSolo = true, true })
	me := newFakeSyncthing(t, "laptop")
	me.lives(sh.home)
	me.mu.Lock()
	me.devices = append(me.devices, stObj{"deviceID": host.id, "name": "the old studio", "introducer": false})
	me.mu.Unlock()
	me.has("notes-abcde", "My notes", "/laptop/notes", stObj{"rescanIntervalS": 5})

	out, err := sh.run(link, nil) // no folder given: under the home folder
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, out)
	}
	if d := me.device(host.id); d["name"] != "the old studio" || d["introducer"] != false {
		t.Errorf("a device that was there changed: %v", d)
	}
	if f := me.folder("notes-abcde"); f["path"] != "/laptop/notes" || f["label"] != "My notes" || len(me.sharedWith("notes-abcde")) != 1 {
		t.Errorf("a folder that was there changed: %v", f)
	}
	if p := me.folder("pics"); p == nil || p["type"] != "receiveonly" || p["path"] != filepath.Join(sh.home, stTroubleDir) {
		t.Errorf("the new folder: %v", p)
	}
	writes, replaced := me.log()
	if len(replaced) != 0 || strings.Join(writes, " | ") != "POST config/folders" {
		t.Errorf("changes here: %v, replaced %v", writes, replaced)
	}
	for _, want := range []string{"· studio is a device here already", "! Notes is a folder here already: accept it in Syncthing", "✓ studio has this device now"} {
		if !strings.Contains(out, want) {
			t.Errorf("it should say %q:\n%s", want, out)
		}
	}
	if host.device(me.id) == nil {
		t.Error("the studio should have been told all the same")
	}
}

// The script on Syncthings of other shapes: an old one with no defaults to
// start from, one whose defaults are laid out differently, one behind TLS on
// every address, one with a password on the invite.
func TestSyncthingJoinScriptVariants(t *testing.T) {
	for name, tc := range map[string]struct {
		defaults string
		tls      bool
		password string
		whole    bool // the new folder should carry this Syncthing's defaults
	}{
		"nobody on the default folder": {defaults: stFolderDefaultsBare, whole: true},
		"no defaults at all":           {defaults: ""},
		"defaults laid out otherwise":  {defaults: stFolderDefaultsOdd},
		"tls, on every address":        {defaults: stFolderDefaultsBare, tls: true, whole: true},
		"a password on the invite":     {defaults: stFolderDefaultsBare, password: "s3 cret'\"$x", whole: true},
	} {
		t.Run(name, func(t *testing.T) {
			sh := newStShell(t)
			host := stStudio(t)
			_, link := stInvited(t, host, func(c *config) { c.Password = tc.password })
			me := &fakeSyncthing{t: t, id: stTestID("laptop"), key: "key-of-laptop", defaults: tc.defaults}
			me.devices = []stObj{{"deviceID": me.id, "name": "laptop"}}
			if tc.tls {
				me.srv = httptest.NewTLSServer(me)
			} else {
				me.srv = httptest.NewServer(me)
			}
			defer me.srv.Close()
			dir := filepath.Join(sh.home, ".config", "syncthing") // where it was before 1.27
			os.MkdirAll(dir, 0o755)
			_, port, _ := strings.Cut(strings.TrimPrefix(me.srv.URL, "https://"), ":")
			addr := ""
			if tc.tls {
				addr = "0.0.0.0:" + port
			}
			os.WriteFile(filepath.Join(dir, "config.xml"), []byte(me.configXML(addr, tc.tls)), 0o600)

			if tc.password != "" {
				// without it there is no script to run, and no way to say who joined
				if code, _, _ := stAsk(t, "GET", link+"join.sh", nil); code != 401 {
					t.Fatalf("the script should want the password: %d", code)
				}
				if code, _, _ := stAsk(t, "POST", link+"__join", url.Values{"device": {me.id}}, "@basic", "wrong"); code != 401 || host.device(me.id) != nil {
					t.Fatalf("joining should want the password: %d", code)
				}
				sh.password = tc.password // curl -u :password … | sh — the script has it from there
			}
			out, err := sh.run(link, nil)
			if err != nil {
				t.Fatalf("the script failed: %v\n%s", err, out)
			}
			f := me.folder("notes-abcde")
			if f == nil || f["path"] != filepath.Join(sh.home, "Notes") || f["label"] != "Notes" || f["type"] != "sendreceive" || strings.Join(me.sharedWith("notes-abcde"), " ") != host.id {
				t.Errorf("Notes here: %v", f)
			}
			if _, has := f["markerName"]; has != tc.whole {
				t.Errorf("starting from this Syncthing's defaults: %v, want %v (%v)", has, tc.whole, f)
			}
			if me.device(host.id) == nil || host.device(me.id) == nil {
				t.Errorf("both should know each other now:\n%s", out)
			}
			if _, replaced := me.log(); len(replaced) != 0 {
				t.Errorf("replaced: %v", replaced)
			}
		})
	}
}

// What stops the script stops it before anything is changed, and says why.
func TestSyncthingJoinScriptRefuses(t *testing.T) {
	sh := newStShell(t)
	host := stStudio(t)
	_, link := stInvited(t, host, nil)

	out, err := sh.run(link, nil)
	if err == nil || !strings.Contains(out, "no Syncthing found on this device") {
		t.Errorf("without Syncthing: %v\n%s", err, out)
	}
	// the wrong key: Syncthing says no, and nothing is assumed about what it has
	me := newFakeSyncthing(t, "laptop")
	me.lives(sh.home)
	me.key = "changed since"
	if out, err = sh.run(link, nil); err == nil || !strings.Contains(out, "isn't answering") {
		t.Errorf("a key Syncthing doesn't take: %v\n%s", err, out)
	}
	me.key = "key-of-laptop"
	// the inviting device itself
	host.lives(sh.home)
	if out, err = sh.run(link, nil); err == nil || !strings.Contains(out, "this is the device the invite came from") {
		t.Errorf("its own invite: %v\n%s", err, out)
	}
	// Syncthing not running
	me.lives(sh.home)
	me.srv.Close()
	if out, err = sh.run(link, nil); err == nil || !strings.Contains(out, "is it running?") {
		t.Errorf("Syncthing down: %v\n%s", err, out)
	}
	writes, _ := me.log()
	theirs, _ := host.log()
	if len(writes)+len(theirs) != 0 || host.device(me.id) != nil {
		t.Errorf("a run that failed changed something: here %v, there %v", writes, theirs)
	}

	// a script kept from an invite that has since ended: nothing is touched
	old, oldLink := stInviteOf2(t, host)
	script := sh.fetch(oldLink)
	old.Close()
	pad := newFakeSyncthing(t, "tablet")
	pad.lives(sh.home)
	out, err = sh.pipe(script, nil)
	if writes, _ := pad.log(); err == nil || !strings.Contains(out, "the invite isn't answering") || len(writes) != 0 {
		t.Errorf("an invite that is gone: %v, changes %v\n%s", err, writes, out)
	}
}

// A folder's name becomes a folder's name: never a path out of where it goes.
func TestSyncthingNames(t *testing.T) {
	for label, want := range map[string]string{
		"Notes": "Notes", "../../etc": "etc", "a/b\\c:d": "a-b-c-d", "  .hidden. ": "hidden", "": "id 1", "..": "sync-id-1", "/": "sync-id-1", "x\ny": "x-y"} {
		if got := stDirName(stOffer{ID: "id 1", Label: label}); got != want {
			t.Errorf("stDirName(%q) = %q, want %q", label, got, want)
		}
	}
	if got := stCleanName(" a\tb\x00c\n" + strings.Repeat("é", 80)); got != "abc"+strings.Repeat("é", 61) {
		t.Errorf("stCleanName: %q", got)
	}
	for id, plain := range map[string]bool{"abcde-fghij": true, "default": true, "My_Folder.2": true, "": false, "a b": false, "a/b": false, "..": false, "é": false, `a"b`: false, strings.Repeat("a", 65): false} {
		if stPlainID(id) != plain {
			t.Errorf("stPlainID(%q) should be %v", id, plain)
		}
	}
	if id := stFolderID(); !regexp.MustCompile(`^[a-z0-9]{5}-[a-z0-9]{5}$`).MatchString(id) || id == stFolderID() {
		t.Errorf("a folder ID should look like Syncthing's, and be new each time: %q", id)
	}
	if !stSamePath("~/x/", filepath.Join(os.Getenv("HOME"), "x")) || stSamePath("", "/") || stSamePath("/a", "/b") {
		t.Error("stSamePath")
	}
}

// The script for one of your own computers goes by tshare: it brings it along
// where there is none, uses the one that is there, and says so when that one is
// too old or this machine's wouldn't run there.
func TestSyncthingScriptBringsTshare(t *testing.T) {
	for _, tool := range []string{"sh", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	const mine = "#!/bin/sh\necho \"[$0 $*]\"\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, mine) }))
	defer srv.Close()
	for name, tc := range map[string]struct {
		there, arch string
		want        []string
		not         string
		fails       bool
	}{
		"none there":        {"", runtime.GOARCH, []string{"1 putting tshare on this computer", "2 joining desk", "/.local/bin/tshare syncthing join " + srv.URL + "/x/ ~/Sync]"}, "too old", false},
		"one there":         {mine, runtime.GOARCH, []string{"2 joining desk", "syncthing join " + srv.URL + "/x/ ~/Sync]"}, "putting tshare", false},
		"too old a one":     {"#!/bin/sh\nexit 1\n", runtime.GOARCH, []string{"is too old for this: update it"}, "joining", true},
		"a kind of its own": {"", "other", []string{"desk's is for another kind"}, "joining", true},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			bin := filepath.Join(home, ".local", "bin", "tshare")
			if tc.there != "" {
				os.MkdirAll(filepath.Dir(bin), 0o755)
				os.WriteFile(bin, []byte(tc.there), 0o755)
			}
			script := fmt.Sprintf("LINK=%s\nPASSWORD=\nHOST_NAME=desk\nOS=%s\nARCH=%s\n", shQuote(srv.URL+"/x/"), runtime.GOOS, tc.arch) + stScriptTshare
			cmd := exec.Command("sh", "-s", "--", "~/Sync")
			cmd.Stdin, cmd.Env = strings.NewReader(script), []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
			b, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Errorf("exit: %v\n%s", err, b)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(b), want) {
					t.Errorf("it should say %q:\n%s", want, b)
				}
			}
			if strings.Contains(string(b), tc.not) {
				t.Errorf("it shouldn't say %q:\n%s", tc.not, b)
			}
			if fileExists(bin + ".new") {
				t.Error("half a download was left behind")
			}
		})
	}
}
