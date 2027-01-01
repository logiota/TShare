//go:build unix && !nosyncthing

package main

// `tshare syncthing [folder…]`: an invite to the Syncthing on this machine.
//
// Pairing two Syncthing devices by hand is a round trip: copy a device ID
// across, add it, accept the other one back on the first machine, then share
// each folder and accept that too. The invite is one link, and one command on
// the device that joins:
//
//	curl -fsS https://…/<token>/join.sh | sh      any Mac or Linux with Syncthing
//	tshare syncthing join https://…/<token>/      the same, where tshare is installed
//
// Either one adds this machine to that device's Syncthing, adds the folders on
// offer there, and tells this machine who joined — which adds the device here
// and shares the folders with it. Nobody clicks "accept" anywhere. Unless
// --syncthing-solo says otherwise this machine is the joiner's introducer, so
// every device that joins meets the others: one command each, on all of them.
//
// Nothing that exists is replaced, here or there. Syncthing's API swaps a
// whole device or folder for what it is sent, so a device that is known
// already is left as it is, and a folder that is there already only gains a
// device (from the script not even that: Syncthing asks about it itself).
// The page behind the link serves a device with no shell (a phone,
// Windows): it shows this machine's ID to add, and takes the device's own.
//
// tshare talks to Syncthing's REST API on this machine, with the address and
// key it finds in Syncthing's own config.xml. Optional — build with -tags
// nosyncthing to leave it out.

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

func init() {
	shareKinds = append(shareKinds, setupSyncthing)
	register(cmdSyncthing, "syncthing")
	computerSources = append(computerSources, stComputers)
	computerID = stMyID
	computerJoin = &joinHooks{Ready: stReady, Folders: stFoldersToGive}
}

// cmdSyncthing: `tshare syncthing [flags] [folder…]` is `tshare --syncthing …`,
// and `tshare syncthing join <link> [dir]` takes an invite.
func cmdSyncthing(args []string) {
	c := defaultConfig()
	join := len(args) > 0 && args[0] == "join"
	if join {
		args = args[1:]
	}
	applyConfig(c, args)
	if err := parseArgs(args, c); err != nil {
		os.Exit(2)
	}
	var err error
	if join {
		err = stJoinCmd(c, os.Stdout)
	} else {
		c.Syncthing = true
		err = runShare(c)
	}
	if err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Syncthing's REST API, as far as an invite needs it

type stObj = map[string]any

type stClient struct {
	base string // http://127.0.0.1:8384
	key  string
	hc   *http.Client
}

// stConfigDirs is where Syncthing keeps config.xml, in the order it looks
// itself: its own variables, then the platform's place (the state folder
// since 1.27, the config folder before).
func stConfigDirs() []string {
	home, _ := os.UserHomeDir()
	var dirs []string
	add := func(parts ...string) {
		if parts[0] != "" {
			dirs = append(dirs, filepath.Join(parts...))
		}
	}
	add(os.Getenv("STCONFDIR"))
	add(os.Getenv("STHOMEDIR"))
	if runtime.GOOS == "darwin" {
		add(home, "Library", "Application Support", "Syncthing")
	}
	add(os.Getenv("XDG_STATE_HOME"), "syncthing")
	add(home, ".local", "state", "syncthing")
	add(os.Getenv("XDG_CONFIG_HOME"), "syncthing")
	add(home, ".config", "syncthing")
	return dirs
}

// stReadConfig takes the API's address and key out of a config.xml.
func stReadConfig(path string) (base, key string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	var doc struct {
		GUI struct {
			TLS     bool   `xml:"tls,attr"`
			Address string `xml:"address"`
			APIKey  string `xml:"apikey"`
		} `xml:"gui"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil {
		return "", "", fmt.Errorf("%s: %w", path, err)
	}
	addr := strings.TrimSpace(doc.GUI.Address)
	host, port, err := net.SplitHostPort(addr)
	if err != nil || strings.Contains(addr, "/") {
		return "", "", fmt.Errorf("%s: Syncthing's API listens at %q, which isn't a host and port — say where with --syncthing-url", path, addr)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1" // a bind address, not somewhere to connect to
	}
	scheme := "http"
	if doc.GUI.TLS {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port), strings.TrimSpace(doc.GUI.APIKey), nil
}

// stLocal is the Syncthing on this machine: where the flags say, else where
// its config.xml says.
func stLocal(c *config) (*stClient, error) {
	base, key := strings.TrimRight(c.SyncthingURL, "/"), c.SyncthingKey
	if base != "" && !strings.Contains(base, "://") {
		base = "http://" + base
	}
	// the key in this machine's config.xml is for the Syncthing on this
	// machine: it is never sent anywhere else
	if base != "" && key == "" && !stOnThisMachine(base) {
		return nil, fmt.Errorf("--syncthing-url %s isn't on this machine: give its API key too, with --syncthing-key", base)
	}
	if base == "" || key == "" {
		for _, d := range stConfigDirs() {
			b, k, err := stReadConfig(filepath.Join(d, "config.xml"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil && base == "" {
				return nil, err
			}
			if base == "" {
				base = b
			}
			if key == "" {
				key = k
			}
			break
		}
	}
	if base == "" {
		return nil, errors.New("no Syncthing found on this machine (no config.xml in " + strings.Join(stConfigDirs(), ", ") + ").\n" +
			"  install and start it (https://syncthing.net · brew install syncthing && brew services start syncthing),\n" +
			"  or say where it is: --syncthing-url http://127.0.0.1:8384 --syncthing-key <its API key>")
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("--syncthing-url %q isn't an http(s) address", base)
	}
	tr := &http.Transport{Proxy: nil}
	if u.Scheme == "https" && stOnThisMachine(base) {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // its own self-signed certificate, on this machine
	}
	return &stClient{base: base, key: key, hc: &http.Client{Timeout: 15 * time.Second, Transport: tr}}, nil
}

// stOnThisMachine: an address is a loopback one.
func stOnThisMachine(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
}

func (st *stClient) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, st.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", st.key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := st.hc.Do(req)
	if err != nil {
		return fmt.Errorf("Syncthing isn't answering at %s — is it running? (%v)", st.base, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("Syncthing at %s didn't take the API key — give it with --syncthing-key", st.base)
	case resp.StatusCode/100 != 2:
		msg := strings.TrimSpace(string(b))
		if len(msg) > 300 || msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("Syncthing: %s %s: %s", method, path, msg)
	}
	if out == nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // what is read is sent back: numbers stay as they were written
	return dec.Decode(out)
}

func stStr(o stObj, k string) string { s, _ := o[k].(string); return s }

// who is this Syncthing's own device: its ID, and the name it goes by.
func (st *stClient) who() (id, name string, err error) {
	var status struct {
		MyID string `json:"myID"`
	}
	if err := st.do("GET", "/rest/system/status", nil, &status); err != nil {
		return "", "", err
	}
	if status.MyID == "" {
		return "", "", fmt.Errorf("Syncthing at %s didn't say its device ID", st.base)
	}
	devs, _ := st.list("devices")
	for _, d := range devs {
		if stStr(d, "deviceID") == status.MyID {
			name = stStr(d, "name")
		}
	}
	if name == "" {
		name, _ = os.Hostname()
	}
	return status.MyID, name, nil
}

func (st *stClient) list(kind string) ([]stObj, error) {
	var out []stObj
	return out, st.do("GET", "/rest/config/"+kind, nil, &out)
}

// template is Syncthing's own default device or folder: what a new one
// starts from, so it gets the owner's defaults and not zeroes.
func (st *stClient) template(kind string) stObj {
	out := stObj{}
	if st.do("GET", "/rest/config/defaults/"+kind, nil, &out) != nil || out == nil {
		return stObj{}
	}
	return out
}

// normalID has Syncthing itself read a device ID: any form it takes, with
// the check digits verified, written the one way it writes them.
func (st *stClient) normalID(id string) (string, error) {
	var out struct{ ID, Error string }
	if err := st.do("GET", "/rest/svc/deviceid?id="+url.QueryEscape(strings.TrimSpace(id)), nil, &out); err != nil {
		return "", err
	}
	if out.Error != "" || out.ID == "" {
		return "", errors.New("that isn't a Syncthing device ID (" + strings.TrimPrefix(out.Error, "device ID invalid: ") + ")")
	}
	return out.ID, nil
}

// addDevice makes id a device of this Syncthing — unless it is one already:
// then it is left exactly as it is.
func (st *stClient) addDevice(id, name string, introducer bool) (added bool, err error) {
	devs, err := st.list("devices")
	if err != nil {
		return false, err
	}
	for _, d := range devs {
		if stStr(d, "deviceID") == id {
			return false, nil
		}
	}
	d := st.template("device")
	d["deviceID"], d["name"] = id, name
	if introducer {
		d["introducer"] = true
	}
	if _, ok := d["addresses"]; !ok {
		d["addresses"] = []string{"dynamic"}
	}
	return true, st.do("POST", "/rest/config/devices", d, nil)
}

func stHasDevice(folder stObj, device string) bool {
	list, _ := folder["devices"].([]any)
	for _, d := range list {
		if m, ok := d.(map[string]any); ok && stStr(m, "deviceID") == device {
			return true
		}
	}
	return false
}

// shareFolder puts a device on a folder that exists. Only its list of
// devices is sent back, with every entry as it was read.
func (st *stClient) shareFolder(folder stObj, device string) (changed bool, err error) {
	if stHasDevice(folder, device) {
		return false, nil
	}
	list, _ := folder["devices"].([]any)
	list = append(list, map[string]any{"deviceID": device})
	folder["devices"] = list
	return true, st.do("PATCH", "/rest/config/folders/"+url.PathEscape(stStr(folder, "id")), stObj{"devices": list}, nil)
}

// addFolder adds a folder this Syncthing doesn't have yet, shared with devices.
func (st *stClient) addFolder(id, label, path, kind string, devices ...string) error {
	f := st.template("folder")
	f["id"], f["label"], f["path"], f["type"] = id, label, path, kind
	for _, d := range devices {
		if !stHasDevice(f, d) {
			list, _ := f["devices"].([]any)
			f["devices"] = append(list, map[string]any{"deviceID": d})
		}
	}
	return st.do("POST", "/rest/config/folders", f, nil)
}

// ---------------------------------------------------------------------------
// the invite

// stOffer is a folder on offer: what a device that joins adds.
type stOffer struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Type  string `json:"type"` // what it is over there: sendreceive, receiveonly
}

func (f stOffer) title() string {
	if f.Label != "" {
		return f.Label
	}
	return f.ID
}

// stInviteDoc is the invite as data (invite.json): what `tshare syncthing join` reads.
type stInviteDoc struct {
	Version    int       `json:"tshare_syncthing"`
	Device     string    `json:"device"` // this machine's device ID
	Name       string    `json:"name"`
	Folders    []stOffer `json:"folders"`
	Introducer bool      `json:"introducer"`

	// Computers is set instead of Version when a folder is one that tshare
	// itself uses on every computer (specialFolder). It has to go where tshare
	// looks for it, so a tshare that doesn't know of those has to refuse.
	Computers int `json:"tshare_computers,omitempty"`
}

func (d stInviteDoc) special() bool {
	for _, f := range d.Folders {
		if specialByID(f.ID) != nil {
			return true
		}
	}
	return false
}

type stInvite struct {
	s   *share
	st  *stClient
	doc stInviteDoc

	mu     sync.Mutex // one join at a time: each reads Syncthing's config, then writes it
	joined []string
}

func setupSyncthing(c *config, s *share) (bool, error) {
	if !c.Syncthing {
		return false, nil
	}
	s.mode = "syncthing"
	s.roots = []rootEnt{{Name: "syncthing", Abs: "Syncthing invite"}}
	if c.Background && !c.daemonChild {
		return true, nil // the detached child sets up the real thing
	}
	st, err := stLocal(c)
	if err != nil {
		return true, err
	}
	id, name, err := st.who()
	if err != nil {
		return true, err
	}
	offers, err := stOffers(st, c, id)
	if err != nil {
		return true, err
	}
	inv := &stInvite{s: s, st: st, doc: stInviteDoc{Version: 1, Device: id, Name: name, Folders: offers, Introducer: !c.SyncthingSolo}}
	if inv.doc.special() {
		inv.doc.Version, inv.doc.Computers = 0, 1
	}
	s.roots = []rootEnt{{Name: name, Abs: "Syncthing invite · " + inv.folderWords()}}
	s.srvProxy = inv
	s.afterAnnounce = inv.announce
	return true, nil
}

// stOffers is what the invite offers: the folders named — one Syncthing
// doesn't have yet is added to it — or, with none named, every folder it has.
func stOffers(st *stClient, c *config, me string) ([]stOffer, error) {
	have, err := st.list("folders")
	if err != nil {
		return nil, err
	}
	kind := "sendreceive"
	if c.ReadOnly {
		kind = "receiveonly" // --ro: devices that join get a copy they can't change for the others
	}
	offer := func(f stObj) stOffer {
		o := stOffer{ID: stStr(f, "id"), Label: stStr(f, "label"), Type: kind}
		if specialByID(o.ID) != nil {
			o.Type = "sendreceive" // every computer writes its own part of it
		}
		return o
	}
	var out []stOffer
	if len(c.Paths) == 0 {
		for _, f := range have {
			// not one that holds what it can't read, and so can't hand on; nor tshare's
			// own, which are for your own computers (tshare computers add)
			if stStr(f, "type") != "receiveencrypted" && specialByID(stStr(f, "id")) == nil {
				out = append(out, offer(f))
			}
		}
		if len(out) == 0 {
			return nil, errors.New("Syncthing has no folders yet — name one to sync: tshare syncthing ~/Notes")
		}
		return out, nil
	}
	seen := map[string]bool{}
	for _, p := range c.Paths {
		abs, err := filepath.Abs(expandHome(p))
		if err != nil {
			return nil, err
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("%s isn't a folder — Syncthing syncs folders", p)
		}
		var found stObj
		for _, f := range have {
			if stSamePath(stStr(f, "path"), abs) {
				found = f
			}
		}
		if found == nil { // new to Syncthing: add it here first
			found = stObj{"id": stFolderID(), "label": filepath.Base(abs)}
			for _, sf := range specialFolders {
				if stSamePath(sf.Dir(), abs) {
					found = stObj{"id": sf.Prefix + stFolderID(), "label": sf.Label}
				}
			}
			if err := st.addFolder(stStr(found, "id"), stStr(found, "label"), abs, "sendreceive"); err != nil {
				return nil, err
			}
			if !c.Quiet {
				log.Printf("  ✓ %s is a Syncthing folder now (%s)", abs, stStr(found, "id"))
			}
		}
		if !seen[stStr(found, "id")] {
			seen[stStr(found, "id")] = true
			out = append(out, offer(found))
		}
	}
	return out, nil
}

// stSamePath: a folder's path as Syncthing has it (which may begin with ~,
// or end in a slash) is this folder.
func stSamePath(theirs, abs string) bool {
	if theirs == "" {
		return false
	}
	t := filepath.Clean(expandHome(theirs))
	if t == abs {
		return true
	}
	a, errA := filepath.EvalSymlinks(t)
	b, errB := filepath.EvalSymlinks(abs)
	return errA == nil && errB == nil && a == b
}

// stFolderID is a folder ID the way Syncthing makes them: abcde-fghij.
func stFolderID() string {
	const cs = "abcdefghijklmnopqrstuvwxyz0123456789"
	raw := strings.ToLower(randToken(64))
	var b []byte
	for i := 0; i < len(raw) && len(b) < 10; i++ {
		if strings.IndexByte(cs, raw[i]) >= 0 {
			b = append(b, raw[i])
		}
	}
	for len(b) < 10 {
		b = append(b, 'x')
	}
	return string(b[:5]) + "-" + string(b[5:])
}

func (inv *stInvite) folderWords() string {
	names := make([]string, len(inv.doc.Folders))
	for i, f := range inv.doc.Folders {
		names[i] = stCleanName(f.title()) // a name is one line, whatever is in it
	}
	n := fmt.Sprintf("%d folders", len(names))
	if len(names) == 1 {
		n = "1 folder"
	}
	list := strings.Join(names, ", ")
	if r := []rune(list); len(r) > 60 {
		list = string(r[:57]) + "…"
	}
	return n + ": " + list
}

// link is the invite's address as this visitor reached it: the LAN one for a
// LAN visitor, else the Tailscale one. It ends in a slash.
func (inv *stInvite) link(r *http.Request) string {
	base := inv.s.baseURL
	if r != nil {
		if _, _, proxied := inv.s.caller(r); !proxied && inv.s.lanURL != "" {
			base = inv.s.lanURL
		}
	}
	return strings.TrimRight(base, "/") + "/"
}

// command is the one line to run on a device that joins.
func (inv *stInvite) command(link string) string {
	if inv.s.getPassword() != "" {
		return "curl -fsS -u :<password> " + shQuote(link+"join.sh") + " | sh"
	}
	return "curl -fsS " + shQuote(link+"join.sh") + " | sh"
}

func (inv *stInvite) announce() {
	if inv.s.cfg.Quiet || inv.s.cfg.JSON {
		return
	}
	// the block above has the one command (its curl row): this is the rest
	fmt.Printf("  🔄 run the curl line on each device that joins %s: it adds this device and the\n", inv.doc.Name)
	fmt.Printf("     folders there, and tells this one. Nothing to accept, on either.\n")
	fmt.Printf("     with tshare there    tshare syncthing join %s\n", inv.link(nil))
	fmt.Printf("     with no shell there  open the link: it shows this device's ID, and takes theirs\n")
	if inv.doc.Introducer {
		fmt.Printf("     devices that join meet each other through this one (--syncthing-solo: they don't)\n")
	}
	fmt.Println()
}

func (inv *stInvite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.Trim(r.URL.Path, "/")
	w.Header().Set("Cache-Control", "no-store")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case rel == "__join" && r.Method == http.MethodPost:
		inv.join(w, r)
	case rel == "invite.json" && get:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(inv.doc)
	case get && rel == "tshare" && inv.doc.special(): // for a computer that has none (stScriptTshare)
		exe, err := os.Executable()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, exe)
	case get && (rel == "join.sh" || rel == "" && !strings.Contains(r.Header.Get("Accept"), "text/html")):
		// the link itself, asked for by curl, is the script too: curl <link> | sh
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		io.WriteString(w, inv.script(inv.link(r)))
	case rel == "" && get:
		inv.page(w, r)
	case rel == "__join" || rel == "" || rel == "join.sh" || rel == "invite.json":
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
	default:
		http.NotFound(w, r)
	}
}

// join is a device saying it has taken the invite: it becomes a device here,
// and the folders on offer are shared with it.
func (inv *stInvite) join(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "400 bad request", http.StatusBadRequest)
		return
	}
	fail := func(code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
	}
	id, err := inv.st.normalID(r.PostForm.Get("device"))
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if id == inv.doc.Device {
		fail(http.StatusBadRequest, "that is this device's own ID: give the ID of the device that joins")
		return
	}
	name := stCleanName(r.PostForm.Get("name"))
	if name == "" {
		name = "device " + id[:7]
	}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	added, err := inv.st.addDevice(id, name, false)
	var shared []string
	if err == nil {
		var have []stObj
		have, err = inv.st.list("folders")
		for _, f := range have {
			for _, o := range inv.doc.Folders {
				if err == nil && stStr(f, "id") == o.ID {
					var changed bool
					if changed, err = inv.st.shareFolder(f, id); changed {
						shared = append(shared, o.title())
					}
				}
			}
		}
	}
	if err != nil {
		if !inv.s.cfg.Quiet {
			log.Printf("  ⚠ Syncthing: %s couldn't join: %v", name, err)
		}
		fail(http.StatusBadGateway, "this device's Syncthing didn't take it — its owner can see why")
		return
	}
	if added || len(shared) > 0 { // a device that joins again changes nothing, and uses nothing up
		inv.joined = append(inv.joined, name)
		if !inv.s.cfg.Quiet {
			log.Printf("  🔄 %s joined (%s) · %d folder(s) shared with it", name, id[:7], len(shared))
		}
		inv.s.alert("tshare — a device joined your Syncthing", fmt.Sprintf("%s (%s…) · %d folder(s) shared with it", name, id[:7], len(shared)), true)
		n := inv.s.dl.Add(1)
		inv.s.updateState()
		if max := inv.s.maxDL.Load(); max > 0 && n >= max {
			inv.s.trigger(fmt.Sprintf("the invite was used %d time(s)", n))
		}
	}
	writeJSON(joinedFile(), joinedRec{Share: inv.s.id, Name: name, ID: id, At: time.Now()}) // for whoever waits for it (computers.go)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "device": inv.doc.Device, "name": inv.doc.Name, "folders": len(inv.doc.Folders)})
}

// stCleanName is a device's name as it will read here: one line, not long.
func stCleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	return s
}

// stDirName is the folder's name on a device that joins: its label, without
// anything that would make it a path.
func stDirName(f stOffer) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			return '-'
		}
		return r
	}, f.title())
	s = strings.Trim(s, ". -")
	if s == "" {
		return "sync-" + stDirSafe(f.ID)
	}
	return s
}

// stPlainID: a folder ID a shell script can put in a URL and look for in
// JSON as it is — the IDs Syncthing makes itself are. Any other is left to
// Syncthing's own "accept this folder?" on the device that joins.
func stPlainID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return id != "." && id != ".."
}

func stDirSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, s)
}

// script is the invite as a shell script. Every value from this machine is
// written in as a quoted word, and every piece of JSON is made here: the
// script only fetches, compares and posts.
func (inv *stInvite) script(link string) string {
	var b strings.Builder
	d := inv.doc
	js := func(v any) string { j, _ := json.Marshal(v); return string(j) }
	// nothing of a folder's name goes in a comment: a comment ends at a newline
	fmt.Fprintf(&b, "#!/bin/sh\n# tshare · Syncthing invite from %s · %d folder(s)\n", stCleanName(d.Name), len(d.Folders))
	b.WriteString(stScriptHead)
	// the script is only ever sent to somebody who gave the invite's password:
	// it carries it, to say who joined with
	fmt.Fprintf(&b, "LINK=%s\nPASSWORD=%s\nHOST_ID=%s\nHOST_NAME=%s\n", shQuote(link), shQuote(inv.s.getPassword()),
		shQuote(d.Device), shQuote(stCleanName(d.Name)))
	if d.special() {
		fmt.Fprintf(&b, "OS=%s\nARCH=%s\n", shQuote(runtime.GOOS), shQuote(runtime.GOARCH))
		b.WriteString(stScriptTshare)
		return b.String()
	}
	fmt.Fprintf(&b, "DEVICE_JSON=%s\n", shQuote(js(stObj{
		"deviceID": d.Device, "name": d.Name, "addresses": []string{"dynamic"}, "introducer": d.Introducer})))
	b.WriteString(stScriptBody)
	for _, f := range d.Folders {
		if !stPlainID(f.ID) {
			fmt.Fprintf(&b, "odd %s\n", shQuote(stCleanName(f.title())))
			continue
		}
		// the folder as JSON, all but its path: that is the joining device's to say
		head := strings.TrimSuffix(js(stObj{"id": f.ID}), "}") + "," +
			strings.Trim(js(stObj{"label": f.Label}), "{}") + "," +
			strings.Trim(js(stObj{"type": f.Type}), "{}") + "," +
			strings.Trim(js(stObj{"devices": []stObj{{"deviceID": d.Device}}}), "{}") + `,"path":`
		fmt.Fprintf(&b, "folder %s %s %s %s\n", shQuote(f.ID), shQuote(stCleanName(f.title())), shQuote(stDirName(f)), shQuote(head))
	}
	b.WriteString(stScriptTail)
	return b.String()
}

const stScriptHead = `# It adds that device to the Syncthing on this one, adds the folders, and tells
# that device this one's ID. Nothing that exists here is changed.
#   … | sh              folders go under your home folder
#   … | sh -s -- ~/Sync …or under ~/Sync
set -eu
`

// stScriptTshare is the script when a folder is tshare's own: tshare has to be
// there, so it is put there if it is missing, and does the rest itself.
const stScriptTshare = `say() { printf '%s\n' "$*"; }
die() { printf 'tshare: %s\n' "$*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || die "curl is needed"
bin=$HOME/.local/bin/tshare
if command -v tshare >/dev/null 2>&1; then
  bin=$(command -v tshare)
elif [ ! -x "$bin" ]; then
  os=$(uname -s | tr '[:upper:]' '[:lower:]'); arch=$(uname -m)
  case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  [ "$os/$arch" = "$OS/$ARCH" ] || die "this needs tshare on this computer, and $HOST_NAME's is for another kind ($OS/$ARCH, not $os/$arch). Build it from https://github.com/logiota/TShare, then run this again"
  say "1 putting tshare on this computer: $bin, the same one as on $HOST_NAME"
  mkdir -p "$HOME/.local/bin"
  curl -fsS ${PASSWORD:+-u ":$PASSWORD"} -o "$bin.new" "${LINK}tshare" || { rm -f "$bin.new"; die "the invite isn't answering — has the link expired?"; }
  chmod 755 "$bin.new" && mv "$bin.new" "$bin"
fi
(cd / && "$bin" computers --json >/dev/null 2>&1) || die "the tshare on this computer ($bin) is too old for this: update it, then run this again"
say "2 joining $HOST_NAME"
if [ -n "$PASSWORD" ]; then "$bin" syncthing join "$LINK" "$@" -p "$PASSWORD"; else "$bin" syncthing join "$LINK" "$@"; fi
`

const stScriptBody = `BASE=${1:-$HOME}
say() { printf '%s\n' "$*"; }
die() { printf 'tshare: %s\n' "$*" >&2; exit 1; }
flat() { tr -d ' \t\r\n'; }
command -v curl >/dev/null 2>&1 || die "curl is needed"

# this device's Syncthing: where its API listens, and its key
conf=
for d in "${STCONFDIR:-}" "${STHOMEDIR:-}" "$HOME/Library/Application Support/Syncthing" \
         "${XDG_STATE_HOME:-$HOME/.local/state}/syncthing" "${XDG_CONFIG_HOME:-$HOME/.config}/syncthing"; do
  if [ -n "$d" ] && [ -f "$d/config.xml" ]; then conf=$d/config.xml; break; fi
done
[ -n "$conf" ] || die "no Syncthing found on this device — install and start it first: https://syncthing.net/downloads"
gui=$(sed -n '/<gui[ >]/,/<\/gui>/p' "$conf")
key=$(printf '%s\n' "$gui" | sed -n 's:.*<apikey>\(.*\)</apikey>.*:\1:p' | head -n 1)
addr=$(printf '%s\n' "$gui" | sed -n 's:.*<address>\(.*\)</address>.*:\1:p' | head -n 1)
[ -n "$key" ] && [ -n "$addr" ] || die "couldn't read Syncthing's API address and key from $conf"
case $addr in
  0.0.0.0:*) addr=127.0.0.1:${addr#0.0.0.0:} ;;
  '[::]':*) addr=127.0.0.1:${addr#*]:} ;;
  :*) addr=127.0.0.1$addr ;;
esac
scheme=http; k=
if printf '%s\n' "$gui" | grep -q '<gui[^>]*tls="true"'; then scheme=https; k=-k; fi
st=$scheme://$addr
api() { curl -fsS $k -H "X-API-Key: $key" "$@"; }
# has devices|folders <id>: it is here, or it isn't. Only Syncthing saying "no
# such thing" counts as isn't — what is here is never sent again.
has() {
  code=$(curl -s $k -o /dev/null -w '%{http_code}' -H "X-API-Key: $key" "$st/rest/config/$1/$2") || code=000
  case $code in
    200) return 0 ;;
    404) return 1 ;;
    *) die "couldn't ask Syncthing about its $1 (HTTP $code)" ;;
  esac
}

status=$(api "$st/rest/system/status") || die "Syncthing isn't answering at $st — is it running?"
me=$(printf '%s' "$status" | flat | sed -n 's/.*"myID":"\([^"]*\)".*/\1/p')
[ -n "$me" ] || die "Syncthing at $st didn't say its device ID"
[ "$me" != "$HOST_ID" ] || die "this is the device the invite came from"
# and the invite still stands: nothing here is touched for a link that is gone
curl -fsS ${PASSWORD:+-u ":$PASSWORD"} -o /dev/null "${LINK}invite.json" \
  || die "the invite isn't answering — has the link expired?"

# that device becomes a device here — unless it is one: what exists stays as it is
devices=$(api "$st/rest/config/devices") || die "couldn't read Syncthing's devices"
devices=$(printf '%s' "$devices" | flat)
case $devices in '['*) ;; *) die "couldn't read Syncthing's devices" ;; esac
known=
case $devices in *"\"deviceID\":\"$HOST_ID\""*) known=1 ;; esac
if [ -n "$known" ] || has devices "$HOST_ID"; then
  say "· $HOST_NAME is a device here already"
else
  api -X POST -H 'Content-Type: application/json' -d "$DEVICE_JSON" "$st/rest/config/devices" >/dev/null \
    || die "Syncthing didn't take the new device"
  say "✓ added the device $HOST_NAME"
fi

folders=$(api "$st/rest/config/folders") || die "couldn't read Syncthing's folders"
folders=$(printf '%s' "$folders" | flat)
case $folders in '['*|null) ;; *) die "couldn't read Syncthing's folders" ;; esac
post() { printf '%s' "$1" | api -X POST -H 'Content-Type: application/json' --data-binary @- "$st/rest/config/folders" >/dev/null 2>&1; }
byhand=
# odd <its name>: a folder whose ID a script can't look up safely
odd() { say "! $1: accept it in Syncthing ($st) when $HOST_NAME offers it"; byhand=1; }
# folder <id> <its name> <its folder's name here> <its JSON, up to the path>
folder() {
  known=
  case $folders in *"\"id\":\"$1\""*) known=1 ;; esac
  if [ -n "$known" ] || has folders "$1"; then
    case $(api "$st/rest/config/folders/$1" | flat) in
      *"\"deviceID\":\"$HOST_ID\""*) say "· $2 is shared with $HOST_NAME here already" ;;
      *) say "! $2 is a folder here already: accept it in Syncthing ($st) when $HOST_NAME offers it"; byhand=1 ;;
    esac
    return 0
  fi
  path=$BASE/$3
  body="$4\"$(printf '%s' "$path" | sed 's/[\\"]/\\&/g')\""
  # start from this Syncthing's own default folder, when it is laid out as
  # expected: all of it but the five things that are this folder's own
  rest=
  if tmpl=$(api "$st/rest/config/defaults/folder" 2>/dev/null) &&
     [ "$(printf '%s\n' "$tmpl" | sed -n '1p')" = "{" ] &&
     [ "$(printf '%s\n' "$tmpl" | grep -c -e '^  "id": ' -e '^  "label": ' -e '^  "path": ' -e '^  "type": ' -e '^  "devices": ')" = 5 ]; then
    rest=$(printf '%s\n' "$tmpl" | sed -e '1d' -e '/^  "devices": \[$/,/^  \],\{0,1\}$/d' \
      -e '/^  "id": /d' -e '/^  "label": /d' -e '/^  "path": /d' -e '/^  "type": /d' -e '/^  "devices": /d')
  fi
  case $rest in
    '  "'*) post "$body,
$rest" || post "$body}" || die "Syncthing didn't take the folder $2" ;;
    *) post "$body}" || die "Syncthing didn't take the folder $2" ;;
  esac
  say "✓ $2 → $path"
}
`

const stScriptTail = `
name=$(hostname 2>/dev/null || uname -n)
curl -fsS ${PASSWORD:+-u ":$PASSWORD"} -X POST --data-urlencode "device=$me" --data-urlencode "name=$name" "${LINK}__join" >/dev/null \
  || die "added here, but $HOST_NAME couldn't be told (has the link expired?). Add this device there by hand: $me"
say "✓ $HOST_NAME has this device now: they sync as soon as they find each other"
if [ -n "$byhand" ]; then
  say "  the folders marked ! are $HOST_NAME's to offer now — or, with tshare here: tshare syncthing join $LINK"
fi
`

// page is the invite for a person: the command to run, and — for a device
// with no shell — this machine's ID to add there, and a box for the device's own.
func (inv *stInvite) page(w http.ResponseWriter, r *http.Request) {
	nonce := randToken(16)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+
		"'; connect-src 'self'; base-uri 'none'; form-action 'none'")
	link := inv.link(r)
	stPage.Execute(w, map[string]any{
		"Nonce": nonce, "Name": inv.doc.Name, "Device": inv.doc.Device, "Folders": inv.doc.Folders,
		"Command": inv.command(link), "Join": "tshare syncthing join " + link, "Post": link + "__join",
		"Introducer": inv.doc.Introducer, "ReadOnly": len(inv.doc.Folders) > 0 && inv.doc.Folders[0].Type == "receiveonly",
	})
}

var stPage = template.Must(template.New("syncthing").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Sync with {{.Name}}</title>
<style>
:root{color-scheme:dark light}
body{font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:640px;margin:0 auto;padding:36px 18px 60px}
h1{font-size:21px;margin:0 0 4px}h2{font-size:15px;margin:30px 0 8px}
p{margin:6px 0}.dim{color:#888}
pre,.id{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#8882;border-radius:9px;padding:11px 13px;margin:8px 0;white-space:pre-wrap;word-break:break-all}
ul{margin:6px 0;padding-left:20px}
button{font:inherit;padding:6px 14px;border-radius:8px;border:1px solid #8886;background:none;color:inherit;cursor:pointer}
button.go{background:#4f63ff;border-color:#4f63ff;color:#fff}
input{font:13px ui-monospace,Menlo,monospace;width:100%;box-sizing:border-box;padding:9px 11px;border-radius:8px;border:1px solid #8886;background:none;color:inherit;margin:6px 0}
.ok{color:#2a9d57}.bad{color:#d2493c}
</style></head><body>
<h1>🔄 Sync with {{.Name}}</h1>
<p class="dim">A Syncthing invite: {{len .Folders}} folder{{if ne (len .Folders) 1}}s{{end}}{{if .ReadOnly}}, to receive{{end}}.</p>
<ul>{{range .Folders}}<li>{{if .Label}}{{.Label}} <span class="dim">({{.ID}})</span>{{else}}{{.ID}}{{end}}</li>{{end}}</ul>

<h2>On a Mac or Linux device with Syncthing: one command</h2>
<pre id="cmd">{{.Command}}</pre>
<button data-copy="cmd">Copy</button>
<p class="dim">It adds {{.Name}} to the Syncthing on that device, adds the folders under its home folder (to put them elsewhere, end the command with <code>-s -- ~/Sync</code>), and tells {{.Name}} who joined. Nothing that is there already is changed.{{if .Introducer}} Devices that join meet each other through {{.Name}}.{{end}}</p>
<p class="dim">Where tshare is installed, the same thing is: <code>{{.Join}}</code></p>

<h2>On a phone, or Windows: two steps</h2>
<p>1. In Syncthing there, add this device:</p>
<div class="id" id="dev">{{.Device}}</div>
<button data-copy="dev">Copy</button>
<p>2. Paste that device's own ID here (Syncthing shows it under “Show ID”), then accept the folders it is offered:</p>
<input id="id" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX">
<input id="name" autocomplete="off" placeholder="a name for it (my phone)">
<button class="go" id="send" data-to="{{.Post}}">Add it to {{.Name}}</button>
<p id="out"></p>
<script nonce="{{.Nonce}}">
(function(){
var $=function(i){return document.getElementById(i)};
Array.prototype.forEach.call(document.querySelectorAll('[data-copy]'),function(b){b.onclick=function(){
  var t=$(b.getAttribute('data-copy')).textContent;
  (navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(function(){b.textContent='Copied'},function(){b.textContent='Select it and copy'})}});
$('send').onclick=function(){
  var out=$('out');out.className='dim';out.textContent='adding…';
  fetch($('send').getAttribute('data-to'),{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
    body:'device='+encodeURIComponent($('id').value)+'&name='+encodeURIComponent($('name').value)})
  .then(function(r){return r.json()}).then(function(j){
    out.className=j.ok?'ok':'bad';
    out.textContent=j.ok?'Added. Syncthing on that device will now offer the folders: accept them there.':j.error})
  .catch(function(){out.className='bad';out.textContent='That did not go through: is the link still good?'})};
})();
</script></body></html>
`))

// ---------------------------------------------------------------------------
// the computers it syncs with (computers.go)

// stQuick is this computer's Syncthing for a question on the side: one that
// takes long to answer isn't waited for.
func stQuick() (*stClient, error) {
	c := defaultConfig()
	applyConfig(c, nil)
	st, err := stLocal(c)
	if err != nil {
		return nil, err
	}
	st.hc.Timeout = 4 * time.Second
	return st, nil
}

func stMyID() string {
	if st, err := stQuick(); err == nil {
		id, _, _ := st.who()
		return id
	}
	return ""
}

func stReady() error {
	st, err := stQuick()
	if err != nil {
		return errors.New("adding a computer goes by Syncthing, which isn't on this one yet: brew install syncthing && brew services start syncthing")
	}
	_, _, err = st.who()
	return err
}

// stFoldersToGive is what a computer that is added can be given: what tshare
// keeps on all of them, then the folders Syncthing has.
func stFoldersToGive() (out []joinFolder, err error) {
	for i, sf := range specialFolders {
		out = append(out, joinFolder{Label: sf.Label, Path: sf.Dir(), Special: &specialFolders[i]})
	}
	st, err := stQuick()
	if err != nil {
		return out, err
	}
	have, err := st.list("folders")
	for _, f := range have {
		if stStr(f, "type") != "receiveencrypted" && specialByID(stStr(f, "id")) == nil {
			out = append(out, joinFolder{Label: stCleanName(stOffer{ID: stStr(f, "id"), Label: stStr(f, "label")}.title()), Path: expandHome(stStr(f, "path"))})
		}
	}
	return out, err
}

// stComputers is every device this Syncthing knows, and the folders each has.
func stComputers() (out []computerRow) {
	st, err := stQuick()
	if err != nil {
		return nil
	}
	me, _, err := st.who()
	if err != nil {
		return []computerRow{{Self: true, Part: computerPart{Icon: "🔄", Todo: "its Syncthing isn't running: the computers can't hear from each other"}}}
	}
	devices, _ := st.list("devices")
	folders, _ := st.list("folders")
	var conns struct {
		Connections map[string]struct{ Connected bool }
	}
	st.do("GET", "/rest/system/connections", nil, &conns)
	seen := map[string]struct{ LastSeen time.Time }{}
	st.do("GET", "/rest/stats/device", nil, &seen)
	for _, d := range devices {
		id := stStr(d, "deviceID")
		r := computerRow{ID: id, Names: []string{stCleanName(stStr(d, "name"))}, Named: true, Self: id == me, Seen: seen[id].LastSeen, Here: conns.Connections[id].Connected}
		if r.Names[0] == "" {
			r.Names[0] = stCleanName(id[:min(7, len(id))])
		}
		var has []string
		for _, f := range folders {
			if specialByID(stStr(f, "id")) == nil && (r.Self || stHasDevice(f, id)) {
				has = append(has, stCleanName(stOffer{ID: stStr(f, "id"), Label: stStr(f, "label")}.title()))
			}
		}
		if len(has) > 0 {
			r.Part = computerPart{Icon: "🔄", Does: "syncs " + someOf(has, 3)}
		}
		out = append(out, r)
	}
	return out
}

// ---------------------------------------------------------------------------
// taking an invite: tshare syncthing join <link> [dir]

func stJoinCmd(c *config, out io.Writer) error {
	if len(c.Paths) == 0 || len(c.Paths) > 2 || !looksLikeURL(c.Paths[0]) {
		return errors.New("usage: tshare syncthing join <link> [folder to put them under] [-p password]")
	}
	link := strings.TrimSuffix(strings.TrimSuffix(c.Paths[0], "join.sh"), "invite.json")
	link = strings.TrimRight(link, "/") + "/"
	base, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if len(c.Paths) == 2 {
		if base, err = filepath.Abs(expandHome(c.Paths[1])); err != nil {
			return err
		}
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	ask := func(method, path string, form url.Values) ([]byte, error) {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequest(method, link+path, body)
		if err != nil {
			return nil, err
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if c.Password != "" {
			req.SetBasicAuth("", c.Password)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("the invite isn't answering: %w", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		switch {
		case resp.StatusCode == http.StatusUnauthorized:
			return nil, errors.New("the invite wants its password: -p <password>")
		case resp.StatusCode/100 != 2:
			var e struct{ Error string }
			if json.Unmarshal(b, &e) == nil && e.Error != "" {
				return nil, errors.New(e.Error)
			}
			return nil, fmt.Errorf("the invite said %s — has the link expired?", resp.Status)
		}
		return b, nil
	}
	b, err := ask("GET", "invite.json", nil)
	if err != nil {
		return err
	}
	var doc stInviteDoc
	if json.Unmarshal(b, &doc) != nil || doc.Version == 0 && doc.Computers == 0 || doc.Device == "" {
		return errors.New("that link isn't a tshare Syncthing invite")
	}
	st, err := stLocal(c)
	if err != nil {
		return err
	}
	me, name, err := stTake(st, doc, base, out)
	if err != nil {
		return err
	}
	// who joined is told to the link it was given, and nowhere else
	if _, err := ask("POST", "__join", url.Values{"device": {me}, "name": {name}}); err != nil {
		return fmt.Errorf("added here, but %s couldn't be told (%v). Add this device there by hand: %s", doc.Name, err, me)
	}
	fmt.Fprintf(out, "  ✓ %s has this device now: they sync as soon as they find each other\n", doc.Name)
	for _, f := range doc.Folders {
		if sf := specialByID(f.ID); sf != nil {
			sf.Joined(func(f string, a ...any) { fmt.Fprintf(out, "  "+f+"\n", a...) })
		}
	}
	return nil
}

// stTake is this device's half of an invite: the inviting device becomes a
// device here, and each folder on offer is added, under base, or — where it
// is here already — shared with it.
func stTake(st *stClient, doc stInviteDoc, base string, out io.Writer) (me, name string, err error) {
	if me, name, err = st.who(); err != nil {
		return "", "", err
	}
	host, err := st.normalID(doc.Device)
	if err != nil {
		return "", "", fmt.Errorf("the invite's device ID is no good: %v", err)
	}
	if host == me {
		return "", "", errors.New("that invite is from this device itself")
	}
	have, err := st.list("folders")
	if err != nil {
		return "", "", err
	}
	place := map[string]string{} // where each folder goes
	for _, f := range doc.Folders {
		place[f.ID] = filepath.Join(base, stDirName(f))
		if sf := specialByID(f.ID); sf != nil { // where tshare looks for it
			place[f.ID] = sf.Dir()
			for _, h := range have {
				if stStr(h, "id") != f.ID && stSamePath(stStr(h, "path"), sf.Dir()) {
					return "", "", fmt.Errorf("this computer has its own %q with others already: add %s from here instead (tshare computers add)", f.title(), stCleanName(doc.Name))
				}
			}
		}
	}
	added, err := st.addDevice(host, stCleanName(doc.Name), doc.Introducer)
	if err != nil {
		return "", "", err
	}
	if added {
		fmt.Fprintf(out, "  ✓ added the device %s\n", doc.Name)
	} else {
		fmt.Fprintf(out, "  · %s is a device here already\n", doc.Name)
	}
	for _, f := range doc.Folders {
		if f.ID == "" {
			continue
		}
		var mine stObj
		for _, h := range have {
			if stStr(h, "id") == f.ID {
				mine = h
			}
		}
		if mine != nil {
			changed, err := st.shareFolder(mine, host)
			if err != nil {
				return "", "", err
			}
			if changed {
				fmt.Fprintf(out, "  ✓ %s is here already (%s): now shared with %s\n", f.title(), stStr(mine, "path"), doc.Name)
			} else {
				fmt.Fprintf(out, "  · %s is shared with %s here already\n", f.title(), doc.Name)
			}
			continue
		}
		kind := f.Type
		if kind != "receiveonly" {
			kind = "sendreceive" // an invite doesn't get to pick anything else
		}
		path := place[f.ID]
		if sf := specialByID(f.ID); sf != nil {
			sf.Make()
		}
		if err := st.addFolder(f.ID, f.Label, path, kind, host); err != nil {
			return "", "", err
		}
		fmt.Fprintf(out, "  ✓ %s → %s\n", f.title(), path)
	}
	return me, name, nil
}
