//go:build unix && !nonode

package main

// What a second node copies (node.go says why and when): how a share is
// described so that it can be started again elsewhere, what can't be in two
// places, the list of its files, and bringing a copy up to date.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// copySpec is a share as another node needs to know it.
type copySpec struct {
	ID       string     `json:"id"`
	Token    string     `json:"token"`
	Title    string     `json:"title"`
	Mode     string     `json:"mode"`
	URL      string     `json:"url"`
	Flags    []string   `json:"flags,omitempty"` // --name=value, those in copyCarries
	Password string     `json:"password,omitempty"`
	Expires  time.Time  `json:"expires,omitempty"`
	Roots    []copyRoot `json:"roots,omitempty"`
	Index    string     `json:"index,omitempty"` // a website's page, if it isn't index.html
	App      []string   `json:"app,omitempty"`   // the command that starts it; a leading NUL stands for its folder
	Port     int        `json:"port,omitempty"`  // the port that command listens on, if one was given
	Up       bool       `json:"up"`              // running there now
	Why      string     `json:"why,omitempty"`   // why it isn't copied
	Hold     bool       `json:"hold,omitempty"`  // …for the moment: a copy that is there stays
	Ask      bool       `json:"ask,omitempty"`   // …until somebody says so: tshare node copy
	Hash     string     `json:"hash,omitempty"`  // of the list of its files
	Files    int        `json:"files,omitempty"`
	Bytes    int64      `json:"bytes,omitempty"`
}

// sound: it can be followed. It comes from another machine, and names folders.
func (sp copySpec) sound() bool {
	ok := shareIDRe.MatchString(sp.ID) && filepath.IsLocal(sp.ID) && (sp.Index == "" || filepath.IsLocal(sp.Index)) &&
		(sp.Why != "" || len(sp.Roots) > 0)
	for _, r := range sp.Roots {
		ok = ok && r.Base != "" && r.Base != "." && r.Base != ".." && filepath.Base(r.Base) == r.Base
	}
	return ok
}

type copyRoot struct {
	Base string `json:"base"`          // what it is called in the copy
	Abs  string `json:"abs,omitempty"` // where it is here; not sent
}

// copyAuto is how much is copied without being asked: one page shared out of a
// big folder would otherwise bring the whole folder along.
const copyAuto = 20 << 30

// Every option belongs to one of three lists (TestEveryFlagIsCopiedOrNot).

// copyCarries go along: they change what a visitor gets.
var copyCarries = wordSet(`site root zip inline tailnet require-identity ban max-rate https-port filename
	abuse-contact legal no-gallery heif strip-exif copyparty no-copyparty read-only no-notify on-demand`)

// copyOwn stay behind: this machine's or this terminal's business, other
// spellings, or already done by the time there is something to copy. The
// secret path, the password and the end go along by themselves; limits on
// downloads are looked at as they are now (tshare set changes them).
var copyOwn = wordSet(`t z web ro d p password e expires n max once s-name name s-len token-len max-bytes
	lan no-lan b bg q qr c copy no-qr no-copy no-open open quiet json w webwiz port tailscale-bin profile template
	no-config persist no-repl copyparty-bin max-upload min-free tmux dir Y yt-dlp yt-format yt-args a yt-audio playlist
	fetch cq rar-size r-send r-notify r-trust room-name mirotalk-url mirotalk-dir mirotalk-port mirotalk-jwt-key
	kuma-port kuma-dir ollama-url ollama-models ollama-admin ollama-max-tokens syncthing-solo syncthing-url
	syncthing-key k-name stun turn turn-user turn-pass`)

// copyNever are what can't be in two places, and why.
var copyNever = func() map[string]string {
	m := map[string]string{}
	for why, names := range map[string]string{
		"it collects what visitors send, and that would end up in two places": "u upload allow-upload full i blackhole hub encrypt gamelink g",
		"a passkey only works at the address it was made for":                 "k-lock k-only k-trust",
		"what is behind it runs on this machine only":                         "s server d-start d-stop ollama syncthing kuma room mirotalk dashboard web-ui call",
		"it is on the local network only":                                     "l local lan-https",
		"it needs this terminal":                                              "p2p p2pi progressive live watch",
		"what it serves is made on this machine while it runs":                "transcode hevc 265 rar",
		"--copyparty-args may name folders that are only here":                "copyparty-args",
	} {
		for n := range wordSet(names) {
			m[n] = why
		}
	}
	return m
}()

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// copySpec describes this share for another node, or says why it can't be there.
func (s *share) copySpec() copySpec {
	c := s.cfg
	sp := copySpec{ID: s.id, Token: s.token, Title: s.title(), Mode: s.mode, URL: s.prettyURL(),
		Password: s.getPassword(), Expires: s.getExpires().Truncate(time.Second), Up: true} // (to the second, as it is after a resume)

	now, plain := flag.NewFlagSet("", flag.ContinueOnError), flag.NewFlagSet("", flag.ContinueOnError)
	mine := *c // registering a flag writes its value back, and this share is being served
	registerFlags(now, &mine)
	registerFlags(plain, defaultConfig())
	now.VisitAll(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "__") || f.Value.String() == plain.Lookup(f.Name).Value.String() {
			return
		}
		if why := copyNever[f.Name]; why != "" {
			sp.Why = why
		} else if copyCarries[f.Name] {
			sp.Flags = append(sp.Flags, "--"+f.Name+"="+f.Value.String())
		} else if !copyOwn[f.Name] {
			sp.Why = "--" + f.Name + " isn't known to work in two places"
		}
	})
	switch {
	case sp.Why != "":
	case s.maxDL.Load() > 0 || s.maxBytes > 0:
		sp.Why = "it ends after so many downloads, and two places can't count them together"
	case s.upDir != "":
		sp.Why = "it collects what visitors send, and that would end up in two places"
	case s.grow != nil:
		sp.Why = "it is still being made"
	case len(c.RunCmd) > 0:
		dir := c.RunDir
		if dir == "" {
			dir, _ = os.Getwd()
		}
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			dir = real
		}
		sp.Roots, sp.Port = []copyRoot{{filepath.Base(dir), dir}}, c.wantPort
		for _, a := range c.RunCmd {
			if a == dir || strings.HasPrefix(a, dir+"/") {
				a = "\x00" + strings.TrimPrefix(a, dir)
			}
			sp.App = append(sp.App, a)
		}
	case s.mode == "file":
		if s.ytPend != nil {
			if _, done := s.ytPend.finished(); !done {
				sp.Why = "it is still being downloaded"
				break
			}
		}
		f := s.file()
		sp.Roots = []copyRoot{{filepath.Base(f.Name), f.Abs}}
	case s.mode == "dir" || s.mode == "multi" || s.mode == "site":
		for _, r := range s.roots {
			sp.Roots = append(sp.Roots, copyRoot{filepath.Base(r.Abs), r.Abs})
		}
		if s.mode == "site" && s.siteIndex != "index.html" {
			sp.Index = s.siteIndex
		}
	default:
		sp.Why = copyNever["server"]
	}
	home, _ := os.UserHomeDir()
	if real, err := filepath.EvalSymlinks(home); err == nil {
		home = real
	}
	for _, r := range sp.Roots {
		if home == r.Abs || strings.HasPrefix(home, strings.TrimSuffix(r.Abs, "/")+"/") {
			sp.Why = "it is in your whole home folder, " + r.Abs + ": give it a folder of its own"
		}
	}
	if sp.Why != "" {
		sp.Roots, sp.App = nil, nil
	}
	return sp
}

// ---------------------------------------------------------------------------
// the list of a share's files

// copyFile is one entry: a file, a folder (D) or, in an app, a link (L).
type copyFile struct {
	P string `json:"p"` // "<root's number>/<its name>/…"
	S int64  `json:"s,omitempty"`
	M int64  `json:"m,omitempty"` // when it was changed, in nanoseconds
	X bool   `json:"x,omitempty"` // a program
	D bool   `json:"d,omitempty"`
	L string `json:"l,omitempty"`
}

type copyTree struct {
	Files []copyFile `json:"files"`

	abs   map[string]string // where each file is
	hash  string
	bytes int64
	at    time.Time
	took  time.Duration
}

// walkCopy lists what there is to copy: of a folder what its visitors can get
// (nothing hidden, no links), of an app everything it may need.
func walkCopy(roots []copyRoot, app bool) (*copyTree, error) {
	t := &copyTree{abs: map[string]string{}, at: time.Now()}
	add := func(rel, abs string, fi fs.FileInfo) {
		f := copyFile{P: rel}
		switch {
		case fi.IsDir():
			f.D = true
		case fi.Mode()&fs.ModeSymlink != 0:
			to, err := os.Readlink(abs)
			if err != nil || !app || !linkStays(rel, to) {
				return
			}
			f.L = to
		case fi.Mode().IsRegular():
			f.S, f.M, f.X = fi.Size(), fi.ModTime().UnixNano(), fi.Mode()&0o111 != 0
			t.abs[rel] = abs
			t.bytes += f.S
		default:
			return // a socket, a pipe, a device
		}
		t.Files = append(t.Files, f)
	}
	for i, r := range roots {
		top := strconv.Itoa(i) + "/" + r.Base
		fi, err := os.Stat(r.Abs)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			add(top, r.Abs, fi)
			continue
		}
		err = filepath.WalkDir(r.Abs, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if p == r.Abs {
					return err
				}
				return nil // one that can't be read isn't served either
			}
			hidden := p != r.Abs && strings.HasPrefix(d.Name(), ".")
			if app {
				hidden = p != r.Abs && (d.Name() == ".git" || d.Name() == ".DS_Store")
			}
			if hidden {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil // gone again
			}
			rel, _ := filepath.Rel(r.Abs, p)
			add(filepath.ToSlash(filepath.Join(top, rel)), p, fi)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	t.hash, t.took = hashTree(t.Files), time.Since(t.at)
	return t, nil
}

func hashTree(files []copyFile) string {
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%q %d %d %v %v %q\n", f.P, f.S, f.M, f.X, f.D, f.L)
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// linkStays: a link in the copy that leads somewhere else in the same root.
func linkStays(rel, to string) bool {
	if to == "" || filepath.IsAbs(to) || filepath.Clean(to) != to {
		return false
	}
	parts := strings.Split(filepath.Join(filepath.Dir(rel), to), "/")
	return len(parts) >= 2 && parts[0] != ".." && parts[0] == strings.Split(rel, "/")[0] && parts[1] == strings.Split(rel, "/")[1]
}

// checkTree refuses a list that would put anything outside the copy's folder.
func checkTree(files []copyFile) error {
	kind := map[string]copyFile{}
	for _, f := range files {
		bad := !filepath.IsLocal(f.P) || filepath.Clean(f.P) != f.P || strings.Count(f.P, "/") < 1 || f.S < 0
		if _, twice := kind[f.P]; bad || twice || f.L != "" && !linkStays(f.P, f.L) {
			return fmt.Errorf("a file list with %q in it isn't one to follow", f.P)
		}
		kind[f.P] = f
	}
	for _, f := range files {
		for p := filepath.Dir(f.P); p != "."; p = filepath.Dir(p) {
			if up, listed := kind[p]; listed && !up.D {
				return fmt.Errorf("a file list with %q below something that isn't a folder isn't one to follow", f.P)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// bringing a copy up to date

// copyDir is where one share's copy is kept:
//
//	files/      the copy, as a share here serves it
//	part/       what is being fetched: moved in when all of it is there
//	tree.json   what files/ holds, spec.json which share that is
//	ran         an app was started from it, and may have changed it
type copyDir string

func (d copyDir) at(name string) string { return filepath.Join(string(d), name) }

func (d copyDir) load() (sp copySpec, t copyTree, ok bool) {
	b, err := os.ReadFile(d.at("spec.json"))
	if err != nil || json.Unmarshal(b, &sp) != nil {
		return sp, t, false
	}
	b, err = os.ReadFile(d.at("tree.json"))
	return sp, t, err == nil && json.Unmarshal(b, &t) == nil
}

// paths are what the share is started with here.
func (d copyDir) paths(sp copySpec) (out []string) {
	for i, r := range sp.Roots {
		p := filepath.Join(d.at("files"), strconv.Itoa(i), r.Base)
		if sp.Index != "" {
			p = filepath.Join(p, sp.Index)
		}
		out = append(out, p)
	}
	return out
}

// copySource is where the files come from.
type copySource interface {
	tree(ctx context.Context, id string) ([]copyFile, error)
	file(ctx context.Context, id string, f copyFile, from int64) (io.ReadCloser, error)
}

var errChanged = errors.New("it changed meanwhile")

// diskReserve is left free on the disk copies go to.
const diskReserve = 5 << 30

// sync makes the copy what the share is now. Nothing of it is seen before all
// of it is there: a node that dies halfway leaves the copy as it was.
func (d copyDir) sync(ctx context.Context, src copySource, sp copySpec, progress func(done, total int64)) (note string, err error) {
	if err := os.MkdirAll(d.at("part"), 0o700); err != nil {
		return "", err
	}
	_, old, _ := d.load()
	had := map[string]copyFile{}
	for _, f := range old.Files {
		had[f.P] = f
	}
	for round := 1; ; round++ {
		files, err := src.tree(ctx, sp.ID)
		if err != nil {
			return "", err
		}
		if err := checkTree(files); err != nil {
			return "", err
		}
		var need []copyFile
		var total, missing int64
		for _, f := range files {
			if f.D || f.L != "" {
				continue
			}
			if fi, err := os.Lstat(filepath.Join(d.at("files"), f.P)); had[f.P] == f && err == nil && fi.Mode().IsRegular() && fi.Size() == f.S {
				continue
			}
			total += f.S
			if fi, err := os.Stat(d.part(f)); err == nil && fi.Size() == f.S {
				continue // fetched in the round before
			} else if err == nil {
				missing -= fi.Size()
			}
			missing += f.S
			need = append(need, f)
		}
		if free, err := diskFree(string(d)); err == nil && missing > 0 && free-missing < diskReserve {
			return "", fmt.Errorf("%s to copy, and %s free here", humanSize(missing), humanSize(free))
		}
		changed := false
		if len(need) > 0 {
			err := d.fetch(ctx, src, sp.ID, need, total-missing, total, progress)
			if changed = errors.Is(err, errChanged); err != nil && !changed {
				return "", err
			}
		}
		// All there. If that took a while, was it all of one moment? A database
		// is several files that only make sense together.
		if len(need) > 0 && round < 4 {
			continue
		}
		if changed {
			return "", errChanged // some of it is missing: the next look tries again
		}
		if len(need) > 0 {
			note = "it was being written to while it was copied"
		}
		return note, d.commit(sp, files)
	}
}

func (d copyDir) part(f copyFile) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%q %d %d", f.P, f.S, f.M)))
	return filepath.Join(d.at("part"), hex.EncodeToString(h[:16]))
}

func (d copyDir) fetch(ctx context.Context, src copySource, id string, need []copyFile, have, total int64, progress func(done, total int64)) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var done atomic.Int64
	done.Store(have)
	jobs := make(chan copyFile)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failed error
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				err := d.fetchOne(ctx, src, id, f, func(n int64) { progress(done.Add(n), total) })
				if err == nil {
					continue
				}
				mu.Lock()
				if failed == nil || errors.Is(failed, errChanged) {
					failed = err
				}
				mu.Unlock()
				if !errors.Is(err, errChanged) { // the others are still worth having
					stop()
				}
			}
		}()
	}
	for _, f := range need {
		if ctx.Err() != nil {
			break
		}
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	return failed
}

// fetchOne gets a file, or the rest of one.
func (d copyDir) fetchOne(ctx context.Context, src copySource, id string, f copyFile, got func(int64)) error {
	out, err := os.OpenFile(d.part(f), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	fi, err := out.Stat()
	if err != nil {
		return err
	}
	from := fi.Size()
	if from > f.S {
		from = 0
		if err := out.Truncate(0); err != nil {
			return err
		}
	}
	if from == f.S {
		return nil
	}
	in, err := src.file(ctx, id, f, from)
	if err != nil {
		return err
	}
	defer in.Close()
	n, err := io.Copy(out, io.TeeReader(io.LimitReader(in, f.S-from), counting(got)))
	if err != nil {
		return err
	}
	if from+n != f.S {
		return errChanged
	}
	return out.Close()
}

type counting func(int64)

func (c counting) Write(b []byte) (int, error) { c(int64(len(b))); return len(b), nil }

// commit puts what was fetched in place, and takes away whatever isn't on the
// list: what is gone there, and what an app made here (half a database is worse
// than none).
func (d copyDir) commit(sp copySpec, files []copyFile) error {
	is := map[string]copyFile{}
	for _, f := range files {
		is[f.P] = f
	}
	at := func(p string) string { return filepath.Join(d.at("files"), filepath.FromSlash(p)) }
	filepath.WalkDir(d.at("files"), func(p string, e fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(d.at("files"), p)
		if rel = filepath.ToSlash(rel); err != nil || !strings.Contains(rel, "/") { // the roots' numbers
			return nil
		}
		f, listed := is[rel]
		if listed && f.D == e.IsDir() && (f.L != "") == (e.Type()&fs.ModeSymlink != 0) {
			return nil
		}
		os.RemoveAll(p)
		if e.IsDir() {
			return fs.SkipDir
		}
		return nil
	})
	for _, f := range files {
		p := at(f.P)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		switch {
		case f.D:
			if err := os.MkdirAll(p, 0o700); err != nil {
				return err
			}
		case f.L != "":
			if to, err := os.Readlink(p); err != nil || to != f.L {
				os.Remove(p)
				if err := os.Symlink(f.L, p); err != nil {
					return err
				}
			}
		default:
			if _, err := os.Stat(d.part(f)); err != nil {
				continue // as it was
			}
			mode := fs.FileMode(0o600)
			if f.X {
				mode = 0o700
			}
			os.Chmod(d.part(f), mode)
			os.Chtimes(d.part(f), time.Now(), time.Unix(0, f.M))
			if err := os.Rename(d.part(f), p); err != nil {
				return err
			}
		}
	}
	if err := writeJSON(d.at("tree.json"), copyTree{Files: files}); err != nil {
		return err
	}
	sp.Hash = hashTree(files)
	if err := writeJSON(d.at("spec.json"), sp); err != nil {
		return err
	}
	return os.RemoveAll(d.at("part"))
}

// keepChanges puts by what an app changed in its copy while it ran here: the
// next sync brings back what the first node has, and nobody's notes are to be
// lost to that. The copy itself stays as it is until then, should the first go
// away again, but counts as out of date. It returns the folder the changes are
// in, "" if there are none.
func (d copyDir) keepChanges(title string) (string, error) {
	if !fileExists(d.at("ran")) {
		return "", nil
	}
	sp, t, ok := d.load()
	was := map[string]copyFile{}
	for _, f := range t.Files {
		was[f.P] = f
	}
	to := nodePath("changed", sanitizeName(title)+"-"+time.Now().Format("2006-01-02-150405"))
	kept := false
	err := filepath.WalkDir(d.at("files"), func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() {
			return nil
		}
		fi, err := e.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(d.at("files"), p)
		f, known := was[filepath.ToSlash(rel)]
		if since := fi.ModTime().Sub(time.Unix(0, f.M)); known && fi.Size() == f.S && since.Abs() < 2*time.Second {
			return nil
		}
		delete(was, f.P) // to be fetched again
		kept = true
		// without the root's number: it means nothing to a person
		return copyTo(p, filepath.Join(to, strings.SplitN(rel, string(filepath.Separator), 2)[1]))
	})
	if err != nil {
		return "", err
	}
	if ok {
		t.Files = slices.DeleteFunc(t.Files, func(f copyFile) bool { return was[f.P] != f })
		sp.Hash = ""
		if err := cmp.Or(writeJSON(d.at("tree.json"), t), writeJSON(d.at("spec.json"), sp)); err != nil {
			return "", err
		}
	}
	os.Remove(d.at("ran"))
	if !kept {
		return "", nil
	}
	return to, nil
}

func copyTo(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return cmp.Or(err, out.Close())
}

// ---------------------------------------------------------------------------
// over the tailnet

// nodeRemote asks the node whose shares are copied here.
type nodeRemote struct {
	peer   nodePeer
	client *http.Client
}

var errUnpaired = errors.New("that node doesn't copy to this one any more")

func (r *nodeRemote) do(ctx context.Context, method, path string, body io.Reader, from int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "https://"+r.peer.Addr+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.peer.Key)
	if from > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", from))
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		err = errUnpaired
	case resp.StatusCode == http.StatusConflict:
		err = errChanged
	case resp.StatusCode != 200 && !(from > 0 && resp.StatusCode == http.StatusPartialContent):
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		err = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	return resp, nil
}

func (r *nodeRemote) tree(ctx context.Context, id string) ([]copyFile, error) {
	resp, err := r.do(ctx, "GET", "/files?id="+url.QueryEscape(id), nil, 0)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var t copyTree
	err = json.NewDecoder(resp.Body).Decode(&t)
	return t.Files, err
}

func (r *nodeRemote) file(ctx context.Context, id string, f copyFile, from int64) (io.ReadCloser, error) {
	q := url.Values{"id": {id}, "p": {f.P}, "s": {strconv.FormatInt(f.S, 10)}, "m": {strconv.FormatInt(f.M, 10)}}
	ctx, cancel := context.WithCancel(ctx)
	resp, err := r.do(ctx, "GET", "/file?"+q.Encode(), nil, from)
	if err != nil {
		cancel()
		return nil, err
	}
	if from > 0 && resp.StatusCode != http.StatusPartialContent {
		resp.Body.Close()
		cancel()
		return nil, errors.New("the rest of a file was asked for, and all of it came")
	}
	return &stallBody{ReadCloser: resp.Body, cancel: cancel, t: time.AfterFunc(stallAfter, cancel)}, nil
}

// stallBody gives up on a download that stops coming: a node that fell off the
// network doesn't say goodbye.
type stallBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	t      *time.Timer
}

const stallAfter = 30 * time.Second

func (b *stallBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.t.Reset(stallAfter)
	return n, err
}

func (b *stallBody) Close() error {
	b.t.Stop()
	b.cancel()
	return b.ReadCloser.Close()
}

// ownFlags is what of a spec's options this node follows: those it would have
// sent itself. They come from another machine, and end up in a command.
func ownFlags(flags []string) (out []string) {
	for _, f := range flags {
		name, _, ok := strings.Cut(strings.TrimPrefix(f, "--"), "=")
		if ok && strings.HasPrefix(f, "--") && copyCarries[name] {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}
