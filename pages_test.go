//go:build unix

package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The rows of a listing are written out by hand (dirRows), for speed. This is
// the template they replaced, and a name is whatever an uploader called their
// file: whatever the template made of one, the hand-written row must make too.
var oldRowTmpl = template.Must(template.New("row").Parse(`{{range .}}<tr>
 <td><a class="f {{if .IsDir}}dir{{end}}{{if .Img}} img{{end}}" href="{{.Href}}"{{if .Img}} data-full="{{.Href}}?raw=1"{{end}}>{{.Icon}} {{.Name}}</a></td>
 <td class="dl">{{if .DlHref}}<a href="{{.DlHref}}" title="download">⬇</a>{{end}}</td>
 <td class="sz">{{.Size}}</td><td class="tm">{{.Mod}}</td>
</tr>{{end}}`))

func TestDirRowsEscapeLikeTheTemplate(t *testing.T) {
	names := []string{
		"report.pdf", "holiday photo.jpg", `"><script>alert(1)</script>.txt`, `a"b.png`, "it's.txt", "a&b=c.txt",
		"<img src=x onerror=alert(1)>.jpg", "50% off?.txt", "a#b.txt", "naïve résumé.pdf", "日本語.txt", "a+b c.txt",
		"javascript:alert(1)", "x\ty.txt", `back\slash.txt`, "semi;colon,comma.txt", "{{.Name}}.txt", "a%20b.txt",
		"emoji 🎉.gif", "&amp;.txt", "'onmouseover='alert(1).webp",
	}
	cur := "https://box.example.ts.net/Tok_en-1/sub%20dir/"
	mod := time.Date(2026, 12, 21, 9, 30, 0, 0, time.Local)
	type oldRow struct {
		Name, Href, DlHref, Size, Mod, Icon string
		IsDir, Img                          bool
	}
	var entries []entryView
	var old []oldRow
	for i, name := range names {
		for _, isDir := range []bool{false, true} {
			e := entryView{Name: name, IsDir: isDir, Size: int64(i) * 1500, Mod: mod}
			o := oldRow{Name: name, IsDir: isDir, Icon: entryIcon(name, isDir), Img: !isDir && isImageName(name), Mod: "2026-12-21 09:30"}
			if isDir {
				o.Href, o.Size = cur+url.PathEscape(name)+"/", "—"
			} else {
				o.Href = cur + url.PathEscape(name)
				o.DlHref, o.Size = o.Href+"?dl=1", humanSize(e.Size)
			}
			entries, old = append(entries, e), append(old, o)
		}
	}
	var want bytes.Buffer
	if err := oldRowTmpl.Execute(&want, old); err != nil {
		t.Fatal(err)
	}
	got, _ := dirRows(entries, cur)
	// the two escape the same characters with different spellings (&#34; and
	// &quot;): what a browser reads out of them is what has to match
	if g, w := html.UnescapeString(string(got)), html.UnescapeString(want.String()); g != w {
		gl, wl := strings.Split(g, "</tr>"), strings.Split(w, "</tr>")
		for i := range wl {
			if i >= len(gl) || gl[i] != wl[i] {
				t.Fatalf("row %d differs:\n got %q\nwant %q", i, gl[min(i, len(gl)-1)], wl[i])
			}
		}
		t.Fatal("the rows differ in length")
	}
	// and nothing a name holds may end a tag or an attribute
	for _, bad := range []string{"<script", "<img", `""`, `"onmouseover`, "' onmouseover", `href="javascript:`} {
		if strings.Contains(string(got), bad) {
			t.Errorf("a file name got %q into the page", bad)
		}
	}
}

func listingShare(t *testing.T, files int) (*share, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < files; i++ {
		os.WriteFile(filepath.Join(dir, "file "+strconv.Itoa(i)+".txt"), []byte("hello"), 0o644)
	}
	os.Mkdir(filepath.Join(dir, "a folder"), 0o755)
	os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o644)
	c := defaultConfig()
	c.Quiet, c.NoNotify, c.Local, c.NoCopyparty = true, true, true, true
	return &share{cfg: c, mode: "dir", token: "tok", baseURL: "http://192.0.2.1:8000/tok",
		roots: []rootEnt{{Name: filepath.Base(dir), Abs: dir, IsDir: true}}, shutdown: make(chan string, 1)}, dir
}

func getListing(t *testing.T, s *share, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/tok/", nil)
	req.RemoteAddr = "192.0.2.7:4321"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("listing: %d %s", rec.Code, rec.Body.String())
	}
	return rec
}

// A long listing goes out compressed to a visitor who takes that, and is the
// same page either way; a short one isn't worth it. Big folders are looked at
// by several workers at once: every file must still have its size and time.
func TestListingIsCompressedWhenItPays(t *testing.T) {
	s, _ := listingShare(t, 700)
	plain := getListing(t, s)
	if enc := plain.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("nobody asked for %q", enc)
	}
	page := plain.Body.String()
	if n := strings.Count(page, `<td class="sz">5 B</td><td class="tm">20`); n != 700 {
		t.Errorf("%d of 700 files have their size and time", n)
	}
	if !strings.Contains(page, `href="http://192.0.2.1:8000/tok/a%20folder/"`) || strings.Contains(page, "hidden") {
		t.Error("the folder row is wrong, or a hidden file is listed")
	}
	if i, j := strings.Index(page, "a folder"), strings.Index(page, "file 0.txt"); i < 0 || j < i {
		t.Error("folders come first")
	}
	if i, j := strings.Index(page, "file 10.txt"), strings.Index(page, "file 9.txt"); i < 0 || j < i {
		t.Error("the rows are sorted by name")
	}
	if got, want := plain.Header().Get("Content-Length"), strconv.Itoa(plain.Body.Len()); got != want {
		t.Errorf("Content-Length %s, body %s", got, want)
	}

	zipped := getListing(t, s, "Accept-Encoding", "br, gzip")
	if zipped.Header().Get("Content-Encoding") != "gzip" || !strings.Contains(zipped.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatalf("not compressed: %v", zipped.Header())
	}
	if got, want := zipped.Header().Get("Content-Length"), strconv.Itoa(zipped.Body.Len()); got != want {
		t.Errorf("Content-Length %s, body %s", got, want)
	}
	if zipped.Body.Len()*8 > plain.Body.Len() {
		t.Errorf("compressed to %d of %d bytes: a listing should pack far better", zipped.Body.Len(), plain.Body.Len())
	}
	zr, err := gzip.NewReader(zipped.Body)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(zr); string(b) != page {
		t.Error("the compressed page is a different page")
	}
	if rec := getListing(t, s, "Accept-Encoding", "gzip;q=0"); rec.Header().Get("Content-Encoding") != "" {
		t.Error("gzip;q=0 refuses it")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	writePage(rec, req, []byte("<p>a short page</p>"))
	if rec.Header().Get("Content-Encoding") != "" || rec.Body.String() != "<p>a short page</p>" {
		t.Error("a page this short isn't worth compressing")
	}
}

func TestEmptyFolderSaysSo(t *testing.T) {
	s, dir := listingShare(t, 0)
	os.Remove(filepath.Join(dir, "a folder"))
	if page := getListing(t, s).Body.String(); !strings.Contains(page, "empty folder") {
		t.Error("an empty folder should say that it is")
	}
}

// The paths a visitor waits on, measured: make bench.

// benchShare is a folder share of n small files, as a visitor on the LAN sees
// it (no Tailscale, no copyparty).
func benchShare(b *testing.B, n int) *share {
	dir, err := filepath.EvalSymlinks(b.TempDir()) // a share's root is the real path
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("holiday photo %04d.jpg", i)
		if i%3 == 0 {
			name = fmt.Sprintf("notes-%04d.txt", i)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	c := defaultConfig()
	c.Quiet, c.NoNotify, c.Local, c.NoCopyparty = true, true, true, true
	return &share{cfg: c, mode: "dir", token: "tok", baseURL: "http://192.0.2.1:8000/tok",
		roots: []rootEnt{{Name: filepath.Base(dir), Abs: dir, IsDir: true}}, shutdown: make(chan string, 1)}
}

// discard is a ResponseWriter that keeps nothing: the benchmark measures the
// share, not a recorder's buffer.
type discard struct {
	h    http.Header
	code int
	n    int64
}

func (d *discard) Header() http.Header         { return d.h }
func (d *discard) WriteHeader(code int)        { d.code = code }
func (d *discard) Write(p []byte) (int, error) { d.n += int64(len(p)); return len(p), nil }

func benchGet(b *testing.B, s *share, path string, hdr ...string) {
	b.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "192.0.2.7:4321"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sent int64
	for i := 0; i < b.N; i++ {
		w := &discard{h: http.Header{}}
		s.ServeHTTP(w, req)
		if w.code != 0 && w.code != http.StatusOK {
			b.Fatalf("%s: status %d", path, w.code)
		}
		sent = w.n
	}
	b.ReportMetric(float64(sent), "bytes/page")
}

func BenchmarkListing(b *testing.B) {
	for _, n := range []int{30, 3000} {
		s := benchShare(b, n)
		b.Run(fmt.Sprintf("%d-files", n), func(b *testing.B) { benchGet(b, s, "/tok/") })
		b.Run(fmt.Sprintf("%d-files-gzip", n), func(b *testing.B) { benchGet(b, s, "/tok/", "Accept-Encoding", "gzip") })
	}
}

func BenchmarkSmallFile(b *testing.B) {
	s := benchShare(b, 30)
	benchGet(b, s, "/tok/notes-0000.txt?raw=1")
}
