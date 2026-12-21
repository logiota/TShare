//go:build unix

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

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
