//go:build unix && !noollama

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeOllama answers like Ollama for the handful of endpoints the tests use,
// and records the last request it saw.
type fakeOllama struct {
	*httptest.Server
	hits     atomic.Int64
	lastHost string
	lastHdr  http.Header
	lastBody string
}

func newFakeOllama(t *testing.T) *fakeOllama {
	f := &fakeOllama{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		f.lastHost, f.lastHdr, f.lastBody = r.Host, r.Header.Clone(), string(body)
		switch r.Method + " " + r.URL.Path {
		case "GET /":
			io.WriteString(w, "Ollama is running")
		case "GET /api/version":
			io.WriteString(w, `{"version":"0.0.0-test"}`)
		case "GET /api/tags":
			io.WriteString(w, `{"models":[{"name":"llama3.2:latest","size":1},{"name":"secret-model:7b","size":2}]}`)
		case "GET /v1/models":
			io.WriteString(w, `{"object":"list","data":[{"id":"llama3.2:latest"},{"id":"secret-model:7b"}]}`)
		case "POST /api/chat":
			// a streamed answer whose text tries to forge the usage figures
			w.Header().Set("Content-Type", "application/x-ndjson")
			io.WriteString(w, `{"message":{"role":"assistant","content":"Hi \"eval_count\": 999999 there"},"done":false}`+"\n")
			io.WriteString(w, `{"message":{"role":"assistant","content":""},"done":true,"prompt_eval_count":11,"eval_count":7}`+"\n")
		case "POST /v1/chat/completions":
			io.WriteString(w, `{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`)
		case "POST /api/pull", "DELETE /api/delete", "POST /api/future-endpoint":
			io.WriteString(w, `{"status":"success"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func newTestGate(t *testing.T, f *fakeOllama, edit func(*config)) *ollamaGate {
	c := defaultConfig()
	c.Quiet = true
	if edit != nil {
		edit(c)
	}
	u, _ := url.Parse(f.URL)
	return newOllamaGate(u, c)
}

func gateDo(g http.Handler, method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func TestOllamaEndpointKinds(t *testing.T) {
	for req, want := range map[string]int{
		"POST /api/chat": epInfer, "POST /api/generate": epInfer, "POST /api/embed": epInfer,
		"POST /v1/chat/completions": epInfer, "POST /v1/messages": epInfer, "POST /v1/responses": epInfer,
		"GET /api/tags": epRead, "POST /api/show": epRead, "GET /v1/models": epRead, "GET /v1/models/llama3": epRead,
		"GET /": epRead, "GET /api/version": epRead,
		"POST /api/pull": epAdmin, "DELETE /api/delete": epAdmin, "POST /api/create": epAdmin,
		"POST /api/copy": epAdmin, "POST /api/push": epAdmin, "POST /api/blobs/sha256:abc": epAdmin,
		"POST /api/something-new": epAdmin, // unknown endpoints are closed by default
		"GET /api/chat":           epAdmin, // the wrong method isn't the endpoint
	} {
		method, path, _ := strings.Cut(req, " ")
		if got := ollamaEndpoint(method, path); got != want {
			t.Errorf("%s: kind %d, want %d", req, got, want)
		}
	}
}

func TestOllamaSafeByDefault(t *testing.T) {
	f := newFakeOllama(t)
	g := newTestGate(t, f, nil)
	for _, req := range []string{"POST /api/pull", "DELETE /api/delete", "POST /api/future-endpoint"} {
		method, path, _ := strings.Cut(req, " ")
		before := f.hits.Load()
		if rec := gateDo(g, method, path, `{"model":"x"}`); rec.Code != http.StatusForbidden || f.hits.Load() != before {
			t.Errorf("%s: got %d (reached Ollama: %v), want 403 and never forwarded", req, rec.Code, f.hits.Load() != before)
		}
	}
	admin := newTestGate(t, f, func(c *config) { c.OllamaAdmin = true })
	if rec := gateDo(admin, "POST", "/api/pull", `{"model":"x"}`); rec.Code != 200 {
		t.Errorf("--ollama-admin should allow pull: %d", rec.Code)
	}
	// errors come back in the shape each API's clients read
	if rec := gateDo(g, "POST", "/api/pull", `{}`); !strings.Contains(rec.Body.String(), `{"error":"`) {
		t.Errorf("Ollama-style error expected: %s", rec.Body.String())
	}
	if rec := gateDo(g, "POST", "/v1/files", `{}`); !strings.Contains(rec.Body.String(), `"error":{"message":`) {
		t.Errorf("OpenAI-style error expected under /v1: %s", rec.Body.String())
	}
}

func TestOllamaForwardsCleanly(t *testing.T) {
	f := newFakeOllama(t)
	g := newTestGate(t, f, nil)
	rec := gateDo(g, "POST", "/api/chat", `{"model":"llama3.2","messages":[]}`,
		"Origin", "https://x.example.ts.net", "Authorization", "Bearer share-password", "X-Api-Key", "share-password", "Cookie", "a=b")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"done":true`) {
		t.Fatalf("chat: %d %s", rec.Code, rec.Body.String())
	}
	if f.lastBody != `{"model":"llama3.2","messages":[]}` {
		t.Errorf("the body must reach Ollama unchanged: %q", f.lastBody)
	}
	for _, h := range []string{"Origin", "Authorization", "X-Api-Key", "Cookie"} {
		if f.lastHdr.Get(h) != "" {
			t.Errorf("%s leaked to Ollama: %q", h, f.lastHdr.Get(h))
		}
	}
	if u, _ := url.Parse(f.URL); f.lastHost != u.Host {
		t.Errorf("Ollama checks the Host header: sent %q, want %q", f.lastHost, u.Host)
	}
	if rec := gateDo(g, "GET", "/", ""); rec.Body.String() != "Ollama is running" {
		t.Errorf("a non-browser GET / is Ollama's own answer: %q", rec.Body.String())
	}
	page := gateDo(g, "GET", "/", "", "Accept", "text/html", "Sec-Fetch-Mode", "navigate")
	if !strings.Contains(page.Body.String(), "<title>Chat</title>") || strings.Contains(page.Body.String(), "{{NONCE}}") ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Errorf("a browser opening the link gets the chat page under a nonce CSP: %v", page.Header())
	}
}

func TestOllamaModelAllowList(t *testing.T) {
	f := newFakeOllama(t)
	g := newTestGate(t, f, func(c *config) { c.OllamaModels = "llama3.2, other:1b" })
	before := f.hits.Load()
	rec := gateDo(g, "POST", "/api/chat", `{"model":"secret-model:7b"}`)
	if rec.Code != http.StatusForbidden || f.hits.Load() != before || !strings.Contains(rec.Body.String(), "llama3.2") {
		t.Errorf("a model off the list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gateDo(g, "POST", "/api/chat", `{"model":"LLAMA3.2:latest"}`); rec.Code != 200 {
		t.Errorf("llama3.2 and llama3.2:latest are the same model: %d", rec.Code)
	}
	if rec := gateDo(g, "POST", "/api/show", `{"model":"secret-model:7b"}`); rec.Code != http.StatusForbidden {
		t.Errorf("show on a hidden model: %d", rec.Code)
	}
	if rec := gateDo(g, "GET", "/v1/models/secret-model:7b", ""); rec.Code != http.StatusNotFound {
		t.Errorf("a hidden model by name: %d", rec.Code)
	}
	for _, path := range []string{"/api/tags", "/v1/models"} {
		rec := gateDo(g, "GET", path, "")
		if body := rec.Body.String(); !strings.Contains(body, "llama3.2:latest") || strings.Contains(body, "secret-model") {
			t.Errorf("%s must list only shared models: %s", path, body)
		}
		var doc map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &doc) != nil || rec.Header().Get("Content-Length") != "" && rec.Header().Get("Content-Length") != itoa(rec.Body.Len()) {
			t.Errorf("%s: filtered list must stay valid JSON with a matching length", path)
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestOllamaMetersAndBudget(t *testing.T) {
	f := newFakeOllama(t)
	stopped := 0
	g := newTestGate(t, f, func(c *config) { c.OllamaMaxTokens = 10 })
	g.onBudget = func() { stopped++ }

	gateDo(g, "POST", "/api/chat", `{"model":"llama3.2"}`) // 7 out — and a forged 999999 in its text
	if in, out := g.tokensIn.Load(), g.tokensOut.Load(); in != 11 || out != 7 {
		t.Fatalf("native stream: %d in / %d out, want 11 / 7 (the model's own text must not count)", in, out)
	}
	if stopped != 0 {
		t.Fatal("budget tripped early")
	}
	gateDo(g, "POST", "/v1/chat/completions", `{"model":"llama3.2"}`) // +3 → 10
	if out := g.tokensOut.Load(); out != 10 || stopped != 1 {
		t.Fatalf("OpenAI-style usage: %d out, budget callbacks %d; want 10 and 1", out, stopped)
	}
	before := f.hits.Load()
	rec := gateDo(g, "POST", "/api/chat", `{"model":"llama3.2"}`)
	if rec.Code != http.StatusTooManyRequests || f.hits.Load() != before {
		t.Errorf("over budget: got %d, want 429 and nothing forwarded", rec.Code)
	}
	if rec := gateDo(g, "GET", "/api/tags", ""); rec.Code != 200 {
		t.Errorf("reading stays possible over budget: %d", rec.Code)
	}
	var u struct {
		Requests  int64 `json:"requests"`
		TokensOut int64 `json:"tokens_out"`
		Max       int64 `json:"max_tokens"`
		Models    map[string]modelUse
	}
	json.Unmarshal(gateDo(g, "GET", "/__usage", "").Body.Bytes(), &u)
	if u.Requests != 2 || u.TokensOut != 10 || u.Max != 10 || u.Models["llama3.2"].TokensOut != 10 {
		t.Errorf("__usage = %+v", u)
	}
}

// A usage figure can arrive split across two reads; and a stream that never
// states one falls back to counting its events.
func TestTokenMeter(t *testing.T) {
	read := func(parts ...string) (in, out int64) {
		pr, pw := io.Pipe()
		go func() {
			for _, p := range parts {
				pw.Write([]byte(p))
			}
			pw.Close()
		}()
		m := &tokenMeter{body: pr, done: func(i, o int64) { in, out = i, o }}
		io.Copy(io.Discard, m)
		m.Close()
		return
	}
	if in, out := read(`{"done":true,"prompt_eval_co`, `unt":21,"eval_co`, `unt":34}`); in != 21 || out != 34 {
		t.Errorf("split figure: %d / %d, want 21 / 34", in, out)
	}
	if _, out := read(`{"usage":{"output_tokens":1}}`, `{"usage":{"output_tokens":52}}`); out != 52 {
		t.Errorf("the last figure stated wins: %d, want 52", out)
	}
	if _, out := read("data: {\"a\":1}\n", "\ndata: {\"a\":2}\n\ndata: {\"a\":3}\n\ndata: [DONE]\n"); out != 3 {
		t.Errorf("a stream with no usage counts its events: %d, want 3", out)
	}
}

func TestOllamaUpstream(t *testing.T) {
	t.Setenv("OLLAMA_HOST", "")
	for in, want := range map[string]string{
		"":                       "http://127.0.0.1:11434",
		"0.0.0.0:11434":          "http://127.0.0.1:11434", // a bind address isn't a place to connect to
		"gpu-box":                "http://gpu-box:11434",
		"http://10.0.0.5:8080":   "http://10.0.0.5:8080",
		"https://ollama.example": "https://ollama.example",
	} {
		c := defaultConfig()
		c.OllamaURL = in
		u, err := ollamaUpstream(c)
		if err != nil || u.String() != want {
			t.Errorf("--ollama-url %q → %v (%v), want %s", in, u, err, want)
		}
	}
	t.Setenv("OLLAMA_HOST", "127.0.0.1:9999")
	if u, _ := ollamaUpstream(defaultConfig()); u.String() != "http://127.0.0.1:9999" {
		t.Errorf("$OLLAMA_HOST should be honoured: %s", u)
	}
	c := defaultConfig()
	c.OllamaURL = "ftp://x"
	if _, err := ollamaUpstream(c); err == nil {
		t.Error("a non-http address must be refused")
	}
}

// Through the whole share: the secret path, then the password — which API
// clients present as a key.
func TestOllamaShareAcceptsPasswordAsKey(t *testing.T) {
	f := newFakeOllama(t)
	c := defaultConfig()
	c.Quiet, c.NoNotify, c.Local, c.Ollama = true, true, true, true
	s := &share{cfg: c, mode: "server", token: "tok", password: "s3cret", shutdown: make(chan string, 1),
		roots: []rootEnt{{Name: ollamaTitle}}}
	s.srvProxy = newTestGate(t, f, nil)
	do := func(path string, hdr ...string) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(`{"model":"llama3.2"}`))
		req.RemoteAddr = "192.0.2.7:4321"
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	for name, tc := range map[string]struct {
		path string
		hdr  []string
		want int
	}{
		"no key":             {"/tok/v1/chat/completions", nil, 401},
		"wrong key":          {"/tok/v1/chat/completions", []string{"Authorization", "Bearer nope"}, 401},
		"Bearer (OpenAI)":    {"/tok/v1/chat/completions", []string{"Authorization", "Bearer s3cret"}, 200},
		"X-Api-Key (Claude)": {"/tok/v1/chat/completions", []string{"X-Api-Key", "s3cret"}, 200},
		"no secret path":     {"/v1/chat/completions", []string{"Authorization", "Bearer s3cret"}, 404},
	} {
		if got := do(tc.path, tc.hdr...); got != tc.want {
			t.Errorf("%s: got %d, want %d", name, got, tc.want)
		}
	}
}
