//go:build unix && !noollama

package main

// `tshare --ollama`: share the Ollama on this machine behind a tshare link.
//
// Forwarding is a reverse proxy to Ollama's API with tshare's gate in front
// (secret path, password, expiry, the lot); if Ollama isn't running it is
// started, and stopped again with the share. On top of that:
//
//  1. Key auth        the share password works as an API key (Bearer or
//                     X-Api-Key — http.go), so OpenAI- and Anthropic-style
//                     clients need only a base URL and a key.
//  2. Safe by default inference and read-only endpoints pass; anything that
//                     changes the host (pull, create, copy, delete, push, and
//                     any endpoint this file doesn't know) needs --ollama-admin.
//  3. Model allow-list --ollama-models limits which models can be used and seen.
//  4. Chat page        opening the link in a browser gives a small streaming
//                     chat, so the other person needs nothing installed.
//  5. Budget and usage --ollama-max-tokens stops the share after about that
//                     many generated tokens; __usage reports what was spent.
//
// Optional — build with -tags noollama to leave it out.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func init() {
	shareKinds = append(shareKinds, setupOllama)
	register(cmdOllama, "ollama")
}

// cmdOllama: `tshare ollama [flags]` is `tshare --ollama [flags]`.
func cmdOllama(args []string) {
	c := defaultConfig()
	applyConfig(c, args)
	if err := parseArgs(args, c); err != nil {
		os.Exit(2)
	}
	c.Ollama = true
	if err := runShare(c); err != nil {
		log.Fatalf("tshare: %v", err)
	}
}

// ollamaUpstream is where Ollama listens: --ollama-url, else $OLLAMA_HOST (in
// any of the forms Ollama itself accepts), else its default.
func ollamaUpstream(c *config) (*url.URL, error) {
	raw := c.OllamaURL
	if raw == "" {
		raw = os.Getenv("OLLAMA_HOST")
	}
	if raw == "" {
		raw = "127.0.0.1:11434"
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("--ollama-url %q isn't an http(s) address", raw)
	}
	if u.Hostname() == "0.0.0.0" { // a bind address, not somewhere to connect to
		u.Host = "127.0.0.1:" + u.Port()
	}
	if u.Port() == "" && u.Scheme == "http" {
		u.Host += ":11434"
	}
	return u, nil
}

func setupOllama(c *config, s *share) (bool, error) {
	if !c.Ollama {
		return false, nil
	}
	if len(c.Paths) > 0 {
		return true, errors.New("--ollama takes no path — it shares the Ollama running on this machine")
	}
	if c.OllamaMaxTokens < 0 {
		return true, errors.New("--ollama-max-tokens can't be negative")
	}
	u, err := ollamaUpstream(c)
	if err != nil {
		return true, err
	}
	s.mode, s.srvURL = "server", u.String()
	s.roots = []rootEnt{{Name: ollamaTitle, Abs: s.srvURL}}
	if c.Background && !c.daemonChild {
		return true, nil // the detached child sets up (and owns) the real thing
	}
	if err := s.ensureOllama(u); err != nil {
		return true, err
	}
	g := newOllamaGate(u, c)
	g.onBudget = func() { s.trigger("token budget used up") }
	s.srvProxy = g
	s.afterAnnounce = func() { g.announce(s) }
	return true, nil
}

// ensureOllama makes sure something answers at u, starting `ollama serve` when
// it's the local default and nothing is there. One we start is ours to stop;
// one already running (the menu-bar app, a service) is never touched.
func (s *share) ensureOllama(u *url.URL) error {
	if ollamaAnswers(u) {
		return nil
	}
	port, _ := strconv.Atoi(u.Port())
	if !isLoopbackHost(u.Hostname()) || u.Scheme != "http" || port == 0 {
		return fmt.Errorf("nothing answers at %s — is that Ollama running?", u)
	}
	if !haveExec("ollama") {
		return errors.New("Ollama isn't running and isn't installed — get it from https://ollama.com (or: brew install ollama)")
	}
	if !s.cfg.Quiet {
		log.Printf("  ▶ Ollama isn't running — starting it (it stops with this share)")
	}
	p, err := s.launchServer(srvSpec{name: "ollama-" + s.id, argv: []string{"ollama", "serve"},
		env: []string{"OLLAMA_HOST=" + u.Host}, port: port, tmux: true})
	if err != nil {
		return err
	}
	s.adopt(p)
	return nil
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "::1" || strings.HasPrefix(h, "127.")
}

func ollamaAnswers(u *url.URL) bool {
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(u.String() + "/api/version")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// ---------------------------------------------------------------------------
// the gate in front of Ollama

type ollamaGate struct {
	proxy     *httputil.ReverseProxy
	admin     bool
	models    map[string]bool // nil = every model
	modelList []string        // the allow-list as given, for messages
	maxTokens int64
	quiet     bool
	onBudget  func() // called once, when the budget runs out

	requests, tokensIn, tokensOut atomic.Int64
	budgetOnce                    sync.Once
	mu                            sync.Mutex
	perModel                      map[string]*modelUse
}

type modelUse struct {
	Requests  int64 `json:"requests"`
	TokensIn  int64 `json:"tokens_in"`
	TokensOut int64 `json:"tokens_out"`
}

func newOllamaGate(u *url.URL, c *config) *ollamaGate {
	g := &ollamaGate{admin: c.OllamaAdmin, maxTokens: c.OllamaMaxTokens, quiet: c.Quiet,
		perModel: map[string]*modelUse{}}
	for _, m := range strings.Split(c.OllamaModels, ",") {
		if m = strings.TrimSpace(m); m != "" {
			if g.models == nil {
				g.models = map[string]bool{}
			}
			g.models[modelKey(m)] = true
			g.modelList = append(g.modelList, m)
		}
	}
	g.proxy = newProxy(u, c, "Ollama", false)
	g.proxy.FlushInterval = -1 // tokens reach the reader as they're generated
	director := g.proxy.Director
	g.proxy.Director = func(r *http.Request) {
		director(r)
		// Ollama refuses browser requests from origins it doesn't know, and the
		// visitor's origin is this share. The share's credentials are ours, not
		// the upstream's. And an uncompressed reply is one we can read (for the
		// allow-list and the token count) — it's a loopback hop anyway.
		for _, h := range []string{"Origin", "Referer", "Authorization", "X-Api-Key", "Cookie", "Accept-Encoding"} {
			r.Header.Del(h)
		}
	}
	g.proxy.ModifyResponse = g.inspect
	return g
}

// modelKey normalises a model name the way Ollama resolves one: no tag means
// :latest.
func modelKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name != "" && !strings.Contains(name[strings.LastIndex(name, "/")+1:], ":") {
		name += ":latest"
	}
	return name
}

// endpoint kinds, by what a request can do to the host
const (
	epInfer = iota // spends compute: generate, chat, embed
	epRead         // reads state: list models, show one, version
	epAdmin        // changes the host: pull, create, copy, delete, push — and anything unknown
)

// ollamaEndpoint classifies a request. An endpoint this table doesn't name is
// treated as admin, so one a future Ollama adds is closed until someone decides
// about it here.
func ollamaEndpoint(method, p string) int {
	p = strings.TrimSuffix(p, "/")
	switch method + " " + p {
	case "POST /api/generate", "POST /api/chat", "POST /api/embed", "POST /api/embeddings",
		"POST /v1/chat/completions", "POST /v1/completions", "POST /v1/embeddings",
		"POST /v1/responses", "POST /v1/messages":
		return epInfer
	case "GET /api/tags", "GET /api/ps", "GET /api/version", "POST /api/show", "GET /v1/models",
		"GET ", "HEAD ", "HEAD /api/tags", "HEAD /api/version":
		return epRead
	}
	if method == http.MethodGet && strings.HasPrefix(p, "/v1/models/") {
		return epRead
	}
	return epAdmin
}

func (g *ollamaGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/__usage":
		g.writeJSON(w, http.StatusOK, g.usage())
		return
	case r.Method == http.MethodGet && r.URL.Path == "/" && isNavigation(r):
		g.chatPage(w)
		return
	}
	kind := ollamaEndpoint(r.Method, r.URL.Path)
	if kind == epAdmin && !g.admin {
		g.refuse(w, r, http.StatusForbidden, "this share only answers questions: "+r.Method+" "+r.URL.Path+
			" changes the host's models, which its owner hasn't allowed (--ollama-admin)")
		return
	}
	if kind == epInfer && g.maxTokens > 0 && g.tokensOut.Load() >= g.maxTokens {
		g.refuse(w, r, http.StatusTooManyRequests, "this share's token budget is used up")
		return
	}
	model := ""
	if r.Method == http.MethodPost && (kind == epInfer || r.URL.Path == "/api/show") {
		// Read the body to learn the model — for the allow-list and the usage
		// tally — then hand the same bytes on.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<20))
		if err != nil {
			g.refuse(w, r, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		var req struct{ Model, Name string }
		json.Unmarshal(body, &req) // not JSON → no model → Ollama will say so itself
		if model = req.Model; model == "" {
			model = req.Name // /api/show's older spelling
		}
		if g.models != nil && !g.models[modelKey(model)] {
			g.refuse(w, r, http.StatusForbidden, fmt.Sprintf("model %q isn't shared here — available: %s",
				model, strings.Join(g.modelList, ", ")))
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	} else if g.models != nil && strings.HasPrefix(r.URL.Path, "/v1/models/") &&
		!g.models[modelKey(strings.TrimPrefix(r.URL.Path, "/v1/models/"))] {
		g.refuse(w, r, http.StatusNotFound, "model not found")
		return
	}
	if kind == epInfer {
		r.Header.Set("X-Tshare-Model", model) // inspect() reads it back off the request
	}
	g.proxy.ServeHTTP(w, r)
}

// refuse answers in the shape the caller's API uses, so its client shows the
// message instead of choking on it: Ollama's own API says {"error": "…"}, the
// OpenAI- and Anthropic-style ones under /v1 say {"error": {"message": "…"}}.
func (g *ollamaGate) refuse(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/v1/") {
		g.writeJSON(w, code, map[string]any{"error": map[string]any{"message": msg, "type": "invalid_request_error"}})
		return
	}
	g.writeJSON(w, code, map[string]any{"error": msg})
}

func (g *ollamaGate) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// inspect sees every reply from Ollama: model lists are cut down to the
// allow-list, and inference replies are metered as they stream past.
func (g *ollamaGate) inspect(resp *http.Response) error {
	req := resp.Request
	switch p := strings.TrimSuffix(req.URL.Path, "/"); {
	case g.models != nil && resp.StatusCode == http.StatusOK && (p == "/api/tags" || p == "/api/ps" || p == "/v1/models"):
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return err
		}
		body = g.filterModels(body)
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	case ollamaEndpoint(req.Method, req.URL.Path) == epInfer && resp.StatusCode == http.StatusOK:
		resp.Body = &tokenMeter{body: resp.Body, done: func(in, out int64) {
			g.spent(req.Header.Get("X-Tshare-Model"), in, out)
		}}
	}
	return nil
}

// filterModels keeps only allowed entries in a model list, whichever shape it
// has: {"models":[{"name"|"model":…}]} (Ollama) or {"data":[{"id":…}]} (OpenAI).
func (g *ollamaGate) filterModels(body []byte) []byte {
	var doc map[string]json.RawMessage
	if json.Unmarshal(body, &doc) != nil {
		return []byte(`{"models":[],"data":[]}`) // unreadable → show nothing rather than everything
	}
	for _, key := range []string{"models", "data"} {
		var list []map[string]json.RawMessage
		if json.Unmarshal(doc[key], &list) != nil {
			continue
		}
		kept := []map[string]json.RawMessage{}
		for _, m := range list {
			var name string
			for _, field := range []string{"name", "model", "id"} {
				if json.Unmarshal(m[field], &name) == nil && name != "" {
					break
				}
			}
			if g.models[modelKey(name)] {
				kept = append(kept, m)
			}
		}
		doc[key], _ = json.Marshal(kept)
	}
	out, _ := json.Marshal(doc)
	return out
}

func (g *ollamaGate) spent(model string, in, out int64) {
	g.requests.Add(1)
	g.tokensIn.Add(in)
	total := g.tokensOut.Add(out)
	g.mu.Lock()
	u := g.perModel[model]
	if u == nil {
		u = &modelUse{}
		g.perModel[model] = u
	}
	u.Requests, u.TokensIn, u.TokensOut = u.Requests+1, u.TokensIn+in, u.TokensOut+out
	g.mu.Unlock()
	if !g.quiet {
		log.Printf("  🦙 %s · %d tokens in, %d out%s", model, in, out, g.budgetNote(total))
	}
	if g.maxTokens > 0 && total >= g.maxTokens && g.onBudget != nil {
		g.budgetOnce.Do(g.onBudget)
	}
}

func (g *ollamaGate) budgetNote(used int64) string {
	if g.maxTokens <= 0 {
		return ""
	}
	return fmt.Sprintf(" · %d of %d budget used", used, g.maxTokens)
}

func (g *ollamaGate) usage() map[string]any {
	g.mu.Lock()
	per := make(map[string]modelUse, len(g.perModel))
	for m, u := range g.perModel {
		per[m] = *u
	}
	g.mu.Unlock()
	u := map[string]any{"requests": g.requests.Load(), "tokens_in": g.tokensIn.Load(),
		"tokens_out": g.tokensOut.Load(), "models": per}
	if g.maxTokens > 0 {
		u["max_tokens"] = g.maxTokens
	}
	return u
}

// ---------------------------------------------------------------------------
// counting tokens in a reply as it streams past

// Every API Ollama speaks reports usage in the reply itself, under different
// names: eval_count / prompt_eval_count (native), completion_tokens /
// prompt_tokens (OpenAI), output_tokens / input_tokens (Anthropic, Responses).
// The quote must not follow a backslash: text the model wrote is inside a JSON
// string, where its quotes are escaped, so a model can't be talked into
// printing its own usage figures to dodge the budget.
var usageRe = regexp.MustCompile(`(?:^|[^\\])"(eval_count|prompt_eval_count|completion_tokens|prompt_tokens|output_tokens|input_tokens)":\s*(\d+)`)

type tokenMeter struct {
	body    io.ReadCloser
	done    func(in, out int64)
	carry   []byte // the end of the last read, so a figure split across two reads is still seen
	in, out int64
	chunks  int64 // streamed events, the fallback when a stream never states its usage
	once    sync.Once
}

func (m *tokenMeter) Read(p []byte) (int, error) {
	n, err := m.body.Read(p)
	if n > 0 {
		buf := append(m.carry, p[:n]...)
		for _, hit := range usageRe.FindAllSubmatch(buf, -1) {
			v, _ := strconv.ParseInt(string(hit[2]), 10, 64)
			switch string(hit[1]) {
			case "eval_count", "completion_tokens", "output_tokens":
				m.out = v // the last figure stated wins: streams restate it as it grows
			default:
				m.in = v
			}
		}
		m.chunks += int64(bytes.Count(p[:n], []byte("\ndata: ")) + bytes.Count(p[:n], []byte("}\n{")))
		m.carry = append(m.carry[:0], buf[max(0, len(buf)-64):]...)
	}
	if err != nil {
		m.finish()
	}
	return n, err
}

func (m *tokenMeter) Close() error {
	m.finish() // a reader who hangs up mid-answer still spent what was generated
	return m.body.Close()
}

func (m *tokenMeter) finish() {
	m.once.Do(func() {
		if m.out == 0 {
			m.out = m.chunks // a stream that never said: about one token per event
		}
		m.done(m.in, m.out)
	})
}

// ---------------------------------------------------------------------------
// what the owner sees, and the page a visitor gets

// announce prints the settings a client needs, ready to paste.
func (g *ollamaGate) announce(s *share) {
	if s.cfg.Quiet || s.cfg.JSON {
		return
	}
	base := s.baseURL
	key := "anything"
	if s.getPassword() != "" {
		key = "<the password>"
	}
	fmt.Fprintf(os.Stderr, "  🦙 chat in a browser   %s/\n", base)
	fmt.Fprintf(os.Stderr, "     Ollama clients      OLLAMA_HOST=%s\n", base)
	fmt.Fprintf(os.Stderr, "     OpenAI-style        base URL %s/v1 · API key %s\n", base, key)
	what := "questions only — model management is refused (--ollama-admin allows it)"
	if g.admin {
		what = "FULL access — visitors can pull and delete models"
	}
	if g.models != nil {
		what += " · models: " + strings.Join(g.modelList, ", ")
	}
	if g.maxTokens > 0 {
		what += fmt.Sprintf(" · stops after ~%d generated tokens", g.maxTokens)
	}
	fmt.Fprintf(os.Stderr, "     %s\n\n", what)
}

func (g *ollamaGate) chatPage(w http.ResponseWriter) {
	nonce := randToken(16)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; "+
		"script-src 'nonce-"+nonce+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	io.WriteString(w, strings.Replace(ollamaChatPage, "{{NONCE}}", nonce, 1))
}

// ollamaChatPage is the whole chat: one page, no external assets, no backticks
// (it lives in a Go raw string). It talks to this share's own api/ paths, and
// puts the model's words on the page as text, never as HTML.
const ollamaChatPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Chat</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#14161a;--mut:#667085;--line:#e4e7ec;--acc:#4f46e5;--me:#eef2ff;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#0d0f14;--card:#161a22;--fg:#e8eaf0;--mut:#8b93a7;--line:#262c38;--acc:#818cf8;--me:#1e2140}}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;flex-direction:column}
header{display:flex;gap:10px;align-items:center;padding:10px 16px;border-bottom:1px solid var(--line);background:var(--card)}
header b{font-size:15px}select,button,textarea{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:9px}
select{padding:6px 8px;max-width:55vw}#use{margin-left:auto;color:var(--mut);font-size:12.5px;text-align:right}
#log{flex:1;overflow:auto;padding:18px 16px;display:flex;flex-direction:column;gap:12px;max-width:820px;width:100%;margin:0 auto}
.msg{padding:10px 14px;border-radius:14px;white-space:pre-wrap;overflow-wrap:anywhere;max-width:92%}
.user{background:var(--me);align-self:flex-end}.assistant{background:var(--card);border:1px solid var(--line);align-self:flex-start}
.err{color:#d92d20;border-color:#d92d2055}.empty{color:var(--mut);margin:auto;text-align:center}
form{display:flex;gap:8px;padding:12px 16px calc(12px + env(safe-area-inset-bottom));border-top:1px solid var(--line);background:var(--card)}
form>div{display:flex;gap:8px;max-width:820px;width:100%;margin:0 auto}
textarea{flex:1;resize:none;padding:9px 12px;min-height:42px;max-height:40vh}
button{padding:0 18px;cursor:pointer;background:var(--acc);border-color:var(--acc);color:#fff;font-weight:600}
button:disabled{opacity:.5;cursor:default}
</style></head><body>
<header><b>🦙 Chat</b><select id="model" aria-label="Model"></select><span id="use"></span></header>
<div id="log"><div class="empty" id="empty">Ask anything. The answer comes from a model running on the computer that shared this link.</div></div>
<form id="f"><div><textarea id="q" rows="1" placeholder="Message…" autofocus></textarea><button id="go">Send</button></div></form>
<script nonce="{{NONCE}}">
"use strict";
// The page may be opened with or without its trailing slash; resolve api/ paths either way.
const base = location.pathname.endsWith("/") ? "" : location.pathname.split("/").pop() + "/";
const $ = id => document.getElementById(id);
const history = [];
let busy = null;

function bubble(role, text) {
  const d = document.createElement("div");
  d.className = "msg " + role; d.textContent = text;
  $("empty") && $("empty").remove();
  $("log").append(d); $("log").scrollTop = $("log").scrollHeight;
  return d;
}
async function usage() {
  try {
    const u = await (await fetch(base + "__usage")).json();
    $("use").textContent = u.max_tokens ? u.tokens_out + " of " + u.max_tokens + " tokens used" : (u.tokens_out ? u.tokens_out + " tokens" : "");
  } catch (e) {}
}
async function models() {
  try {
    const r = await fetch(base + "api/tags");
    const list = ((await r.json()).models || []).map(m => m.name).sort();
    if (!list.length) { bubble("assistant err", "No models are available on this share."); return; }
    for (const n of list) { const o = document.createElement("option"); o.textContent = n; $("model").append(o); }
  } catch (e) { bubble("assistant err", "Can't reach the model server: " + e.message); }
}
async function send(text) {
  history.push({role: "user", content: text}); bubble("user", text);
  const out = bubble("assistant", "…"); let answer = "";
  busy = new AbortController(); $("go").textContent = "Stop";
  try {
    const r = await fetch(base + "api/chat", {method: "POST", signal: busy.signal,
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({model: $("model").value, messages: history, stream: true})});
    if (!r.ok) { let m = "HTTP " + r.status; try { m = (await r.json()).error || m; } catch (e) {} throw new Error(m); }
    const reader = r.body.getReader(), dec = new TextDecoder(); let buf = "";
    for (;;) {
      const {done, value} = await reader.read(); if (done) break;
      buf += dec.decode(value, {stream: true});
      let nl; while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim(); buf = buf.slice(nl + 1); if (!line) continue;
        const j = JSON.parse(line);
        if (j.error) throw new Error(j.error);
        if (j.message && j.message.content) { answer += j.message.content; out.textContent = answer; $("log").scrollTop = $("log").scrollHeight; }
      }
    }
    history.push({role: "assistant", content: answer});
  } catch (e) {
    if (e.name === "AbortError") { history.push({role: "assistant", content: answer}); if (!answer) out.textContent = "(stopped)"; }
    else { out.className = "msg assistant err"; out.textContent = (answer ? answer + "\n\n" : "") + "⚠ " + e.message; history.pop(); }
  }
  busy = null; $("go").textContent = "Send"; usage();
}
$("f").addEventListener("submit", e => {
  e.preventDefault();
  if (busy) { busy.abort(); return; }
  const text = $("q").value.trim(); if (!text || !$("model").value) return;
  $("q").value = ""; $("q").style.height = ""; send(text);
});
$("q").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("f").requestSubmit(); } });
$("q").addEventListener("input", e => { e.target.style.height = ""; e.target.style.height = e.target.scrollHeight + "px"; });
models(); usage();
</script></body></html>`
