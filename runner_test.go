//go:build unix

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSplitRunArgsTrailingFlags(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantFlags []string
		wantCmd   []string
	}{
		{
			name:      "flags trailing after --",
			args:      []string{"--", "node", "server.js", "--name", "SyqRFBny8dRndtV5", "--persist", "-b", "--tmux"},
			wantFlags: []string{"--name", "SyqRFBny8dRndtV5", "--persist", "-b", "--tmux"},
			wantCmd:   []string{"node", "server.js"},
		},
		{
			name:      "flags before --",
			args:      []string{"--name", "demo", "--tmux", "--", "npm", "start"},
			wantFlags: []string{"--name", "demo", "--tmux"},
			wantCmd:   []string{"npm", "start"},
		},
		{
			name:      "trailing name alone is too ambiguous to lift",
			args:      []string{"--port", "3000", "node", "app.js", "--name", "demo"},
			wantFlags: []string{"--port", "3000"},
			wantCmd:   []string{"node", "app.js", "--name", "demo"},
		},
		{
			name:      "mixed before and trailing",
			args:      []string{"--name", "demo", "--", "node", "app.js", "-b"},
			wantFlags: []string{"--name", "demo", "-b"},
			wantCmd:   []string{"node", "app.js"},
		},
		{
			name:      "plain command untouched",
			args:      []string{"--", "python3", "-m", "http.server", "8000"},
			wantFlags: []string{},
			wantCmd:   []string{"python3", "-m", "http.server", "8000"},
		},
		{
			name:      "app's own trailing value flag left alone",
			args:      []string{"--", "node", "server.js", "-p", "3000"},
			wantFlags: []string{},
			wantCmd:   []string{"node", "server.js", "-p", "3000"},
		},
		{
			name:      "value of lifted flag survives",
			args:      []string{"--", "node", "server.js", "--name", "demo", "--tmux"},
			wantFlags: []string{"--name", "demo", "--tmux"},
			wantCmd:   []string{"node", "server.js"},
		},
		{
			name:      "app flags before a tshare trailing flag",
			args:      []string{"--", "node", "server.js", "--verbose", "-b"},
			wantFlags: []string{"-b"},
			wantCmd:   []string{"node", "server.js", "--verbose"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			flags, cmd := splitRunArgs(c.args)
			if !reflect.DeepEqual(flags, c.wantFlags) {
				t.Errorf("flags = %v, want %v", flags, c.wantFlags)
			}
			if !reflect.DeepEqual(cmd, c.wantCmd) {
				t.Errorf("cmd = %v, want %v", cmd, c.wantCmd)
			}
		})
	}
}

// `tshare host` runs what it detects, so the .js check must separate a server
// we should RUN from a browser asset we must only SERVE — and a server should
// win over a sibling index.html, since it can serve that page itself.
func TestDetectStackJS(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		wantKind string
	}{
		{"browser js with .listen( beside index.html", map[string]string{
			"app.js":     `socket.listen("msg", () => {});`,
			"index.html": `<h1>x</h1>`,
		}, "static"},
		{"plain browser js beside index.html", map[string]string{
			"app.js":     `document.querySelector("a");`,
			"index.html": `<h1>x</h1>`,
		}, "static"},
		{"node server, no index.html", map[string]string{
			"server.js": `const http=require("node:http");http.createServer(()=>{}).listen(3000);`,
		}, "node (server.js)"},
		{"express server wins over index.html", map[string]string{
			"server.js":  `const e=require("express");e().listen(3000);`,
			"index.html": `<h1>x</h1>`,
		}, "node (server.js)"},
		{"Bun.serve", map[string]string{
			"app.js": `Bun.serve({fetch(){}});`,
		}, "node (app.js)"},
		{"conventional entry preferred over other servers", map[string]string{
			"zebra.js":  `const http=require("http");http.createServer(()=>{}).listen(1);`,
			"server.js": `const http=require("http");http.createServer(()=>{}).listen(2);`,
		}, "node (server.js)"},
		{"package.json still wins", map[string]string{
			"package.json": `{"scripts":{"start":"node x.js"}}`,
			"server.js":    `require("http").createServer(()=>{}).listen(1);`,
		}, "node (npm start)"},
		{"nothing runnable", map[string]string{"readme.md": "hi"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for n, body := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, n), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, kind := detectStack(dir); kind != tc.wantKind {
				t.Errorf("detectStack = %q, want %q", kind, tc.wantKind)
			}
		})
	}
}

func TestEnvValue(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(file, []byte("# KEY=no\nMY_KEY=other\nPLAIN=abc\nNOTED=abc # a note\nQUOTED='a # b' # c\nDOUBLE=\"x y\"\nEMPTY=\n  SPACED= abc \nOPEN='abc\n"), 0o600)
	for name, want := range map[string]string{"KEY": "", "PLAIN": "abc", "NOTED": "abc", "QUOTED": "a # b", "DOUBLE": "x y",
		"EMPTY": "", "SPACED": "abc", "OPEN": "'abc", "MISSING": ""} {
		if got := envValue(file, name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if got := envValue(file+".gone", "PLAIN"); got != "" {
		t.Errorf("no file: %q", got)
	}
}

func TestOwnRoomKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	key := ownRoomKey()
	if len(key) < 40 || ownRoomKey() != key {
		t.Errorf("made once and kept: %q, then %q", key, ownRoomKey())
	}
	t.Setenv("HOME", t.TempDir())
	if ownRoomKey() == key {
		t.Error("another home has a key of its own")
	}
}
