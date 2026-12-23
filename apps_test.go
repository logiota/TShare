//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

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
