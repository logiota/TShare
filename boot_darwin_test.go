//go:build darwin

package main

import (
	"os/exec"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// The kernel, asked directly, says what sysctl(8) prints: the two ways tshare
// learns when the machine started must agree, or a share started before the
// one's answer and after the other's would be alive in one build and dead in
// the next.
func TestBootTimeIsWhatSysctlPrints(t *testing.T) {
	got, ok := bootTimeOf()
	if !ok {
		t.Fatal("the kernel didn't say when the machine started")
	}
	out, err := exec.Command("sysctl", "-n", "kern.boottime").Output()
	if err != nil {
		t.Skipf("no sysctl to compare with: %v", err)
	}
	m := regexp.MustCompile(`sec\s*=\s*(\d+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("sysctl printed %q", out)
	}
	sec, _ := strconv.ParseInt(string(m[1]), 10, 64)
	if got.Unix() != sec {
		t.Errorf("the kernel says %d, sysctl prints %d", got.Unix(), sec)
	}
	if got.After(time.Now()) || time.Since(got) > 5*365*24*time.Hour {
		t.Errorf("an unlikely time to have started at: %v", got)
	}
	if bootTime() != got {
		t.Errorf("bootTime() = %v, want what the kernel says, %v", bootTime(), got)
	}
}
