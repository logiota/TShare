//go:build linux && !norns

package main

import (
	"runtime"
	"strings"
)

// The syscall package froze before SO_REUSEPORT reached its Linux tables for
// most architectures. Linux numbers it 15, except on MIPS.
var soReusePort = func() int {
	if strings.HasPrefix(runtime.GOARCH, "mips") {
		return 0x200
	}
	return 15
}()
