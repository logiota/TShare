//go:build darwin

package main

import (
	"encoding/binary"
	"syscall"
	"time"
)

// When this machine started, asked of the kernel directly. Without this file
// tshare runs sysctl(8) to find out, once in every command that checks which
// shares are alive: `tshare ls`, `rm`, `set` and `info` each spent about half
// their time starting that process.
func init() {
	bootTimeOf = func() (time.Time, bool) {
		// kern.boottime is a struct timeval: the seconds come first, as 8 bytes
		raw, err := syscall.Sysctl("kern.boottime")
		if err != nil || len(raw) < 8 {
			return time.Time{}, false
		}
		sec := int64(binary.LittleEndian.Uint64([]byte(raw[:8])))
		t := time.Unix(sec, 0)
		if sec <= 0 || t.After(time.Now()) { // not a time this machine can have started at
			return time.Time{}, false
		}
		return t, true
	}
}
