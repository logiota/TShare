//go:build unix && !linux && !norns

package main

import "syscall"

const soReusePort = syscall.SO_REUSEPORT
