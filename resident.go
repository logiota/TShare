//go:build unix

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// residents: what tshare keeps running besides the shares
//
// An optional module may need a process of its own in the background: the one
// that talks to peers (peer.go), the one that keeps iPhone apps signed
// (iphone.go). They all live the same way. The module's own commands start it,
// `tshare resume` does at login (so the one login agent is enough for all of
// them), a lock sees to it that there is only one, and it ends by itself when
// nothing is left to do.

type resident struct {
	Name   string                        // its command: `tshare <Name> run` is the process
	Wanted func() bool                   // there is something for it to do
	Check  func() (ok bool, line string) // a line for tshare doctor, "" for nothing to say
}

var residents []*resident

// path is in its own folder, ~/.tshare/<Name>.
func (rs *resident) path(parts ...string) string {
	return filepath.Join(append([]string{filepath.Dir(stateDir()), rs.Name}, parts...)...)
}

// start sees to it that the process runs, if there is anything for it to do.
func (rs *resident) start() {
	if !rs.Wanted() || rs.running() {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir := filepath.Join(filepath.Dir(stateDir()), "logs")
	os.MkdirAll(dir, 0o700)
	file := filepath.Join(dir, rs.Name+".log")
	if fi, err := os.Stat(file); err == nil && fi.Size() > 1<<20 {
		os.Rename(file, file+".old")
	}
	out, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer out.Close()
	cmd := exec.Command(exe, rs.Name, "run")
	cmd.Dir, cmd.Stdout, cmd.Stderr = rs.path(), out, out
	cmd.Env = withoutEnv(withoutEnv(os.Environ(), daemonEnv), "TSHARE_PASSWORD") // whoever starts it: it is nobody's child
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// running reports whether the process is there.
func (rs *resident) running() bool {
	f := rs.lock()
	if f != nil {
		f.Close()
	}
	return f == nil
}

// lock is held by the one process; nil while another has it.
func (rs *resident) lock() *os.File {
	os.MkdirAll(rs.path(), 0o700)
	f, err := os.OpenFile(rs.path("lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil
	}
	return f
}

// begin is what the process does first: nil when there is one already, or else
// the lock, with its pid in it.
func (rs *resident) begin() *os.File {
	f := rs.lock()
	if f == nil {
		return nil
	}
	f.Truncate(0)
	f.WriteAt([]byte(strconv.Itoa(os.Getpid())), 0)
	log.SetFlags(log.LstdFlags)
	log.Printf("%s: started, pid %d", rs.Name, os.Getpid())
	return f
}

// follow goes on as the new tshare when it was updated since me was read.
func (rs *resident) follow(me string) {
	now := programMark()
	if now == me || now == "" {
		return
	}
	if time.Sleep(time.Second); programMark() != now { // still being written
		return
	}
	if exe, err := os.Executable(); err == nil {
		log.Printf("%s: tshare was updated, starting the new one", rs.Name)
		syscall.Exec(exe, os.Args, os.Environ())
	}
}

func programMark() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	fi, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	return fmt.Sprint(fi.Size(), fi.ModTime().UnixNano())
}

// atLogin: after a restart something has to start this again.
func (rs *resident) atLogin() {
	switch {
	case loginAgent != nil && loginAgent.Installed():
	case runtime.GOOS != "darwin" || loginAgent == nil:
		fmt.Println("  ⚠ to go on after a restart, run `tshare resume` at login (systemd --user, .profile, …)")
	default:
		if err := loginAgent.Install(); err != nil {
			fmt.Printf("  ⚠ to go on after a restart it needs the login agent, and installing that failed: %v\n", err)
			return
		}
		fmt.Println("  ✓ installed the login agent, so this goes on after a restart (undo: tshare agent uninstall)")
	}
}
