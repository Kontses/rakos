//go:build !windows

package cli

import (
	"os"
	"os/exec"
	"syscall"
)

// configureDetachedProcess αποσυνδέει τον daemon watcher σε νέο session (setsid)
// ώστε να μην τερματίζεται όταν κλείνει το αρχικό τερματικό (SIGHUP).
func configureDetachedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func stopProcess(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGTERM)
}

func isDBWorldOrGroupAccessible(info os.FileInfo) bool {
	return info.Mode().Perm()&0o077 != 0
}
