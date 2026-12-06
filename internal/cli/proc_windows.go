//go:build windows

package cli

import (
	"os"
	"os/exec"
	"syscall"
)

const (
	winCreateNewProcessGroup = 0x00000200
	winStillActive           = 259
)

// configureDetachedProcess εκκινεί τον background watcher σε ανεξάρτητο process group στα Windows.
func configureDetachedProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: winCreateNewProcessGroup,
	}
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	handle, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(handle)

	var exitCode uint32
	if err := syscall.GetExitCodeProcess(handle, &exitCode); err != nil {
		return false
	}
	return exitCode == winStillActive
}

func stopProcess(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

func isDBWorldOrGroupAccessible(_ os.FileInfo) bool {
	return false
}
