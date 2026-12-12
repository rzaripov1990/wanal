//go:build windows

package tray

import (
	"os/exec"
	"syscall"
)

// hideWindow не даёт дочернему процессу мигнуть консольным окном.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
