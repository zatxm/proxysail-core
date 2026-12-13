package native

import (
	"os/exec"
	"syscall"
)

// netsh and PowerShell are console applications even when the broker is a GUI
// executable. Do not allocate a console for them, including during rollback.
func prepareTUNCommand(cmd *exec.Cmd) {
	const createNoWindow = 0x08000000 // CREATE_NO_WINDOW
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
