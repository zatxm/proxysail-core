//go:build !windows

package native

import "os/exec"

func prepareTUNCommand(*exec.Cmd) {}
