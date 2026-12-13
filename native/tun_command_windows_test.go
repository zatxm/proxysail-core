package native

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestTUNCommandWithoutConsole(t *testing.T) {
	// Use the console-subsystem test executable as a stand-in for netsh.
	if os.Getenv("PROXYSAIL_TEST_TUN_CONSOLE_CHILD") == "1" {
		window, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetConsoleWindow").Call()
		if window != 0 {
			t.Fatal("TUN child has a console window")
		}
		input, err := io.ReadAll(os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("read=%s\n", input)
		return
	}
	t.Setenv("PROXYSAIL_TEST_TUN_CONSOLE_CHILD", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, err := tunCommand(exe, "check", "-test.run=^TestTUNCommandWithoutConsole$")
	if err != nil || !strings.Contains(output, "read=check") {
		t.Fatalf("hidden TUN command: %q, %v", output, err)
	}
}
