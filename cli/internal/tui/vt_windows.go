//go:build windows

package tui

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	enableVirtualTerminalProcessing = 0x0004
	utf8CodePage                    = 65001
)

var (
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode  = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode  = kernel32.NewProc("SetConsoleMode")
	procSetConsoleCP    = kernel32.NewProc("SetConsoleCP")
	procSetConsoleOutCP = kernel32.NewProc("SetConsoleOutputCP")
)

// enableVirtualTerminal enables ANSI escape processing and UTF-8 I/O on Windows consoles (including cmd.exe).
func enableVirtualTerminal() {
	_, _, _ = procSetConsoleCP.Call(uintptr(utf8CodePage))
	_, _, _ = procSetConsoleOutCP.Call(uintptr(utf8CodePage))
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		enableVTOnHandle(syscall.Handle(f.Fd()))
	}
}

func enableVTOnHandle(h syscall.Handle) {
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return
	}
	if mode&enableVirtualTerminalProcessing == 0 {
		mode |= enableVirtualTerminalProcessing
		_, _, _ = procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	}
}
