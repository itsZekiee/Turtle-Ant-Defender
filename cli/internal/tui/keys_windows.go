//go:build windows

package tui

import (
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

const (
	winEnableProcessedInput = 0x0001
	winEnableLineInput      = 0x0002
	winEnableEchoInput      = 0x0004
	winEnableVTInput        = 0x0200

	winKeyEvent = 0x0001

	vkReturn = 0x0D
	vkEscape = 0x1B
	vkUp     = 0x26
	vkDown   = 0x28
)

var (
	procReadConsoleInputW = kernel32.NewProc("ReadConsoleInputW")
)

// winInputRecord mirrors the 20-byte Win32 INPUT_RECORD layout for KEY_EVENT_RECORD.
type winInputRecord struct {
	EventType       uint16
	_               uint16
	KeyDown         int32
	RepeatCount     uint16
	VirtualKeyCode  uint16
	VirtualScanCode uint16
	UnicodeChar     uint16
	ControlKeyState uint32
}

type windowsKeyReader struct {
	handle   syscall.Handle
	origMode uint32
}

func openRawKeyReader(in io.Reader) (KeyReader, func(), bool) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, nil, false
	}
	h := syscall.Handle(f.Fd())
	var origMode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&origMode)))
	if r1 == 0 {
		return nil, nil, false
	}

	rawMode := origMode &^ (winEnableProcessedInput | winEnableLineInput | winEnableEchoInput | winEnableVTInput)
	if r2, _, _ := procSetConsoleMode.Call(uintptr(h), uintptr(rawMode)); r2 == 0 {
		return nil, nil, false
	}

	kr := &windowsKeyReader{handle: h, origMode: origMode}
	cleanup := func() {
		_, _, _ = procSetConsoleMode.Call(uintptr(h), uintptr(origMode))
	}
	return kr, cleanup, true
}

func (w *windowsKeyReader) ReadKey() (KeyEvent, error) {
	var rec winInputRecord
	var read uint32

	for {
		r1, _, err := procReadConsoleInputW.Call(
			uintptr(w.handle),
			uintptr(unsafe.Pointer(&rec)),
			1,
			uintptr(unsafe.Pointer(&read)),
		)
		if r1 == 0 {
			return KeyEvent{}, fmt.Errorf("ReadConsoleInputW failed: %w", err)
		}
		if read == 0 || rec.EventType != winKeyEvent || rec.KeyDown == 0 {
			continue
		}

		// Ctrl+C
		if rec.UnicodeChar == 0x03 {
			return KeyEvent{Key: KeyCancel}, nil
		}

		switch rec.VirtualKeyCode {
		case vkUp:
			return KeyEvent{Key: KeyUp}, nil
		case vkDown:
			return KeyEvent{Key: KeyDown}, nil
		case vkReturn:
			return KeyEvent{Key: KeyEnter}, nil
		case vkEscape:
			return KeyEvent{Key: KeyEsc}, nil
		}

		switch rec.UnicodeChar {
		case '\r', '\n':
			return KeyEvent{Key: KeyEnter}, nil
		case 'k', 'K':
			return KeyEvent{Key: KeyUp}, nil
		case 'j', 'J':
			return KeyEvent{Key: KeyDown}, nil
		case 'q', 'Q':
			return KeyEvent{Key: KeyEsc}, nil
		default:
			if rec.UnicodeChar >= '1' && rec.UnicodeChar <= '9' {
				return KeyEvent{Key: KeyDigit, Digit: int(rec.UnicodeChar - '0')}, nil
			}
		}
	}
}
