//go:build !windows

package tui

import (
	"io"
	"os"
	"os/exec"
	"strings"
)

type unixKeyReader struct {
	f *os.File
}

func openRawKeyReader(in io.Reader) (KeyReader, func(), bool) {
	f, ok := in.(*os.File)
	if !ok {
		return nil, nil, false
	}
	info, err := f.Stat()
	if err != nil || (info.Mode()&os.ModeCharDevice) == 0 {
		return nil, nil, false
	}

	saveCmd := exec.Command("stty", "-g")
	saveCmd.Stdin = f
	origStateBytes, err := saveCmd.Output()
	if err != nil {
		return nil, nil, false
	}
	origState := strings.TrimSpace(string(origStateBytes))

	rawCmd := exec.Command("stty", "-icanon", "-echo", "min", "1", "time", "0")
	rawCmd.Stdin = f
	if err := rawCmd.Run(); err != nil {
		return nil, nil, false
	}

	cleanup := func() {
		restore := exec.Command("stty", origState)
		restore.Stdin = f
		_ = restore.Run()
	}
	return &unixKeyReader{f: f}, cleanup, true
}

func (u *unixKeyReader) ReadKey() (KeyEvent, error) {
	var buf [3]byte
	for {
		n, err := u.f.Read(buf[:1])
		if err != nil {
			return KeyEvent{}, err
		}
		if n == 0 {
			continue
		}
		b := buf[0]
		switch b {
		case 0x03:
			return KeyEvent{Key: KeyCancel}, nil
		case '\r', '\n':
			return KeyEvent{Key: KeyEnter}, nil
		case 'k', 'K':
			return KeyEvent{Key: KeyUp}, nil
		case 'j', 'J':
			return KeyEvent{Key: KeyDown}, nil
		case 'q', 'Q':
			return KeyEvent{Key: KeyEsc}, nil
		case 0x1b:
			// Read potential CSI / SS3 arrow sequence (\x1b[A, \x1b[B, \x1bOA, \x1bOB).
			n2, err2 := u.f.Read(buf[1:3])
			if err2 == nil && n2 == 2 && (buf[1] == '[' || buf[1] == 'O') {
				if buf[2] == 'A' {
					return KeyEvent{Key: KeyUp}, nil
				}
				if buf[2] == 'B' {
					return KeyEvent{Key: KeyDown}, nil
				}
			}
			return KeyEvent{Key: KeyEsc}, nil
		default:
			if b >= '1' && b <= '9' {
				return KeyEvent{Key: KeyDigit, Digit: int(b - '0')}, nil
			}
		}
	}
}
