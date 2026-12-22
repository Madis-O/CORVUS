//term_windows.go  CORVUS terminal on windows
// Same as the linux one but for the windows console.

package ui

import (
	"os"

	"golang.org/x/sys/windows"
)

func isTerm(f *os.File) bool {
	var m uint32
	return windows.GetConsoleMode(windows.Handle(f.Fd()), &m) == nil
}

// colors are opt in on windows ofc
func ansi(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var m uint32
	if windows.GetConsoleMode(h, &m) != nil {
		return false
	}
	return windows.SetConsoleMode(h, m|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}

func size(f *os.File) (cols, rows int) {
	var i windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(f.Fd()), &i) != nil {
		return 80, 24
	}
	return int(i.Window.Right-i.Window.Left) + 1, int(i.Window.Bottom-i.Window.Top) + 1
}

func raw(f *os.File) (func(), error) {
	h := windows.Handle(f.Fd())
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		return nil, err
	}
	m := old &^ (windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT)
	if err := windows.SetConsoleMode(h, m|windows.ENABLE_VIRTUAL_TERMINAL_INPUT); err != nil {
		return nil, err
	}
	return func() { windows.SetConsoleMode(h, old) }, nil
}
