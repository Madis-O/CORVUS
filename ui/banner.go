//banner.go  CORVUS banner
// The two lines on top and the line that shows its still busy. Goes to stderr so piping stdout stays clean.

package ui

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// false = nobody watching stderr, nothing printed
func Banner(version string, parts ...string) bool {
	if !isTerm(os.Stderr) {
		return false
	}
	fmt.Fprintf(os.Stderr, "\n%s %s %s\n%s %s\n", Dim("╭─"), Accent("CORVUS"), Muted(version), Dim("╰─"), Muted(strings.Join(parts, " · ")))
	return true
}

// same line without the box, for when the banner is already up
func Status(parts ...string) bool {
	if !isTerm(os.Stderr) {
		return false
	}
	fmt.Fprintln(os.Stderr, Muted("   "+strings.Join(parts, " · ")))
	return true
}

var (
	busy    bool
	busyAt  time.Time
	busyMsg string
)

// CORVUS ][ reading ... overwrites itself, a few times a second is plenty
func Busy(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if msg == busyMsg && time.Since(busyAt) < 200*time.Millisecond {
		return
	}
	busyAt = time.Now()
	busyMsg = msg
	if !ansi(os.Stderr) {
		return
	}
	busy = true
	fmt.Fprintf(os.Stderr, "\r\033[KCORVUS ][ %s", msg)
}

// so an error doesnt land behind the busy line
func LogPrefix() string {
	if ansi(os.Stderr) {
		return "\r\033[K"
	}
	return ""
}

// call before printing anything else
func ClearBusy() {
	if busy {
		fmt.Fprint(os.Stderr, "\r\033[K")
		busy = false
		busyMsg = ""
	}
}
