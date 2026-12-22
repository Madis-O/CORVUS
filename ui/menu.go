//menu.go  CORVUS arrow key menu
// Pick from a list or type an answer. Esc goes back, ctrl+c quits, same feel as CVEngine.

package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ptr  = "❯"
	hint = "↑/↓ move · enter select · esc back · ctrl-c quit"
)

type Item struct {
	Label, Desc, Value string
}

// a person at a real terminal, not systemd or a pipe
func Interactive() bool { return isTerm(os.Stdin) && isTerm(os.Stdout) && ansi(os.Stdout) }

// false = esc
func Select(title string, items []Item) (string, bool) {
	defer rawOrDie()()
	cols, rows := size(os.Stdout)
	return pick(os.Stdin, os.Stdout, title, items, cols, rows)
}

func Ask(title string) (string, bool) {
	defer rawOrDie()()
	cols, _ := size(os.Stdout)
	return ask(os.Stdin, os.Stdout, title, cols)
}

func rawOrDie() func() {
	restore, err := raw(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "corvus: cant read keys: %v\n", err)
		os.Exit(1)
	}
	quit = func() {
		restore()
		fmt.Println()
		os.Exit(130)
	}
	return restore
}

var quit = func() {}

func pick(in io.Reader, out io.Writer, title string, items []Item, cols, rows int) (string, bool) {
	// a long list scrolls, otherwise the top is gone and we cant redraw it
	show := min(len(items), max(rows-2, 1))
	at, top := 0, 0
	draw := func() {
		top = min(max(top, at-show+1), at)
		// 7l = cut long lines instead of wrapping, wrapped ones leave ghost menus behind
		fmt.Fprintf(out, "\033[?7l\r\033[J  %s %s\n", Bold(title), Muted(clip(hint, cols-len(title)-4)))
		for i := top; i < top+show; i++ {
			it := items[i]
			mark, label := " ", Text(fmt.Sprintf("%-19s", it.Label))
			if i == at {
				mark = Accent(ptr)
			}
			if it.Value == "" {
				label = Muted(it.Label) // exit and back
			}
			fmt.Fprintf(out, " %s %s%s\n", mark, label, Muted(clip(it.Desc, cols-23)))
		}
		fmt.Fprint(out, "\033[?7h")
	}
	up := func() { fmt.Fprintf(out, "\033[%dA", show+1) }
	// wipe it when done, otherwise going back and forth piles up
	wipe := func() {
		up()
		fmt.Fprint(out, "\r\033[J")
	}

	draw()
	buf := make([]byte, 64)
	for {
		n, err := in.Read(buf)
		if err != nil {
			return "", false
		}
		switch key := string(buf[:n]); key {
		case "\x03":
			quit()
			return "", false
		case "\x1b":
			wipe()
			return "", false
		case "\r", "\n":
			wipe()
			return items[at].Value, true
		case "\x1b[A", "\x1bOA", "k":
			at = (at + len(items) - 1) % len(items)
		case "\x1b[B", "\x1bOB", "j":
			at = (at + 1) % len(items)
		default:
			continue
		}
		up()
		draw()
	}
}

func clip(s string, n int) string {
	r := []rune(s)
	return string(r[:min(len(r), max(n, 0))])
}

func ask(in io.Reader, out io.Writer, title string, cols int) (string, bool) {
	var line []rune
	var part []byte
	under := 0 // a long path wraps, so remember how many rows to go back up
	wipe := func() {
		if under > 0 {
			fmt.Fprintf(out, "\033[%dA", under)
		}
		fmt.Fprint(out, "\r\033[J")
	}
	draw := func() {
		wipe()
		fmt.Fprintf(out, "  %s %s", Bold(title), string(line))
		under = (utf8.RuneCountInString(title) + len(line) + 2) / cols
	}

	draw()
	buf := make([]byte, 256)
	for {
		n, err := in.Read(buf)
		if err != nil {
			return "", false
		}
		if buf[0] == 0x1b {
			if n == 1 {
				wipe()
				return "", false
			}
			continue // arrows and stuff
		}
		part = append(part, buf[:n]...)
		for len(part) > 0 && utf8.FullRune(part) {
			r, size := utf8.DecodeRune(part)
			part = part[size:]
			switch {
			case r == 3:
				quit()
				return "", false
			case r == '\r' || r == '\n':
				wipe()
				return strings.TrimSpace(string(line)), len(line) > 0
			case r == 127 || r == 8:
				line = line[:max(len(line)-1, 0)]
			case unicode.IsPrint(r):
				line = append(line, r)
			}
		}
		draw()
	}
}
