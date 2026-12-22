//theme.go  CORVUS colors
// Crow purple. Orange and red are only for the attack, green only for the fix. Off when piped or NO_COLOR is set, the tag always stays in text.

package ui

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"
)

type rgb [3]uint8

type theme struct {
	text, accent, muted, dim rgb
	maybe, crown, fix        rgb
}

var themes = map[string]*theme{
	"dark": {
		text: rgb{214, 216, 222}, accent: rgb{165, 148, 249}, muted: rgb{139, 144, 154}, dim: rgb{95, 88, 130},
		maybe: rgb{245, 140, 50}, crown: rgb{255, 95, 95}, fix: rgb{60, 200, 105},
	},
	"light": {
		text: rgb{38, 41, 48}, accent: rgb{88, 60, 170}, muted: rgb{85, 90, 102}, dim: rgb{130, 120, 165},
		maybe: rgb{175, 80, 0}, crown: rgb{190, 0, 0}, fix: rgb{20, 120, 55},
	},
	"mono": nil,
}

// nil = no color
var active *theme

func SetTheme(name string) error {
	t, ok := themes[name]
	if !ok {
		return fmt.Errorf("unknown theme %q, want dark, light or mono", name)
	}
	active = nil
	if os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && ansi(os.Stdout) {
		active = t
	}
	return nil
}

func paint(s string, pick func(*theme) rgb, bold bool) string {
	if active == nil {
		return s
	}
	b := ""
	if bold {
		b = "1;"
	}
	c := pick(active)
	return fmt.Sprintf("\033[%s38;2;%d;%d;%dm%s\033[0m", b, c[0], c[1], c[2], s)
}

func Text(s string) string   { return paint(s, func(t *theme) rgb { return t.text }, false) }
func Accent(s string) string { return paint(s, func(t *theme) rgb { return t.accent }, true) }
func Muted(s string) string  { return paint(s, func(t *theme) rgb { return t.muted }, false) }
func Maybe(s string) string  { return paint(s, func(t *theme) rgb { return t.maybe }, true) }
func Crown(s string) string  { return paint(s, func(t *theme) rgb { return t.crown }, true) }
func Fix(s string) string    { return paint(s, func(t *theme) rgb { return t.fix }, true) }

// borders only, too dark to read text in
func Dim(s string) string { return paint(s, func(t *theme) rgb { return t.dim }, false) }

func Bold(s string) string {
	if active == nil {
		return s
	}
	return "\033[1m" + s + "\033[0m"
}

// names come out of someones yaml, dont let one mess with the terminal or fake a line
func Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRune(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}
