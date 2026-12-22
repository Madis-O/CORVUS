//ui_test.go  CORVUS ui tests
// Fakes the key presses, one read per key like a real terminal does. Colors have to be readable too.

package ui

import (
	"io"
	"math"
	"testing"
)

type keys struct{ list []string }

func (k *keys) Read(p []byte) (int, error) {
	if len(k.list) == 0 {
		return 0, io.EOF
	}
	n := copy(p, k.list[0])
	k.list = k.list[1:]
	return n, nil
}

func TestPick(t *testing.T) {
	items := []Item{{Label: "a", Value: "a"}, {Label: "b", Value: "b"}, {Label: "c", Value: "c"}}
	for _, c := range []struct {
		keys []string
		want string
		ok   bool
	}{
		{[]string{"\r"}, "a", true},
		{[]string{"\x1b[B", "\r"}, "b", true},
		{[]string{"\x1b[A", "\r"}, "c", true}, // wraps
		{[]string{"\x1b[B", "\x1b"}, "", false},
		{nil, "", false},
	} {
		got, ok := pick(&keys{c.keys}, io.Discard, "t", items, 80, 24)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: got %q %v, want %q %v", c.keys, got, ok, c.want, c.ok)
		}
	}
}

func TestAsk(t *testing.T) {
	for _, c := range []struct {
		keys []string
		want string
		ok   bool
	}{
		{[]string{"C:/some dir/infra", "\r"}, "C:/some dir/infra", true}, // pasted
		{[]string{"a", "x", "\x7f", "\x1b[D", "b", "\r"}, "ab", true},
		{[]string{"a", "\x1b"}, "", false},
		{[]string{"\r"}, "", false},
	} {
		got, ok := ask(&keys{c.keys}, io.Discard, "t", 80)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: got %q %v, want %q %v", c.keys, got, ok, c.want, c.ok)
		}
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"pod/web/shop": "pod/web/shop",
		"a\x1b[2Jb":    `a\x1b[2Jb`,
		"a\nb\r":       `a\nb\r`,
		"a\u202eb":     `a\u202eb`, // flips the text direction
	} {
		if got := Clean(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func light(c rgb) float64 {
	f := func(v uint8) float64 {
		x := float64(v) / 255
		if x <= 0.04045 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*f(c[0]) + 0.7152*f(c[1]) + 0.0722*f(c[2])
}

// 4.5:1 or its useless on a bad monitor
func TestReadable(t *testing.T) {
	for name, back := range map[string]rgb{"dark": {30, 30, 30}, "light": {255, 255, 255}} {
		th := themes[name]
		for i, c := range []rgb{th.text, th.accent, th.muted, th.maybe, th.crown, th.fix} {
			a, b := light(c), light(back)
			if r := (max(a, b) + 0.05) / (min(a, b) + 0.05); r < 4.5 {
				t.Errorf("%s color %d: only %.1f:1", name, i, r)
			}
		}
	}
}
