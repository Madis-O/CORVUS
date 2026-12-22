//blast.go  What falls with it
// Per exposed pod, how far someone gets from there. Biggest first, so you know where to start.

package sink

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/ui"
)

type Blast struct {
	From  string
	Reach []string
}

func Blasts(w io.Writer, blasts []Blast, crown string) {
	size := func(b Blast) int {
		if slices.Contains(b.Reach, crown) {
			return 1 << 30 // the crown is everything, nothing beats that
		}
		return len(b.Reach)
	}
	slices.SortStableFunc(blasts, func(a, b Blast) int { return cmp.Compare(size(b), size(a)) })

	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Accent("[BLAST]"), ui.Text("if this pod falls, what falls with it"), ui.Muted("biggest first"))
	for _, b := range blasts {
		says := ui.Text(some(b.Reach))
		switch {
		case slices.Contains(b.Reach, crown):
			says = ui.Crown("everything, it gets to " + crown)
		case len(b.Reach) == 0:
			says = ui.Text("only itself, as far as CORVUS knows")
		}
		fmt.Fprintf(w, "  %s %s  %s\n", ui.Accent("•"), ui.Text(ui.Clean(b.From)), says)
	}
}

// a handful of names is enough, nobody reads 200
func some(names []string) string {
	const max = 5
	if len(names) <= max {
		return ui.Clean(strings.Join(names, ", "))
	}
	return ui.Clean(strings.Join(names[:max], ", ")) + fmt.Sprintf(" and %d more", len(names)-max)
}
