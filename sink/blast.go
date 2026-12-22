//blast.go  What falls with it
// Per door, how far someone gets from there. Biggest first, so you know where to start.

package sink

import (
	"fmt"
	"io"
	"strings"

	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/ui"
)

func Blasts(w io.Writer, blasts []scan.Blast) {
	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Accent("[BLAST]"), ui.Text("if this falls, what falls with it"), ui.Muted("biggest first"))
	for i, b := range blasts {
		if i == most {
			more(w, len(blasts)-most)
			break
		}
		says := ui.Text(some(b.Reach))
		switch {
		case b.Worst == hops.Crown:
			says = ui.Crown("everything, it gets to " + hops.Crown)
		case b.Worst != "":
			says = ui.Crown("gets to "+ui.Clean(b.Worst)) + ui.Text(fmt.Sprintf(" and %d more", len(b.Reach)-1))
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
