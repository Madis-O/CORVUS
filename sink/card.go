//card.go  The human one
// Prints a chain hop by hop. Says MAYBE because nothing got proven yet.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/ui"
)

func Card(w io.Writer, n int, path []graph.Edge) {
	last := len(path) - 1
	fmt.Fprintf(w, "\n%s %s  %s %s %s  %s\n", ui.Maybe("[MAYBE]"), ui.Accent(fmt.Sprintf("#%d", n)),
		ui.Text(ui.Clean(path[0].From)), ui.Muted("->"), ui.Crown(ui.Clean(path[last].To)), ui.Muted(plural(len(path), "hop")))
	for i, e := range path {
		to := ui.Text(ui.Clean(e.To))
		if i == last {
			to = ui.Crown(ui.Clean(e.To))
		}
		fmt.Fprintf(w, "  %s %s %s %s %s\n", ui.Muted(fmt.Sprintf("hop %d :", i+1)), ui.Accent(fmt.Sprintf("%-7s", e.How)),
			ui.Text(ui.Clean(e.From)), ui.Muted("->"), to)
		why := e.Why
		if e.Asked {
			why += " · real cluster says yes"
		}
		fmt.Fprintf(w, "          %s\n", ui.Muted(ui.Clean(why)))
	}
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
