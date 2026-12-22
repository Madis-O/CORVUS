//watch.go  Where to put an alert
// If the very first hop is a blind spot, thats where you want one. Also says when that alert would just spam you.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/ui"
)

func Watch(w io.Writer, chains [][]graph.Edge) {
	var spots []graph.Edge
	for _, path := range chains {
		if first := path[0]; first.Blind {
			spots = append(spots, first)
		}
	}
	if len(spots) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Accent("[WATCH]"), ui.Text("fix first, then put an alert here"),
		ui.Muted("the audit log misses the first hop"))
	for _, s := range spots {
		fmt.Fprintf(w, "  %s %s\n", ui.Accent("•"), ui.Text(ui.Clean(s.From+", "+s.Look)))
		for _, n := range s.Noise {
			fmt.Fprintf(w, "      %s\n", ui.Muted(ui.Clean(n)))
		}
	}
}
