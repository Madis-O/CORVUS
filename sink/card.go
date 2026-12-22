//card.go  The human one
// Prints a chain hop by hop. Says MAYBE because nothing got proven yet.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/graph"
)

func Card(w io.Writer, n int, path []graph.Edge) {
	fmt.Fprintf(w, "[MAYBE] chain #%d: %s -> %s (%d hops)\n", n, path[0].From, path[len(path)-1].To, len(path))
	for i, e := range path {
		fmt.Fprintf(w, "  hop %d  %-7s %s -> %s\n", i+1, e.How, e.From, e.To)
		fmt.Fprintf(w, "         why     %s\n", e.Why)
		if e.Asked {
			fmt.Fprintln(w, "         asked   real cluster says yes")
		}
	}
	fmt.Fprintln(w)
}
