//print.go  Everything on your screen, in order
// Chains first, then how bad, what to fix, what to kill and where to look.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/ui"
)

// after 10 you stop reading anyway, the rest is in the report
const most = 10

func Print(w io.Writer, r *scan.Result) {
	for i, c := range r.Chains {
		if i == most {
			fmt.Fprintln(w)
			more(w, len(r.Chains)-most)
			break
		}
		Card(w, i+1, c, r.Down, r.Where)
	}
	Blasts(w, r.Blasts)
	if len(r.Chains) > 0 {
		Fix(w, r)
		Revoke(w, r.Chains)
		Watch(w, r.Chains)
	}
	Check(w, r.Tokens)
	Summary(w, r)
}

func more(w io.Writer, n int) {
	fmt.Fprintf(w, "  %s\n", ui.Muted(fmt.Sprintf("and %d more, --out report.html has all of em", n)))
}
