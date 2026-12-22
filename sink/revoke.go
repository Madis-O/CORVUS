//revoke.go  Keys that survive the fix
// The fix stops the next one. If someone already copied the key it still works, so that has to die too.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/ui"
)

func Revoke(w io.Writer, chains [][]graph.Edge) {
	seen := map[string]bool{}
	for _, path := range chains {
		for _, e := range path {
			if len(e.Revoke) == 0 || seen[e.Revoke[0]] {
				continue
			}
			if len(seen) == 0 {
				fmt.Fprintf(w, "\n%s %s  %s\n", ui.Fix("[REVOKE]"), ui.Text("a copied key still works after the fix"),
					ui.Muted("act like someone already has it"))
			}
			seen[e.Revoke[0]] = true
			fmt.Fprintf(w, "  %s %s\n", ui.Fix("•"), ui.Text(ui.Clean(e.Revoke[0])))
			for _, todo := range e.Revoke[1:] {
				fmt.Fprintf(w, "      %s\n", ui.Muted(ui.Clean(todo)))
			}
		}
	}
}
