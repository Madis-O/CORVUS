//watch.go  Where to put a camera
// The fix is the lock, this is the camera. If the very first hop is a blind spot, thats where you want eyes.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/ui"
)

func Watch(w io.Writer, chains [][]graph.Edge) {
	var spots []string
	for _, path := range chains {
		if first := path[0]; first.Blind {
			spots = append(spots, first.From+", "+first.Look)
		}
	}
	if len(spots) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Accent("[WATCH]"), ui.Text("fix first, then put a camera here"),
		ui.Muted("the audit log misses the first hop"))
	for _, s := range spots {
		fmt.Fprintf(w, "  %s %s\n", ui.Accent("•"), ui.Text(ui.Clean(s)))
	}
}
