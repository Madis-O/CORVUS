//check.go  Is the token really gone
// For pods that should run without one. Yaml saying so is a promise, this is what the cluster says.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/live"
	"github.com/Madis-O/CORVUS/ui"
)

func Check(w io.Writer, checks []live.TokenCheck) {
	if len(checks) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Accent("[CHECK]"), ui.Text("yaml says no token"), ui.Muted("looked at the running pods"))
	for _, c := range checks {
		says := ui.Fix("gone, checked")
		switch {
		case c.Still:
			says = ui.Maybe("still has it, not fixed yet")
		case !c.Found:
			says = ui.Maybe("not running, cant check")
		}
		fmt.Fprintf(w, "  %s %s  %s\n", ui.Accent("•"), ui.Text(ui.Clean(c.Pod)), says)
	}
}
