//fix.go  What to do about it
// Prints what closes the chains. Never says youre safe, only that CORVUS cant find another way.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/ui"
)

func Fix(w io.Writer, r *scan.Result) {
	fixes, head := r.Single, "pick one"
	switch {
	case len(r.Single) == 1:
		head = "do this"
	case len(r.Single) == 0 && len(r.Plan) == 0:
		fmt.Fprintf(w, "\n%s %s\n", ui.Fix("[FIX]"), ui.Text("nothing in the yaml closes these, take the pod off the internet"))
		return
	case len(r.Single) == 0:
		fixes, head = r.Plan, "do this"
		if len(r.Plan) > 1 {
			head = fmt.Sprintf("do all %d", len(r.Plan))
		}
	}
	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Fix("[FIX]"), ui.Text(head),
		ui.Muted(fmt.Sprintf("searched again after it, %d of %d chains left", r.Left, len(r.Chains))))
	for _, f := range fixes {
		fmt.Fprintf(w, "  %s %s\n", ui.Fix("•"), ui.Text(ui.Clean(f)))
	}
}

func Summary(w io.Writer, r *scan.Result) {
	admin := 0
	for _, c := range r.Chains {
		if c.Goal().To == hops.Crown {
			admin++
		}
	}
	line := fmt.Sprintf("%s, %s", plural(len(r.Blasts), "door"), plural(len(r.Chains), "chain"))
	switch {
	case len(r.Chains) == 0:
		line += ". doesnt mean youre safe, just nothing CORVUS knows"
	case admin > 0:
		line += fmt.Sprintf(", %d all the way to %s", admin, hops.Crown)
	}
	fmt.Fprintf(w, "\n%s\n", ui.Bold(line))
}
