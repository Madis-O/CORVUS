//fix.go  What to do about it
// Prints the best single fix. Never says youre safe, only that CORVUS cant find another way.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/ui"
)

func Fix(w io.Writer, fixes []string, left, chains int) {
	if len(fixes) == 0 {
		fmt.Fprintf(w, "\n%s %s\n", ui.Fix("[FIX]"), ui.Text("no single fix closes a chain, there is always another way around"))
		return
	}
	pick := "do this"
	if len(fixes) > 1 {
		pick = "pick one"
	}
	fmt.Fprintf(w, "\n%s %s  %s\n", ui.Fix("[FIX]"), ui.Text(pick),
		ui.Muted(fmt.Sprintf("searched again after it, %d of %d chains left", left, chains)))
	for _, f := range fixes {
		fmt.Fprintf(w, "  %s %s\n", ui.Fix("•"), ui.Text(ui.Clean(f)))
	}
}

func Summary(w io.Writer, exposed, chains int, crown string) {
	line := fmt.Sprintf("%s, %s to %s", plural(exposed, "exposed pod"), plural(chains, "chain"), crown)
	if chains == 0 {
		line += ". doesnt mean youre safe, just nothing CORVUS knows"
	}
	fmt.Fprintf(w, "\n%s\n", ui.Bold(line))
}
