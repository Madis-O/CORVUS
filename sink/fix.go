//fix.go  What to do about it
// Prints the best single fix. Never says youre safe, only that CORVUS cant find another way.

package sink

import (
	"fmt"
	"io"
)

func Fix(w io.Writer, fixes []string, left, chains int) {
	if len(fixes) == 0 {
		fmt.Fprint(w, "[FIX] no single fix closes a chain, there is always another way around\n\n")
		return
	}
	pick := ""
	if len(fixes) > 1 {
		pick = "pick one, "
	}
	fmt.Fprintf(w, "[FIX] %ssearched again after it: %d of %d chains left\n", pick, left, chains)
	for _, f := range fixes {
		fmt.Fprintf(w, "  - %s\n", f)
	}
	fmt.Fprintln(w)
}
