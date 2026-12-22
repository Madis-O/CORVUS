//diff.go  Yaml against the real thing
// Only on the cluster = someone did it by hand. Only in the yaml = not rolled out, or already gone.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/ui"
)

// in a but not in b, or a has an easier way
func Missing(a, b []scan.Chain) []scan.Chain {
	var past []scan.Past
	for _, c := range b {
		past = append(past, c.Past())
	}
	var out []scan.Chain
	for _, c := range a {
		if !c.Known(past) {
			out = append(out, c)
		}
	}
	return out
}

func Diff(w io.Writer, yaml, real []scan.Chain) {
	hand, old := Missing(real, yaml), Missing(yaml, real)
	part := func(head, what string, chains []scan.Chain) {
		if len(chains) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s %s\n", ui.Maybe(head), ui.Text(what))
		for i, c := range chains {
			Card(w, i+1, c, nil, nil)
		}
	}
	part("[DRIFT]", "only on the real cluster, your yaml knows nothing about it", hand)
	part("[YAML]", "only in the yaml, the real cluster doesnt have it (yet)", old)
	line := fmt.Sprintf("%d only on the cluster, %d only in the yaml", len(hand), len(old))
	if len(hand)+len(old) == 0 {
		line = fmt.Sprintf("no difference, %s on both sides", plural(len(yaml), "chain"))
	}
	fmt.Fprintf(w, "\n%s\n", ui.Bold(line))
}
