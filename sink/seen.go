//seen.go  How late are you
// Counts which hops the audit log can see and where the first one is. Only seeing the last hop is too late.

package sink

import (
	"fmt"

	"github.com/Madis-O/CORVUS/graph"
)

func seen(path []graph.Edge) (line string, late bool) {
	first, n := 0, 0
	for i, e := range path {
		if e.Blind {
			continue
		}
		n++
		if first == 0 {
			first = i + 1
		}
	}
	if n == 0 {
		return "audit log sees nothing of this chain", true
	}
	line = fmt.Sprintf("audit log sees %d of %s, first one at hop %d", n, plural(len(path), "hop"), first)
	if first == len(path) {
		return line + ". too late, they already have it all", true
	}
	return line, false
}
