//past.go  Did we know this one already
// Same door to the same place isnt always old news. If the way there got shorter, someone made it easier.

package scan

import "strings"

// what you need to remember of a chain to recognize it later
type Past struct {
	Goal  Goal
	Hops  int
	Route string
}

func (c Chain) Past() Past {
	var route []string
	for _, e := range c.Path {
		route = append(route, e.How+" "+e.To)
	}
	return Past{c.Goal(), len(c.Path), strings.Join(route, " > ")}
}

// a longer way than before means the short one got closed, thats good news and not a new chain
func (c Chain) Known(old []Past) bool {
	now := c.Past()
	for _, p := range old {
		if p.Goal == now.Goal && (p.Route == now.Route || p.Hops < now.Hops) {
			return true
		}
	}
	return false
}
