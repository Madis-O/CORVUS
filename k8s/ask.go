//ask.go  One yes or no question for a real cluster
// "may this account do X here". Hops put it on their arrow, live/ does the asking.

package k8s

type Ask struct {
	SA                         SA
	Verb, Group, Resource, Sub string
	NS, Name                   string // empty = everywhere, all of them
}

func (a Ask) String() string {
	what := a.Resource
	if a.Sub != "" {
		what += "/" + a.Sub
	}
	where := "everywhere"
	if a.NS != "" {
		where = "in " + a.NS
	}
	return a.SA.ID() + " may " + a.Verb + " " + what + " " + where
}
