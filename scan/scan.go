//scan.go  The whole thing from start to end
// Reads the cluster, draws the map, checks it if you want, and picks what matters. The cli, the reports and the mcp all use this.

package scan

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/k8s"
	"github.com/Madis-O/CORVUS/live"
)

var ErrNoDoors = errors.New("none of em public")

type Options struct {
	Dir   string // yaml folder or a snapshot
	Ask   string // check the yaml with this cluster
	Live  string // skip the yaml, read this cluster
	Prove string // verify every hop end-to-end against this cluster (SAR + dry-run=server + live pod state)
	From  string // pretend someone already owns this
	Minor int    // k8s 1.x, 0 = find out or assume a new one
}

type Chain struct {
	Verdict string // "PROVEN", "LIKELY", "PARTIAL", or "MAYBE"
	Door    string
	Path    []graph.Edge
	New     bool // wasnt in the baseline
}

// where it starts and the worst place it ends, thats what makes a chain the same chain
type Goal struct{ From, To string }

func (c Chain) Goal() Goal { return Goal{c.Path[0].From, c.Path[len(c.Path)-1].To} }

// who owns this pod owns all of this
type Blast struct {
	From  string
	Worst string // empty = no crown in there
	Reach []string
}

type Result struct {
	Chains  []Chain // worst first
	Blasts  []Blast // biggest first
	Single  []string
	Plan    []string // when one fix isnt enough
	Left    int      // chains still open after the plan
	Tokens  []live.TokenCheck
	Down    map[string]bool // nil = nobody looked
	Where   map[string]string
	PodKind map[string]string // pod id -> Deployment/StatefulSet/DaemonSet/Pod
	PodSA   map[string]string // pod id -> serviceAccountName
	Notes   []string          // could change your mind about the result
	Dropped []string          // the real cluster said no
}

func Run(o Options) (*Result, error) {
	r := &Result{}
	c, err := load(o, r)
	if err != nil {
		return nil, err
	}
	if o.Minor > 0 {
		c.Minor = o.Minor
	}
	r.Where = c.Where
	r.PodKind = map[string]string{}
	r.PodSA = map[string]string{}
	for _, p := range c.Pods {
		r.PodKind[p.ID()] = p.Kind
		r.PodSA[p.ID()] = p.SA.Name
	}
	r.Notes = append(r.Notes, c.Notes()...)
	r.Notes = append(r.Notes, c.BlockedDoors()...)

	var pods live.PodList
	verifyCtx := cmp.Or(o.Prove, o.Ask)
	if verifyCtx != "" {
		if pods, err = live.Pods(verifyCtx); err != nil {
			return nil, err
		}
		// before the map gets built, a token thats still there is still a way in
		r.Tokens = pods.Tokens(c)
		if c.Minor == 0 {
			if c.Minor, err = live.Minor(verifyCtx); err != nil {
				return nil, err
			}
		}
	}

	doors, err := doors(c, o.From)
	if err != nil {
		return nil, err
	}
	var starts []string
	for _, d := range doors {
		starts = append(starts, d.from)
	}
	g := hops.Build(c).Around(starts)
	if o.Prove != "" {
		proven, says, err := live.Prove(o.Prove, c, g, pods)
		if err != nil {
			return nil, err
		}
		g, r.Down = proven, pods.Down(c)
		r.Dropped = append(r.Dropped, says...)
	} else if o.Ask != "" {
		checked, no, err := live.Check(o.Ask, g)
		if err != nil {
			return nil, err
		}
		for _, a := range no {
			r.Dropped = append(r.Dropped, fmt.Sprintf("yaml says %s, real cluster says no. dropped", a))
		}
		g, r.Down = checked, pods.Down(c)
	}
	if o.Prove == "" {
		if at := cmp.Or(o.Ask, o.Live); at != "" {
			var says []string
			g, says = live.Probe(at, g)
			r.Dropped = append(r.Dropped, says...)
		}
	}
	r.fill(g, doors, o.Prove != "")
	return r, nil
}

func load(o Options, r *Result) (*k8s.Cluster, error) {
	if o.Live == "" {
		return k8s.Load(o.Dir)
	}
	raw, notes, err := live.Read(o.Live)
	if err != nil {
		return nil, err
	}
	r.Notes = notes
	return k8s.Read(raw, o.Live)
}

type door struct{ from, via string }

func doors(c *k8s.Cluster, from string) ([]door, error) {
	if from != "" {
		if !slices.ContainsFunc(c.Pods, func(p k8s.Pod) bool { return p.ID() == from }) &&
			!slices.ContainsFunc(c.SAs(), func(s k8s.SA) bool { return s.ID() == from }) {
			return nil, fmt.Errorf("cant find %s, it has to look like pod/web/shop or sa/web/shop", from)
		}
		return []door{{from, "you said its already owned"}}, nil
	}
	var out []door
	for _, d := range c.Exposed() {
		out = append(out, door{d.Pod.ID(), d.Via})
	}
	// nothing exposed is not the same as safe, so dont pretend it is
	// unless every public door was explicitly walled off by a NetworkPolicy
	if len(out) == 0 {
		if len(c.BlockedDoors()) > 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("%d pods but %w, no idea where to start. pick one yourself with --from", len(c.Pods), ErrNoDoors)
	}
	return out, nil
}

func (r *Result) fill(g graph.Graph, doors []door, proving bool) {
	var starts []string
	for _, d := range doors {
		b := Blast{From: d.from, Reach: g.Reach(d.from)}
		b.Worst = hops.Worst(b.Reach)
		r.Blasts = append(r.Blasts, b)
		if b.Worst != "" {
			path := g.Path(d.from, b.Worst)
			r.Chains = append(r.Chains, Chain{Verdict: chainVerdict(path, proving), Door: d.via, Path: path})
			starts = append(starts, d.from)
		}
	}
	slices.SortStableFunc(r.Blasts, func(a, b Blast) int {
		return cmp.Or(cmp.Compare(hops.Rank(b.Worst), hops.Rank(a.Worst)), cmp.Compare(len(b.Reach), len(a.Reach)))
	})
	// worst first, and then the shortest, thats the easiest one for an attacker
	slices.SortStableFunc(r.Chains, func(a, b Chain) int {
		return cmp.Or(cmp.Compare(hops.Rank(b.Goal().To), hops.Rank(a.Goal().To)), cmp.Compare(len(a.Path), len(b.Path)))
	})
	if len(starts) == 0 {
		return
	}
	if r.Single = g.Single(starts, hops.Worst); len(r.Single) == 0 {
		var left []string
		r.Plan, left = g.Plan(starts, hops.Worst)
		r.Left = len(left)
	}
}

func (r *Result) New() int {
	n := 0
	for _, c := range r.Chains {
		if c.New {
			n++
		}
	}
	return n
}

func (r *Result) ProvenCount() int {
	n := 0
	for _, c := range r.Chains {
		if c.Verdict == "PROVEN" {
			n++
		}
	}
	return n
}

func (r *Result) LikelyCount() int {
	n := 0
	for _, c := range r.Chains {
		if c.Verdict == "PROVEN" || c.Verdict == "LIKELY" {
			n++
		}
	}
	return n
}

// Weakest-link chain verdict:
//
//	PROVEN  -> every single hop confirmed directly by the live K8s API
//	LIKELY  -> every hop confirmed, at least one via image layer scan or AWS IAM simulator
//	PARTIAL -> some hops confirmed, at least one could not be verified
//	MAYBE   -> offline static scan
func chainVerdict(path []graph.Edge, proving bool) string {
	if !proving || len(path) == 0 {
		return "MAYBE"
	}
	allProven := true
	allConfirmed := true
	anyConfirmed := false
	for _, e := range path {
		switch e.Confidence {
		case "PROVEN":
			anyConfirmed = true
		case "LIKELY":
			anyConfirmed = true
			allProven = false
		default:
			allProven = false
			allConfirmed = false
		}
	}
	switch {
	case allProven:
		return "PROVEN"
	case allConfirmed:
		return "LIKELY"
	case anyConfirmed:
		return "PARTIAL"
	default:
		return "MAYBE"
	}
}
