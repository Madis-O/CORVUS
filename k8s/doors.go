//doors.go  How the outside gets in
// Every kind of front door. Miss one and CORVUS says youre safe when youre not.

package k8s

import "slices"

type Service struct {
	NS, Name, Type string
	External       bool // has externalIPs
	Selector       map[string]string
}

func (s Service) picks(p Pod) bool {
	return s.NS == p.NS && len(s.Selector) > 0 && HasAll(p.Labels, s.Selector)
}

// Ingress and the newer gateway routes. Services are "ns/name"
type Route struct {
	ID       string
	Services []string
}

type Door struct {
	Pod Pod
	Via string
}

// pods the outside can reach, and through what (respects ingress NetworkPolicies)
func (c *Cluster) Exposed() []Door {
	var out []Door
	for _, p := range c.Pods {
		if via, viaRoute := c.rawDoor(p); via != "" {
			if c.IngressBlocked(p, viaRoute) == "" {
				out = append(out, Door{p, via})
			}
		}
	}
	return out
}

// BlockedDoors lists pods that had a public Service/Route/hostPort walled off by a NetworkPolicy.
func (c *Cluster) BlockedDoors() []string {
	var out []string
	for _, p := range c.Pods {
		if via, viaRoute := c.rawDoor(p); via != "" {
			if np := c.IngressBlocked(p, viaRoute); np != "" {
				out = append(out, p.ID()+" ("+via+") is walled off from outside by "+np)
			}
		}
	}
	return out
}

func (c *Cluster) rawDoor(p Pod) (via string, viaRoute bool) {
	for _, s := range c.Services {
		if !s.picks(p) {
			continue
		}
		if s.Type == "NodePort" || s.Type == "LoadBalancer" {
			return s.Type + " service/" + s.NS + "/" + s.Name, false
		}
		if s.External {
			return "externalIPs on service/" + s.NS + "/" + s.Name, false
		}
		for _, r := range c.Routes {
			if slices.Contains(r.Services, s.NS+"/"+s.Name) {
				return r.ID, true
			}
		}
	}
	if p.HostPort {
		return "a port on the node itself", false
	}
	return "", false
}
