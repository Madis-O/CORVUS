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

// pods the outside can reach, and through what
func (c *Cluster) Exposed() []Door {
	var out []Door
	for _, p := range c.Pods {
		if via := c.door(p); via != "" {
			out = append(out, Door{p, via})
		}
	}
	return out
}

func (c *Cluster) door(p Pod) string {
	for _, s := range c.Services {
		if !s.picks(p) {
			continue
		}
		if s.Type == "NodePort" || s.Type == "LoadBalancer" {
			return s.Type + " service/" + s.NS + "/" + s.Name
		}
		if s.External {
			return "externalIPs on service/" + s.NS + "/" + s.Name
		}
		for _, r := range c.Routes {
			if slices.Contains(r.Services, s.NS+"/"+s.Name) {
				return r.ID
			}
		}
	}
	if p.HostPort {
		return "a port on the node itself"
	}
	return ""
}
