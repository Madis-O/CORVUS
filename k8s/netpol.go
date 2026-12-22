//netpol.go  NetworkPolicy evaluation
// Knows when a pod is actually walled off from the outside or from cloud metadata. hostNetwork skips all of it.

package k8s

import (
	"net/netip"
	"slices"
)

type IPBlock struct {
	CIDR   string
	Except []string
}

type LabelSel struct {
	MatchLabels map[string]string `yaml:"matchLabels"`
}

type NetPeer struct {
	IPBlock *IPBlock  `yaml:"ipBlock"`
	Pod     *LabelSel `yaml:"podSelector"`
	NS      *LabelSel `yaml:"namespaceSelector"`
}

type NetRule struct {
	Peers []NetPeer
}

type NetworkPolicy struct {
	NS, Name     string
	Selector     map[string]string // empty = every pod in the namespace
	HasIngress   bool
	HasEgress    bool
	IngressRules []NetRule
	EgressRules  []NetRule
}

func (n NetworkPolicy) ID() string { return "networkpolicy/" + n.NS + "/" + n.Name }

func (n NetworkPolicy) picks(p Pod) bool {
	if n.NS != p.NS {
		return false
	}
	if len(n.Selector) == 0 {
		return true
	}
	return HasAll(p.Labels, n.Selector)
}

// IngressBlocked returns the NetworkPolicy blocking outside traffic to p, or "" if outside can reach it.
// hostNetwork puts the pod on the node's own stack, so CNI NetworkPolicies dont touch it.
func (c *Cluster) IngressBlocked(p Pod, viaRoute bool) string {
	if p.HostNetwork {
		return ""
	}
	var matched []NetworkPolicy
	for _, np := range c.NetPols {
		if np.HasIngress && np.picks(p) {
			matched = append(matched, np)
		}
	}
	if len(matched) == 0 {
		return ""
	}
	for _, np := range matched {
		for _, rule := range np.IngressRules {
			if len(rule.Peers) == 0 {
				return "" // empty from = allow all
			}
			for _, peer := range rule.Peers {
				if peer.IPBlock != nil {
					return ""
				}
				// an ingress/gateway controller usually sits in another namespace
				if viaRoute && peer.NS != nil {
					return ""
				}
			}
		}
	}
	return matched[0].ID()
}

// EgressAllowsIP checks whether p can reach an IP like 169.254.169.254.
// hostNetwork skips CNI policies completely.
func (c *Cluster) EgressAllowsIP(p Pod, ipStr string) bool {
	if p.HostNetwork {
		return true
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return true
	}
	var matched []NetworkPolicy
	for _, np := range c.NetPols {
		if np.HasEgress && np.picks(p) {
			matched = append(matched, np)
		}
	}
	if len(matched) == 0 {
		return true
	}
	for _, np := range matched {
		for _, rule := range np.EgressRules {
			if len(rule.Peers) == 0 {
				return true // empty to = allow all
			}
			for _, peer := range rule.Peers {
				if peer.IPBlock != nil && cidrAllows(peer.IPBlock, ip) {
					return true
				}
			}
		}
	}
	return false
}

func cidrAllows(b *IPBlock, ip netip.Addr) bool {
	p, err := netip.ParsePrefix(b.CIDR)
	if err != nil || !p.Contains(ip) {
		return false
	}
	for _, ex := range b.Except {
		if ep, err := netip.ParsePrefix(ex); err == nil && ep.Contains(ip) {
			return false
		}
	}
	return true
}

func hasType(types []string, want string) bool {
	return slices.Contains(types, want)
}
