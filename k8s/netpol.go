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

type LabelExpr struct {
	Key      string   `yaml:"key"`
	Operator string   `yaml:"operator"`
	Values   []string `yaml:"values"`
}

type LabelSel struct {
	MatchLabels map[string]string `yaml:"matchLabels"`
	MatchExpr   []LabelExpr       `yaml:"matchExpressions"`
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
	Selector     map[string]string // empty (with no MatchExpr) = every pod in the namespace
	MatchExpr    []LabelExpr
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
	if len(n.Selector) > 0 && !HasAll(p.Labels, n.Selector) {
		return false
	}
	for _, ex := range n.MatchExpr {
		if !matchExpr(p.Labels, ex) {
			return false
		}
	}
	return true
}

func matchExpr(labels map[string]string, ex LabelExpr) bool {
	val, exists := labels[ex.Key]
	switch ex.Operator {
	case "In":
		return exists && slices.Contains(ex.Values, val)
	case "NotIn":
		return !exists || !slices.Contains(ex.Values, val)
	case "Exists":
		return exists
	case "DoesNotExist":
		return !exists
	}
	return false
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
				if peer.IPBlock != nil && ipBlockAllowsPublic(peer.IPBlock) {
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

var (
	samplePublicIPs = []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
	}
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("::1/128"),
	}
)

func ipBlockAllowsPublic(b *IPBlock) bool {
	p, err := netip.ParsePrefix(b.CIDR)
	if err != nil {
		return false
	}
	// If any representative public IP is allowed, it's open to the internet.
	for _, ip := range samplePublicIPs {
		if cidrAllows(b, ip) {
			return true
		}
	}
	// Otherwise check if the block itself is a specific non-private CIDR not wholly excepted.
	if isPrivatePrefix(p) {
		return false
	}
	return cidrAllows(b, p.Addr()) || (p.Addr().Next().IsValid() && cidrAllows(b, p.Addr().Next()))
}

func isPrivatePrefix(p netip.Prefix) bool {
	for _, priv := range privatePrefixes {
		if priv.Bits() <= p.Bits() && priv.Contains(p.Addr()) {
			return true
		}
	}
	return false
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
