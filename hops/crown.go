//crown.go  What an attacker is really after
// Its not always cluster-admin. Worst one first, so every door gets one chain to the worst thing behind it.

package hops

import "strings"

const (
	Crown        = "cluster-admin"
	cloudAdmin   = "cloud-admin"
	anyNode      = "node/any"
	allSecrets   = "secrets/everywhere"
	cloudSecrets = "cloud-secrets"
	sysSecrets   = "secrets/kube-system"
)

// 0 = nothing special
func Rank(id string) int {
	switch {
	case id == Crown || id == cloudAdmin:
		return 5
	case strings.HasPrefix(id, "node/"):
		return 4
	case id == allSecrets || id == cloudSecrets:
		return 3
	case id == sysSecrets:
		return 2
	case strings.HasPrefix(id, "cloud/"):
		return 1
	}
	return 0
}

// closest one wins if there are more of the same, thats why reach has to be sorted by distance
func Worst(reach []string) string {
	worst := ""
	for _, id := range reach {
		if Rank(id) > Rank(worst) {
			worst = id
		}
	}
	return worst
}
