//mitre.go  Trick -> ATT&CK
// So you can paste it straight into a ticket.

package hops

var Mitre = map[string]string{
	"token":       "T1528",
	"exec":        "T1609",
	"ephemeral":   "T1609",
	"podpatch":    "T1610",
	"runpod":      "T1610",
	"workload":    "T1610",
	"privpod":     "T1611",
	"secret":      "T1552.007",
	"plant":       "T1528",
	"tokenreq":    "T1528",
	"impersonate": "T1078",
	"bind":        "T1098.006",
	"escalate":    "T1098.006",
	"csr":         "T1649",
	"webhook":     "T1610",
	"nodeproxy":   "T1609",
	"escape":      "T1611",
	"node":        "T1528",
	"cloud":       "T1078.004",
	"imds":        "T1552.005",
	"aws-admin":   "T1078.004",
	"aws-privesc": "T1098",
	"aws-assume":  "T1550.001",
	"aws-secrets": "T1552.005",
	"admin":       "T1078",
}
