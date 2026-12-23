//load.go  Yaml reader
// Walks a folder and turns every k8s object it knows into a Cluster. Broken yaml stops everything.

package k8s

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/cloud"
	"go.yaml.in/yaml/v3"
)

type meta struct {
	Name, Namespace string
	Labels          map[string]string
	Annotations     map[string]string
	Owners          []struct{ Kind, Name string } `yaml:"ownerReferences"`
}

type template struct {
	Metadata meta
	Spec     podSpec
	Status   struct{ Phase string }
}

func newCluster() *Cluster {
	return &Cluster{Roles: builtin(), Clouds: map[SA]string{}, AWS: cloud.New(), Level: map[string]string{}, Where: map[string]string{},
		automount: map[SA]*bool{}, labels: map[string]map[string]string{}, aggregates: map[string][]map[string]string{}}
}

// a folder with yaml, or one file (thats how a snapshot comes in)
func Load(dir string) (*Cluster, error) {
	c := newCluster()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ext := filepath.Ext(path); d.IsDir() || path != dir && ext != ".yaml" && ext != ".yml" {
			return nil
		}
		if err := c.readFile(path); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if iam, err := cloud.LoadDir(dir); err == nil && iam != nil {
		for k, v := range iam.Policies {
			c.AWS.Policies[k] = v
		}
		for _, r := range iam.Roles {
			c.AWS.AddRole(r)
		}
	}
	// if Terraform didnt spell out the 12-digit AWS account id, borrow it from the K8s SA annotation
	for _, ref := range c.Clouds {
		if arn, ok := strings.CutPrefix(ref, "aws "); ok {
			if r, found := c.AWS.FindRole(arn); found && strings.Contains(r.ARN, ":000000000000:") {
				r.ARN = arn
			}
		}
	}
	return c, c.finish(dir)
}

// what kubectl hands you, json is yaml too so its the same reader
func Read(raw []byte, from string) (*Cluster, error) {
	c := newCluster()
	if err := c.read(bytes.NewReader(raw), from); err != nil {
		return nil, fmt.Errorf("%s: %w", from, err)
	}
	return c, c.finish(from)
}

func (c *Cluster) finish(from string) error {
	if len(c.Pods) == 0 {
		return fmt.Errorf("no pods in %s, wrong folder?", from)
	}
	c.aggregate()
	c.merge()
	return nil
}

func (c *Cluster) readFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return c.read(f, path)
}

func (c *Cluster) read(r io.Reader, from string) error {
	c.file = ""
	if ext := filepath.Ext(from); ext == ".yaml" || ext == ".yml" {
		c.file = filepath.ToSlash(from) // line numbers in a snapshot dont mean anything
	}
	for dec := yaml.NewDecoder(r); ; {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w (helm or kustomize? render it first)", err)
		}
		if len(doc.Content) == 0 {
			continue
		}
		if err := c.add(doc.Content[0]); err != nil {
			return err
		}
	}
}

func (c *Cluster) add(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	var head struct{ Kind string }
	if err := n.Decode(&head); err != nil {
		return err
	}

	switch head.Kind {
	case "List":
		var o struct{ Items []yaml.Node }
		if err := n.Decode(&o); err != nil {
			return err
		}
		for i := range o.Items {
			if err := c.add(&o.Items[i]); err != nil {
				return err
			}
		}

	case "CorvusSnapshot":
		return n.Decode(&struct{ Minor *int }{&c.Minor})

	case "CorvusAWSIAM":
		var o struct {
			Roles    []cloud.Role               `yaml:"roles"`
			Policies map[string]cloud.PolicyDoc `yaml:"policies"`
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		for k, v := range o.Policies {
			c.AWS.Policies[k] = v
		}
		for _, r := range o.Roles {
			if r.Source == "" {
				r.Source = c.file
			}
			c.AWS.AddRole(r)
		}

	case "Pod":
		var o template
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.addPod(n, head.Kind, o.Metadata, o)

	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		var o struct {
			Metadata meta
			Spec     struct{ Template template }
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.addPod(n, head.Kind, o.Metadata, o.Spec.Template)

	case "CronJob":
		var o struct {
			Metadata meta
			Spec     struct {
				Job struct {
					Spec struct{ Template template }
				} `yaml:"jobTemplate"`
			}
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.addPod(n, head.Kind, o.Metadata, o.Spec.Job.Spec.Template)

	case "ServiceAccount":
		var o struct {
			Metadata  meta
			Automount *bool `yaml:"automountServiceAccountToken"`
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		sa := SA{ns(o.Metadata), o.Metadata.Name}
		c.automount[sa] = o.Automount
		c.at(sa.ID(), n)
		if role := cloudRole(o.Metadata.Annotations); role != "" {
			c.Clouds[sa] = role
		}

	case "Namespace":
		var o struct{ Metadata meta }
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.Level[o.Metadata.Name] = o.Metadata.Labels["pod-security.kubernetes.io/enforce"]
		c.at("ns/"+o.Metadata.Name, n)

	case "MutatingWebhookConfiguration":
		var o struct{ Metadata meta }
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.Mutators = append(c.Mutators, o.Metadata.Name)

	case "ValidatingAdmissionPolicy", "ValidatingWebhookConfiguration", "ClusterPolicy", "ConstraintTemplate":
		var o struct{ Metadata meta }
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.Policies = append(c.Policies, head.Kind+"/"+o.Metadata.Name)

	case "Secret":
		// only who its for, the secret itself never gets read into CORVUS
		var o struct {
			Metadata meta
			Type     string
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		if o.Type == "kubernetes.io/service-account-token" {
			who := o.Metadata.Annotations[tokenOf]
			t := TokenSecret{o.Metadata.Name, SA{ns(o.Metadata), who}}
			c.Tokens = append(c.Tokens, t)
			c.at(t.ID(), n)
		}

	case "Service":
		var o struct {
			Metadata meta
			Spec     struct {
				Type     string
				External []string `yaml:"externalIPs"`
				Selector map[string]string
			}
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.Services = append(c.Services, Service{ns(o.Metadata), o.Metadata.Name, o.Spec.Type, len(o.Spec.External) > 0, o.Spec.Selector})

	case "Ingress":
		type backend struct{ Service struct{ Name string } }
		var o struct {
			Metadata meta
			Spec     struct {
				Default backend `yaml:"defaultBackend"`
				Rules   []struct {
					HTTP struct{ Paths []struct{ Backend backend } }
				}
			}
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		home := ns(o.Metadata) + "/" // an ingress can only point at its own namespace
		i := Route{ID: "ingress/" + home + o.Metadata.Name, Services: []string{home + o.Spec.Default.Service.Name}}
		for _, r := range o.Spec.Rules {
			for _, p := range r.HTTP.Paths {
				i.Services = append(i.Services, home+p.Backend.Service.Name)
			}
		}
		c.Routes = append(c.Routes, i)

	case "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute":
		type ref struct{ Kind, Name, Namespace string }
		var o struct {
			Metadata meta
			Spec     struct {
				Parents []ref `yaml:"parentRefs"`
				Rules   []struct {
					Backends []ref `yaml:"backendRefs"`
				}
			}
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		// hanging on a service instead of a gateway = mesh stuff, thats not a front door
		if !slices.ContainsFunc(o.Spec.Parents, func(p ref) bool { return p.Kind != "Service" }) {
			return nil
		}
		r := Route{ID: strings.ToLower(head.Kind) + "/" + ns(o.Metadata) + "/" + o.Metadata.Name}
		for _, rule := range o.Spec.Rules {
			for _, b := range rule.Backends {
				r.Services = append(r.Services, cmp.Or(b.Namespace, ns(o.Metadata))+"/"+b.Name)
			}
		}
		c.Routes = append(c.Routes, r)

	case "NetworkPolicy":
		var o struct {
			Metadata meta
			Spec     struct {
				Selector struct {
					MatchLabels map[string]string `yaml:"matchLabels"`
				} `yaml:"podSelector"`
				Types   []string `yaml:"policyTypes"`
				Ingress []struct {
					From []NetPeer `yaml:"from"`
				} `yaml:"ingress"`
				Egress *[]struct {
					To []NetPeer `yaml:"to"`
				} `yaml:"egress"`
			}
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		np := NetworkPolicy{
			NS:       ns(o.Metadata),
			Name:     o.Metadata.Name,
			Selector: o.Spec.Selector.MatchLabels,
		}
		if len(o.Spec.Types) > 0 {
			np.HasIngress = hasType(o.Spec.Types, "Ingress")
			np.HasEgress = hasType(o.Spec.Types, "Egress")
		} else {
			np.HasIngress = true
			np.HasEgress = o.Spec.Egress != nil
		}
		for _, r := range o.Spec.Ingress {
			np.IngressRules = append(np.IngressRules, NetRule{Peers: r.From})
		}
		if o.Spec.Egress != nil {
			for _, r := range *o.Spec.Egress {
				np.EgressRules = append(np.EgressRules, NetRule{Peers: r.To})
			}
		}
		c.NetPols = append(c.NetPols, np)
		c.at(np.ID(), n)

	case "Role", "ClusterRole":
		var o struct {
			Metadata meta
			Rules    []Rule
			Agg      struct {
				Selectors []struct {
					Labels map[string]string `yaml:"matchLabels"`
				} `yaml:"clusterRoleSelectors"`
			} `yaml:"aggregationRule"`
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		key := "/" + o.Metadata.Name
		if head.Kind == "Role" {
			key = ns(o.Metadata) + key
		} else {
			c.labels[key] = o.Metadata.Labels
			for _, s := range o.Agg.Selectors {
				c.aggregates[key] = append(c.aggregates[key], s.Labels)
			}
		}
		c.Roles[key] = o.Rules

	case "RoleBinding", "ClusterRoleBinding":
		var o struct {
			Metadata meta
			Ref      struct{ Kind, Name string } `yaml:"roleRef"`
			Subjects []Subject
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		b := Binding{Name: o.Metadata.Name, Role: "/" + o.Ref.Name, Subjects: o.Subjects}
		if head.Kind == "RoleBinding" {
			b.NS = ns(o.Metadata)
		}
		if o.Ref.Kind == "Role" {
			b.Role = b.NS + b.Role
		}
		for i := range b.Subjects {
			s := &b.Subjects[i]
			if s.Kind != "ServiceAccount" || s.Namespace != "" {
				continue
			}
			// in a rolebinding empty means the namespace its in, cluster wide k8s refuses it
			if s.Namespace = b.NS; s.Namespace == "" {
				return fmt.Errorf("%s: serviceaccount %s has no namespace, k8s wont take that either", b, s.Name)
			}
		}
		c.Bindings = append(c.Bindings, b)
		c.at(b.String(), n)
	}
	return nil
}

func (c *Cluster) addPod(n *yaml.Node, kind string, m meta, t template) {
	s := t.Spec
	p := Pod{Kind: kind, NS: ns(m), Name: m.Name, SA: SA{ns(m), s.account()},
		Labels: t.Metadata.Labels, Automount: s.Automount, OwnToken: s.ownToken(), HostPort: s.hostPort(), HostNetwork: s.HostNetwork, Images: s.images()}
	if s.NodeName != "" {
		p.Nodes = []string{s.NodeName}
	}
	switch t.Status.Phase {
	case "":
	case "Succeeded", "Failed":
		return // done, its token died with it
	default:
		// on a real pod k8s already filled in the token volume, so what you see is what it has
		p.Running, p.full = true, m.Name
		has := p.OwnToken
		p.Automount, p.OwnToken = &has, false
		p.Kind, p.Name = owner(m)
	}
	p.Holes = s.holes(p.ID())
	c.Pods = append(c.Pods, p)
	c.at(p.ID(), n)
}

// web-7d9f-x2x -> the deployment web, so 20 copies dont turn into 20 chains
func owner(m meta) (kind, name string) {
	if len(m.Owners) == 0 || m.Owners[0].Kind == "Node" {
		return "Pod", m.Name
	}
	o := m.Owners[0]
	if short, ok := strings.CutSuffix(o.Name, "-"+m.Labels["pod-template-hash"]); ok && o.Kind == "ReplicaSet" {
		return "Deployment", short
	}
	// a cronjob names its jobs after the time
	if i := strings.LastIndex(o.Name, "-"); o.Kind == "Job" && len(o.Name)-i > 8 && strings.Trim(o.Name[i+1:], "0123456789") == "" {
		return "CronJob", o.Name[:i]
	}
	return o.Kind, o.Name
}

// copies of the same thing become one pod on more nodes. a copy thats different keeps its own name,
// thats how you spot a fix that only landed on half of em
func (c *Cluster) merge() {
	first := map[string]int{}
	var out []Pod
	for _, p := range c.Pods {
		i, seen := first[p.ID()]
		switch {
		case !p.Running || !seen:
			first[p.ID()] = len(out)
			out = append(out, p)
		case out[i].same(p):
			for _, n := range p.Nodes {
				if !slices.Contains(out[i].Nodes, n) {
					out[i].Nodes = append(out[i].Nodes, n)
				}
			}
		default:
			old := p.ID()
			p.Name = p.full
			for h := range p.Holes {
				p.Holes[h].Fix = strings.ReplaceAll(p.Holes[h].Fix, old, p.ID())
			}
			out = append(out, p)
		}
	}
	c.Pods = out
}

func (p Pod) same(q Pod) bool {
	return p.SA == q.SA && boolPtrEq(p.Automount, q.Automount) && p.HostPort == q.HostPort && p.HostNetwork == q.HostNetwork && slices.Equal(p.Holes, q.Holes)
}

func boolPtrEq(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (c *Cluster) at(id string, n *yaml.Node) {
	if c.file != "" {
		c.Where[id] = fmt.Sprintf("%s:%d", c.file, n.Line)
	}
}

const tokenOf = "kubernetes.io/service-account.name"

// aws, google and azure all do it with a note on the account
var clouds = map[string]string{
	"eks.amazonaws.com/role-arn":        "aws ",
	"iam.gke.io/gcp-service-account":    "gcp ",
	"azure.workload.identity/client-id": "azure ",
}

// the only annotations CORVUS ever looks at
var Annotations = append(slices.Collect(maps.Keys(clouds)), tokenOf)

func cloudRole(notes map[string]string) string {
	for key, cloud := range clouds {
		if v := notes[key]; v != "" {
			return cloud + v
		}
	}
	return ""
}

func ns(m meta) string {
	if m.Namespace == "" {
		return "default"
	}
	return m.Namespace
}
