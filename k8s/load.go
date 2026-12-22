//load.go  Yaml reader
// Walks a folder and turns every k8s object it knows into a Cluster. Broken yaml stops everything.

package k8s

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type meta struct {
	Name, Namespace string
	Labels          map[string]string
	Annotations     map[string]string
}

type template struct {
	Metadata meta
	Spec     podSpec
}

func newCluster() *Cluster {
	return &Cluster{Roles: builtin(), Clouds: map[SA]string{}, Level: map[string]string{}, Where: map[string]string{},
		automount: map[SA]*bool{}, labels: map[string]map[string]string{}, aggregates: map[string][]map[string]string{}}
}

// a folder with yaml, or one file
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
	return c, c.finish(dir)
}

func (c *Cluster) finish(from string) error {
	if len(c.Pods) == 0 {
		return fmt.Errorf("no pods in %s, wrong folder?", from)
	}
	c.aggregate()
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
	c.file = filepath.ToSlash(from)
	for dec := yaml.NewDecoder(r); ; {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w (helm or kustomize? render it first)", err)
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
		for _, s := range b.Subjects {
			if s.Kind == "ServiceAccount" && s.Namespace == "" {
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
		Labels: t.Metadata.Labels, Automount: s.Automount, OwnToken: s.ownToken(), HostPort: s.hostPort()}
	if s.NodeName != "" {
		p.Nodes = []string{s.NodeName}
	}
	p.Holes = s.holes(p.ID())
	c.Pods = append(c.Pods, p)
	c.at(p.ID(), n)
}

func (c *Cluster) at(id string, n *yaml.Node) {
	c.Where[id] = fmt.Sprintf("%s:%d", c.file, n.Line)
}

const tokenOf = "kubernetes.io/service-account.name"

// aws, google and azure all do it with a note on the account
var clouds = map[string]string{
	"eks.amazonaws.com/role-arn":        "aws ",
	"iam.gke.io/gcp-service-account":    "gcp ",
	"azure.workload.identity/client-id": "azure ",
}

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
