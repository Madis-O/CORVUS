//load.go  Yaml reader
// Walks a folder and turns every k8s object it knows into a Cluster. Broken yaml stops everything.

package k8s

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"
)

type meta struct {
	Name, Namespace string
	Labels          map[string]string
	Annotations     map[string]string
}

type container struct {
	SecurityContext struct {
		Privileged bool
	} `yaml:"securityContext"`
}

type template struct {
	Metadata meta
	Spec     struct {
		SA             string      `yaml:"serviceAccountName"`
		Automount      *bool       `yaml:"automountServiceAccountToken"`
		NodeName       string      `yaml:"nodeName"`
		Containers     []container `yaml:"containers"`
		InitContainers []container `yaml:"initContainers"`
	}
}

func Load(dir string) (*Cluster, error) {
	c := &Cluster{Roles: builtin(), automount: map[SA]*bool{}}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ext := filepath.Ext(path); d.IsDir() || ext != ".yaml" && ext != ".yml" {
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
	if len(c.Pods) == 0 {
		return nil, fmt.Errorf("no pods in %s, wrong folder?", dir)
	}
	return c, nil
}

func (c *Cluster) readFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for dec := yaml.NewDecoder(f); ; {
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
		c.addPod(o.Metadata, o)

	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		var o struct {
			Metadata meta
			Spec     struct{ Template template }
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.addPod(o.Metadata, o.Spec.Template)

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
		c.addPod(o.Metadata, o.Spec.Job.Spec.Template)

	case "ServiceAccount":
		var o struct {
			Metadata  meta
			Automount *bool `yaml:"automountServiceAccountToken"`
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.automount[SA{ns(o.Metadata), o.Metadata.Name}] = o.Automount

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
			who := o.Metadata.Annotations["kubernetes.io/service-account.name"]
			c.Tokens = append(c.Tokens, TokenSecret{o.Metadata.Name, SA{ns(o.Metadata), who}})
		}

	case "Service":
		var o struct {
			Metadata meta
			Spec     struct {
				Type     string
				Selector map[string]string
			}
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		c.Services = append(c.Services, Service{ns(o.Metadata), o.Metadata.Name, o.Spec.Type, o.Spec.Selector})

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
		i := Ingress{NS: ns(o.Metadata), Services: []string{o.Spec.Default.Service.Name}}
		for _, r := range o.Spec.Rules {
			for _, p := range r.HTTP.Paths {
				i.Services = append(i.Services, p.Backend.Service.Name)
			}
		}
		c.Ingress = append(c.Ingress, i)

	case "Role", "ClusterRole":
		var o struct {
			Metadata meta
			Rules    []Rule
		}
		if err := n.Decode(&o); err != nil {
			return err
		}
		key := "/" + o.Metadata.Name
		if head.Kind == "Role" {
			key = ns(o.Metadata) + key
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
	}
	return nil
}

func (c *Cluster) addPod(m meta, t template) {
	sa := t.Spec.SA
	if sa == "" {
		sa = "default"
	}
	isPriv := func(x container) bool { return x.SecurityContext.Privileged }
	priv := slices.ContainsFunc(t.Spec.Containers, isPriv) || slices.ContainsFunc(t.Spec.InitContainers, isPriv)
	c.Pods = append(c.Pods, Pod{
		NS: ns(m), Name: m.Name, SA: SA{ns(m), sa},
		Labels: t.Metadata.Labels, Automount: t.Spec.Automount,
		Privileged: priv, Node: t.Spec.NodeName,
	})
}

func ns(m meta) string {
	if m.Namespace == "" {
		return "default"
	}
	return m.Namespace
}
