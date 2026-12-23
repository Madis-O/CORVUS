//iam.go  AWS IAM policy evaluator
// Reads AWS authorization dumps, JSON policy bundles, and Terraform .tf files to see what a cloud role can actually do.
// Explicit Deny beats Allow, and PermissionsBoundary caps everything, just like real AWS.

package cloud

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type IAM struct {
	Roles    []Role
	Policies map[string]PolicyDoc // policy ARN or name -> parsed doc
	Where    map[string]string    // role/policy id -> file:line
}

type Role struct {
	Name       string
	ARN        string
	Trust      PolicyDoc  // AssumeRolePolicyDocument
	Inline     []NamedDoc // inline policies
	Attached   []string   // managed policy ARNs
	Boundary   string     // optional permissions boundary policy ARN
	BoundaryIn *PolicyDoc // optional inline boundary doc
	Source     string     // file or terraform resource id
}

type NamedDoc struct {
	Name string
	Doc  PolicyDoc
}

type PolicyDoc struct {
	Statement []Statement `json:"Statement" yaml:"Statement"`
}

type Statement struct {
	Sid         string     `json:"Sid" yaml:"Sid"`
	Effect      string     `json:"Effect" yaml:"Effect"`
	Principal   any        `json:"Principal" yaml:"Principal"`
	Action      StringList `json:"Action" yaml:"Action"`
	NotAction   StringList `json:"NotAction" yaml:"NotAction"`
	Resource    StringList `json:"Resource" yaml:"Resource"`
	NotResource StringList `json:"NotResource" yaml:"NotResource"`
}

// AWS policy JSON accepts either a single string or an array of strings.
type StringList []string

func (s *StringList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	var one string
	if err := n.Decode(&one); err == nil {
		*s = []string{one}
		return nil
	}
	var many []string
	if err := n.Decode(&many); err != nil {
		return err
	}
	*s = many
	return nil
}

func New() *IAM {
	return &IAM{
		Policies: builtinPolicies(),
		Where:    map[string]string{},
	}
}

// builtinPolicies covers the common AWS managed policies people attach in Terraform/EKS.
func builtinPolicies() map[string]PolicyDoc {
	doc := func(actions ...string) PolicyDoc {
		return PolicyDoc{Statement: []Statement{{Effect: "Allow", Action: actions, Resource: []string{"*"}}}}
	}
	return map[string]PolicyDoc{
		"arn:aws:iam::aws:policy/AdministratorAccess":     doc("*"),
		"arn:aws:iam::aws:policy/IAMFullAccess":           doc("iam:*"),
		"arn:aws:iam::aws:policy/PowerUserAccess":         {Statement: []Statement{{Effect: "Allow", NotAction: []string{"iam:*", "organizations:*", "account:*"}, Resource: []string{"*"}}}},
		"arn:aws:iam::aws:policy/SecretsManagerReadWrite": doc("secretsmanager:*"),
		"arn:aws:iam::aws:policy/AmazonSSMReadOnlyAccess": doc("ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:DescribeParameters"),
		"arn:aws:iam::aws:policy/ReadOnlyAccess":          doc("*:Get*", "*:List*", "*:Describe*"),
	}
}

// LoadDir walks a folder for .tf and AWS IAM .json files. Broken non-IAM json files are skipped.
func LoadDir(dir string) (*IAM, error) {
	iam := New()
	info, err := os.Stat(dir)
	if err != nil {
		return iam, nil
	}
	if !info.IsDir() {
		return iam, nil
	}
	var tfBlocks []tfBlock
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".tf":
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			tfBlocks = append(tfBlocks, extractTFBlocks(string(raw), filepath.ToSlash(path))...)
		case ".json":
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			iam.parseJSON(raw, filepath.ToSlash(path))
		}
		return nil
	})
	if len(tfBlocks) > 0 {
		iam.applyTFBlocks(tfBlocks)
	}
	return iam, err
}

// parseJSON supports both `aws iam get-account-authorization-details` output and compact CORVUS IAM JSON bundles.
func (iam *IAM) parseJSON(raw []byte, file string) {
	var auth struct {
		RoleDetailList []struct {
			RoleName                 string          `json:"RoleName"`
			Arn                      string          `json:"Arn"`
			AssumeRolePolicyDocument json.RawMessage `json:"AssumeRolePolicyDocument"`
			RolePolicyList           []struct {
				PolicyName     string          `json:"PolicyName"`
				PolicyDocument json.RawMessage `json:"PolicyDocument"`
			} `json:"RolePolicyList"`
			AttachedManagedPolicies []struct {
				PolicyArn string `json:"PolicyArn"`
			} `json:"AttachedManagedPolicies"`
			PermissionsBoundary *struct {
				PermissionsBoundaryArn string `json:"PermissionsBoundaryArn"`
			} `json:"PermissionsBoundary"`
		} `json:"RoleDetailList"`
		Policies []struct {
			Arn               string `json:"Arn"`
			DefaultVersionId  string `json:"DefaultVersionId"`
			PolicyVersionList []struct {
				VersionId string          `json:"VersionId"`
				Document  json.RawMessage `json:"Document"`
			} `json:"PolicyVersionList"`
		} `json:"Policies"`
	}
	if err := json.Unmarshal(raw, &auth); err == nil && (len(auth.RoleDetailList) > 0 || len(auth.Policies) > 0) {
		for _, p := range auth.Policies {
			for _, v := range p.PolicyVersionList {
				if v.VersionId == p.DefaultVersionId || p.DefaultVersionId == "" {
					if d, ok := decodeDoc(v.Document); ok {
						iam.Policies[p.Arn] = d
					}
				}
			}
		}
		for _, rd := range auth.RoleDetailList {
			r := Role{Name: rd.RoleName, ARN: rd.Arn, Source: file}
			if d, ok := decodeDoc(rd.AssumeRolePolicyDocument); ok {
				r.Trust = d
			}
			for _, ip := range rd.RolePolicyList {
				if d, ok := decodeDoc(ip.PolicyDocument); ok {
					r.Inline = append(r.Inline, NamedDoc{Name: ip.PolicyName, Doc: d})
				}
			}
			for _, ap := range rd.AttachedManagedPolicies {
				r.Attached = append(r.Attached, ap.PolicyArn)
			}
			if rd.PermissionsBoundary != nil {
				r.Boundary = rd.PermissionsBoundary.PermissionsBoundaryArn
			}
			iam.AddRole(r)
		}
		return
	}

	var bundle struct {
		Roles    []Role               `json:"Roles"`
		Policies map[string]PolicyDoc `json:"Policies"`
	}
	if err := json.Unmarshal(raw, &bundle); err == nil && (len(bundle.Roles) > 0 || len(bundle.Policies) > 0) {
		for k, v := range bundle.Policies {
			iam.Policies[k] = v
		}
		for _, r := range bundle.Roles {
			if r.Source == "" {
				r.Source = file
			}
			iam.AddRole(r)
		}
	}
}

func decodeDoc(raw json.RawMessage) (PolicyDoc, bool) {
	if len(raw) == 0 {
		return PolicyDoc{}, false
	}
	var d PolicyDoc
	if err := json.Unmarshal(raw, &d); err == nil && len(d.Statement) > 0 {
		return d, true
	}
	// AWS sometimes double-encodes policy documents as JSON strings
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && s != "" {
		if err := json.Unmarshal([]byte(s), &d); err == nil && len(d.Statement) > 0 {
			return d, true
		}
	}
	return PolicyDoc{}, false
}

func (iam *IAM) AddRole(r Role) {
	if r.Name == "" && r.ARN != "" {
		r.Name = roleName(r.ARN)
	}
	if r.ARN == "" && r.Name != "" {
		r.ARN = "arn:aws:iam::000000000000:role/" + r.Name
	}
	for i := range iam.Roles {
		if sameRole(iam.Roles[i], r.ARN) || (r.Name != "" && iam.Roles[i].Name == r.Name) {
			// merge policies into existing role
			iam.Roles[i].Inline = append(iam.Roles[i].Inline, r.Inline...)
			for _, a := range r.Attached {
				if !slices.Contains(iam.Roles[i].Attached, a) {
					iam.Roles[i].Attached = append(iam.Roles[i].Attached, a)
				}
			}
			if r.Boundary != "" {
				iam.Roles[i].Boundary = r.Boundary
			}
			if r.BoundaryIn != nil {
				iam.Roles[i].BoundaryIn = r.BoundaryIn
			}
			if len(r.Trust.Statement) > 0 {
				iam.Roles[i].Trust = r.Trust
			}
			return
		}
	}
	iam.Roles = append(iam.Roles, r)
}

func (iam *IAM) FindRole(ref string) (*Role, bool) {
	ref = strings.TrimPrefix(strings.TrimSpace(ref), "aws ")
	if ref == "" {
		return nil, false
	}
	for i := range iam.Roles {
		if sameRole(iam.Roles[i], ref) {
			return &iam.Roles[i], true
		}
	}
	return nil, false
}

func sameRole(r Role, ref string) bool {
	if r.ARN == ref || r.Name == ref {
		return true
	}
	rn := roleName(ref)
	return rn != "" && rn == r.Name
}

func roleName(arn string) string {
	if i := strings.LastIndex(arn, ":role/"); i >= 0 {
		name := arn[i+len(":role/"):]
		if j := strings.LastIndex(name, "/"); j >= 0 {
			name = name[j+1:]
		}
		return name
	}
	return arn
}

// Allows evaluates real AWS IAM semantics:
// 1. Any explicit Deny across identity policies OR boundary -> false.
// 2. Must have at least one Allow in identity policies.
// 3. If a PermissionsBoundary is set, the boundary must ALSO Allow it.
func (iam *IAM) Allows(r *Role, action, resource string) (bool, string) {
	docs := iam.roleDocs(r)
	if denied(docs, action, resource) {
		return false, ""
	}
	allowed, via := allowedBy(docs, action, resource)
	if !allowed {
		return false, ""
	}
	if bdoc, hasB := iam.boundaryDoc(r); hasB {
		bdocs := []NamedDoc{{Name: "permissions-boundary", Doc: bdoc}}
		if denied(bdocs, action, resource) {
			return false, ""
		}
		if ok, _ := allowedBy(bdocs, action, resource); !ok {
			return false, ""
		}
	}
	return true, via
}

func (iam *IAM) roleDocs(r *Role) []NamedDoc {
	out := make([]NamedDoc, 0, len(r.Inline)+len(r.Attached))
	out = append(out, r.Inline...)
	for _, arn := range r.Attached {
		if d, ok := iam.Policies[arn]; ok {
			out = append(out, NamedDoc{Name: shortPolicy(arn), Doc: d})
		}
	}
	return out
}

func (iam *IAM) boundaryDoc(r *Role) (PolicyDoc, bool) {
	if r.BoundaryIn != nil {
		return *r.BoundaryIn, true
	}
	if r.Boundary != "" {
		if d, ok := iam.Policies[r.Boundary]; ok {
			return d, true
		}
	}
	return PolicyDoc{}, false
}

// Trusts reports whether target's AssumeRolePolicyDocument allows caller to call sts:AssumeRole.
// Explicit Deny always beats Allow.
func (iam *IAM) Trusts(target, caller *Role) bool {
	if len(target.Trust.Statement) == 0 {
		return false
	}
	for _, st := range target.Trust.Statement {
		if strings.EqualFold(st.Effect, "Deny") && stmtMatchesAction(st, "sts:AssumeRole") && principalMatches(st.Principal, caller) {
			return false
		}
	}
	for _, st := range target.Trust.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		if !stmtMatchesAction(st, "sts:AssumeRole") {
			continue
		}
		if principalMatches(st.Principal, caller) {
			return true
		}
	}
	return false
}

func principalMatches(p any, caller *Role) bool {
	switch v := p.(type) {
	case string:
		return v == "*" || sameRole(*caller, v)
	case map[string]any:
		aws, ok := v["AWS"]
		if !ok {
			return false
		}
		switch a := aws.(type) {
		case string:
			return awsPrincipalOK(a, caller)
		case []any:
			for _, item := range a {
				if s, ok := item.(string); ok && awsPrincipalOK(s, caller) {
					return true
				}
			}
		}
	}
	return false
}

func awsPrincipalOK(p string, caller *Role) bool {
	if p == "*" || sameRole(*caller, p) {
		return true
	}
	// arn:aws:iam::<acct>:root trusts any role in the same account
	if strings.HasSuffix(p, ":root") {
		acct := accountOf(p)
		cAcct := accountOf(caller.ARN)
		return acct != "" && (cAcct == "" || cAcct == "000000000000" || acct == cAcct)
	}
	return false
}

func accountOf(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) >= 5 {
		return parts[4]
	}
	return ""
}

func denied(docs []NamedDoc, action, resource string) bool {
	for _, nd := range docs {
		for _, st := range nd.Doc.Statement {
			if strings.EqualFold(st.Effect, "Deny") && stmtMatchesAction(st, action) && stmtMatchesResource(st, resource) {
				return true
			}
		}
	}
	return false
}

func allowedBy(docs []NamedDoc, action, resource string) (bool, string) {
	for _, nd := range docs {
		for _, st := range nd.Doc.Statement {
			if strings.EqualFold(st.Effect, "Allow") && stmtMatchesAction(st, action) && stmtMatchesResource(st, resource) {
				return true, nd.Name
			}
		}
	}
	return false, ""
}

func stmtMatchesAction(st Statement, action string) bool {
	a := strings.ToLower(action)
	if len(st.Action) > 0 {
		for _, pat := range st.Action {
			if wildcard(strings.ToLower(pat), a) {
				return true
			}
		}
		return false
	}
	if len(st.NotAction) > 0 {
		for _, pat := range st.NotAction {
			if wildcard(strings.ToLower(pat), a) {
				return false
			}
		}
		return true
	}
	return false
}

func stmtMatchesResource(st Statement, resource string) bool {
	if len(st.Resource) > 0 {
		for _, pat := range st.Resource {
			if wildcard(pat, resource) {
				return true
			}
		}
		return false
	}
	if len(st.NotResource) > 0 {
		for _, pat := range st.NotResource {
			if wildcard(pat, resource) {
				return false
			}
		}
		return true
	}
	return false
}

func wildcard(pat, s string) bool {
	if pat == "*" {
		return true
	}
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) || !strings.HasSuffix(s, parts[len(parts)-1]) {
		return false
	}
	rest := s[len(parts[0]) : len(s)-len(parts[len(parts)-1])]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(rest, mid)
		if i < 0 {
			return false
		}
		rest = rest[i+len(mid):]
	}
	return true
}

func shortPolicy(arn string) string {
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}
