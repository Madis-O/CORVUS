//aws_test.go  K8s IRSA -> AWS IAM escalation and guardrail tests
// Checks that explicit Deny and PermissionsBoundary actually stop escalation to cloud-admin.

package hops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/k8s"
)

func TestAWSGuardrails(t *testing.T) {
	const k8sYAML = `
{kind: Pod, apiVersion: v1, metadata: {name: api, namespace: web, labels: {app: api}}, spec: {serviceAccountName: api, automountServiceAccountToken: false, containers: [{name: c, image: nginx}]}}
---
{kind: Service, apiVersion: v1, metadata: {name: api, namespace: web}, spec: {type: LoadBalancer, selector: {app: api}, ports: [{port: 80}]}}
---
{kind: ServiceAccount, apiVersion: v1, metadata: {name: api, namespace: web, annotations: {eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/api-role}}}
`
	for name, tc := range map[string]struct {
		tf        string
		wantAdmin bool
	}{
		"unbounded admin reaches cloud-admin": {`
resource "aws_iam_role" "api" { name = "api-role" }
resource "aws_iam_role_policy_attachment" "a" { role = aws_iam_role.api.name; policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess" }
`, true},
		"explicit deny blocks escalation": {`
resource "aws_iam_role" "api" { name = "api-role" }
resource "aws_iam_role_policy" "p" {
  name = "mixed"
  role = aws_iam_role.api.name
  policy = <<EOF
{"Statement": [
  {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"},
  {"Effect": "Deny", "Action": "iam:*", "Resource": "*"}
]}
EOF
}
`, false},
		"permissions boundary blocks passrole": {`
resource "aws_iam_policy" "guard" {
  name = "s3-only"
  policy = <<EOF
{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
EOF
}
resource "aws_iam_role" "api" {
  name = "api-role"
  permissions_boundary = aws_iam_policy.guard.arn
}
resource "aws_iam_role_policy_attachment" "a" {
  role = aws_iam_role.api.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "k8s.yaml"), []byte(k8sYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			// replace ; with newline for clean tf lines
			tf := strings.ReplaceAll(tc.tf, "; ", "\n")
			if err := os.WriteFile(filepath.Join(dir, "iam.tf"), []byte(tf), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := k8s.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			g := Build(c)
			reach := g.Reach("pod/web/api")
			gotAdmin := Worst(reach) == cloudAdmin
			if gotAdmin != tc.wantAdmin {
				t.Errorf("want cloud-admin=%v, got worst=%q reach=%v", tc.wantAdmin, Worst(reach), reach)
			}
		})
	}
}
