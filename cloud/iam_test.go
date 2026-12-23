//iam_test.go  AWS IAM policy evaluation and Terraform parsing
// Explicit Deny beats Allow, PermissionsBoundary caps everything, and Terraform heredocs resolve across resources.

package cloud

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExplicitDenyAndBoundary(t *testing.T) {
	iam := New()
	iam.Policies["arn:aws:iam::111122223333:policy/no-iam"] = PolicyDoc{
		Statement: []Statement{
			{Effect: "Allow", Action: []string{"s3:*", "lambda:*"}, Resource: []string{"*"}},
		},
	}
	r := Role{
		Name:     "ci",
		ARN:      "arn:aws:iam::111122223333:role/ci",
		Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"},
		Inline: []NamedDoc{{
			Name: "deny-iam",
			Doc: PolicyDoc{Statement: []Statement{
				{Effect: "Deny", Action: []string{"iam:*"}, Resource: []string{"*"}},
			}},
		}},
	}
	iam.AddRole(r)
	got, _ := iam.FindRole("ci")
	if ok, _ := iam.Allows(got, "iam:AttachRolePolicy", "*"); ok {
		t.Error("explicit Deny on iam:* must beat AdministratorAccess")
	}
	if ok, _ := iam.Allows(got, "s3:GetObject", "*"); !ok {
		t.Error("s3:GetObject is not denied, should be allowed")
	}

	// now test PermissionsBoundary capping AdministratorAccess
	b := Role{
		Name:     "bounded",
		ARN:      "arn:aws:iam::111122223333:role/bounded",
		Attached: []string{"arn:aws:iam::aws:policy/AdministratorAccess"},
		Boundary: "arn:aws:iam::111122223333:policy/no-iam",
	}
	iam.AddRole(b)
	gb, _ := iam.FindRole("bounded")
	if ok, _ := iam.Allows(gb, "iam:PassRole", "*"); ok {
		t.Error("permissions boundary only allows s3/lambda, must block iam:PassRole")
	}
	if ok, _ := iam.Allows(gb, "lambda:CreateFunction", "*"); !ok {
		t.Error("boundary allows lambda:*, should allow lambda:CreateFunction")
	}
}

func TestTerraformLoad(t *testing.T) {
	const tf = `
resource "aws_iam_role" "ci_deploy" {
  name = "ci-deploy"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Principal": {"Federated": "oidc"}, "Action": "sts:AssumeRoleWithWebIdentity"}]
}
EOF
}

resource "aws_iam_role_policy" "ci_inline" {
  name = "ci-lambda-deploy"
  role = aws_iam_role.ci_deploy.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}
  ]
}
EOF
}

resource "aws_iam_role" "prod_admin" {
  name = "prod-admin"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"}]
}
EOF
}

resource "aws_iam_role_policy_attachment" "prod_adm_attach" {
  role       = aws_iam_role.prod_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "iam.tf"), []byte(tf), 0o600); err != nil {
		t.Fatal(err)
	}
	iam, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ci, ok := iam.FindRole("arn:aws:iam::123456789012:role/ci-deploy")
	if !ok {
		t.Fatalf("didnt find ci-deploy role in %+v", iam.Roles)
	}
	if ok, _ := iam.Allows(ci, "iam:PassRole", "*"); !ok {
		t.Error("expected ci-deploy to allow iam:PassRole from inline Terraform policy")
	}
	adm, ok := iam.FindRole("prod-admin")
	if !ok {
		t.Fatal("didnt find prod-admin")
	}
	if ok, _ := iam.Allows(adm, "iam:CreateUser", "*"); !ok {
		t.Error("expected prod-admin to have AdministratorAccess")
	}
	if !iam.Trusts(adm, ci) {
		t.Error("prod-admin trusts account root, should trust ci-deploy")
	}
}

func TestTerraformCrossFileAndTrustDeny(t *testing.T) {
	dir := t.TempDir()
	const rolesTF = `
resource "aws_iam_role" "worker" {
  # comment with stray brace } should not break parser
  name = "worker-role"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"},
    {"Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::123456789012:role/blocked"}, "Action": "sts:AssumeRole"}
  ]
}
EOF
}
`
	const attachTF = `
resource "aws_iam_role_policy_attachment" "worker_admin" {
  role       = aws_iam_role.worker.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
`
	if err := os.WriteFile(filepath.Join(dir, "roles.tf"), []byte(rolesTF), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attach.tf"), []byte(attachTF), 0o600); err != nil {
		t.Fatal(err)
	}
	iam, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	w, ok := iam.FindRole("worker-role")
	if !ok {
		t.Fatal("worker-role not found")
	}
	if ok, _ := iam.Allows(w, "iam:CreateUser", "*"); !ok {
		t.Error("expected cross-file attachment to grant AdministratorAccess")
	}
	blocked := &Role{Name: "blocked", ARN: "arn:aws:iam::123456789012:role/blocked"}
	if iam.Trusts(w, blocked) {
		t.Error("explicit Deny in AssumeRolePolicyDocument must beat Allow")
	}
	allowed := &Role{Name: "other", ARN: "arn:aws:iam::123456789012:role/other"}
	if !iam.Trusts(w, allowed) {
		t.Error("non-denied role in same account should be trusted")
	}
}
