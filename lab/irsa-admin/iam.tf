# iam.tf  The AWS side of lab/irsa-admin
# K8s side looks clean (restricted PSA, automount off, zero K8s RBAC), but the IRSA role has PassRole + Lambda.

resource "aws_iam_role" "ci_deploy" {
  name = "ci-deploy"
  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/DEMO"},
      "Action": "sts:AssumeRoleWithWebIdentity"
    }
  ]
}
EOF
}

resource "aws_iam_role_policy" "ci_deploy_lambda" {
  name = "ci-deploy-lambda"
  role = aws_iam_role.ci_deploy.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
      "Resource": "*"
    }
  ]
}
EOF
}
