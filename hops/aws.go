//aws.go  Cloud role -> AWS IAM escalation, role assumption, secrets, or full account admin
// Bridges Kubernetes IRSA directly into AWS IAM policies (Terraform .tf or AWS JSON dumps).

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func awsIAM(c *k8s.Cluster) []graph.Edge {
	if c.AWS == nil || len(c.AWS.Roles) == 0 {
		return nil
	}
	var out []graph.Edge
	for i := range c.AWS.Roles {
		r := &c.AWS.Roles[i]
		from := "cloud/aws " + r.ARN
		add := func(to, how, why, fix, ctEvent string) {
			out = append(out, graph.Edge{
				From:  from,
				To:    to,
				How:   how,
				Src:   r.Source,
				Why:   why,
				Fix:   []string{fix},
				Look:  "CloudTrail: " + ctEvent + " by " + r.ARN,
				Blind: true,
			})
		}

		// 1. direct full AWS account admin
		if ok, via := c.AWS.Allows(r, "iam:CreateUser", "*"); ok {
			if ok2, _ := c.AWS.Allows(r, "sts:AssumeRole", "*"); ok2 {
				if ok3, _ := c.AWS.Allows(r, "s3:GetObject", "*"); ok3 {
					add(cloudAdmin, "aws-admin",
						"role has full AWS admin via "+via,
						"drop "+via+" from AWS role "+r.Name+" and scope it down",
						"any privileged API call")
					continue
				}
			}
		}

		// 2. single-action IAM privilege escalation primitives (IAM-Vulnerable / Rhino catalog)
		type privesc struct {
			action, res, why, ct string
		}
		singles := []privesc{
			{"iam:AttachRolePolicy", r.ARN, "can attach AdministratorAccess to itself", "AttachRolePolicy"},
			{"iam:PutRolePolicy", r.ARN, "can write an inline *:* policy onto itself", "PutRolePolicy"},
			{"iam:CreatePolicyVersion", "*", "can create a new default *:* version of a managed policy", "CreatePolicyVersion"},
			{"iam:SetDefaultPolicyVersion", "*", "can roll a managed policy back to an older privileged version", "SetDefaultPolicyVersion"},
			{"iam:UpdateAssumeRolePolicy", "*", "can rewrite another role's trust policy to assume it", "UpdateAssumeRolePolicy"},
		}
		for _, p := range singles {
			if ok, via := c.AWS.Allows(r, p.action, p.res); ok {
				add(cloudAdmin, "aws-privesc",
					p.action+" via "+via+" ("+p.why+")",
					"remove "+p.action+" from "+via+" on AWS role "+r.Name+" (or add a permissions boundary)",
					p.ct)
				break
			}
		}

		// 3. PassRole + compute execution escalation (Lambda / EC2 / ECS / Glue)
		if okPass, viaPass := c.AWS.Allows(r, "iam:PassRole", "*"); okPass {
			type combo struct {
				act1, act2, why, ct string
			}
			combos := []combo{
				{"lambda:CreateFunction", "lambda:InvokeFunction", "iam:PassRole + Lambda create/invoke executes code as a privileged role", "CreateFunction + Invoke"},
				{"ec2:RunInstances", "", "iam:PassRole + ec2:RunInstances launches an EC2 instance with a privileged instance profile", "RunInstances"},
				{"ecs:RegisterTaskDefinition", "ecs:RunTask", "iam:PassRole + ECS RunTask runs a container as a privileged task role", "RegisterTaskDefinition + RunTask"},
				{"glue:CreateDevEndpoint", "", "iam:PassRole + glue:CreateDevEndpoint spawns an endpoint with a privileged role", "CreateDevEndpoint"},
			}
			for _, cb := range combos {
				ok1, via1 := c.AWS.Allows(r, cb.act1, "*")
				ok2 := cb.act2 == ""
				if !ok2 {
					ok2, _ = c.AWS.Allows(r, cb.act2, "*")
				}
				if ok1 && ok2 {
					via := viaPass
					if via1 != viaPass {
						via = viaPass + " + " + via1
					}
					add(cloudAdmin, "aws-privesc",
						cb.why+" (via "+via+")",
						"scope iam:PassRole to a single role ARN in "+viaPass+" on AWS role "+r.Name,
						"PassRole + "+cb.ct)
					break
				}
			}
		}

		// 4. sts:AssumeRole -> another IAM role that trusts this one
		for j := range c.AWS.Roles {
			if i == j {
				continue
			}
			target := &c.AWS.Roles[j]
			if ok, via := c.AWS.Allows(r, "sts:AssumeRole", target.ARN); ok && c.AWS.Trusts(target, r) {
				add("cloud/aws "+target.ARN, "aws-assume",
					"sts:AssumeRole via "+via+" and "+target.Name+" trusts "+r.Name,
					"tighten AssumeRolePolicyDocument on AWS role "+target.Name+" or drop sts:AssumeRole from "+via,
					"AssumeRole -> "+target.Name)
			}
		}

		// 5. cloud secrets read (Secrets Manager / SSM Parameter Store)
		for _, s := range []struct{ act, ct string }{
			{"secretsmanager:GetSecretValue", "GetSecretValue"},
			{"ssm:GetParameter", "GetParameter"},
		} {
			if ok, via := c.AWS.Allows(r, s.act, "*"); ok {
				add(cloudSecrets, "aws-secrets",
					s.act+" on * via "+via,
					"scope "+s.act+" to specific secret ARNs in "+via+" on AWS role "+r.Name,
					s.ct)
				break
			}
		}
	}
	return out
}

// normalizeAWS ensures K8s SA cloud annotations link to the exact loaded IAM Role ARN
// even when Terraform didn't spell out the 12-digit AWS account ID.
func resolveAWSNode(c *k8s.Cluster, role string) string {
	if c.AWS == nil {
		return "cloud/" + role
	}
	if r, ok := c.AWS.FindRole(role); ok {
		return "cloud/aws " + r.ARN
	}
	return "cloud/" + role
}
