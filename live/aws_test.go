//aws_test.go  Read-only AWS IRSA trust policy and IAM simulator tests
// Fake aws CLI responses: checks exact :sub match, wildcard StringLike, mismatched SA denial, and simulator decisions.

package live

import (
	"strings"
	"testing"
)

func TestCheckAWSTrust(t *testing.T) {
	trustJSON := func(cond string) string {
		return `{"Role":{"AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[` +
			`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/X"},` +
			`"Action":"sts:AssumeRoleWithWebIdentity"` + cond + `}]}}}`
	}

	for name, tc := range map[string]struct {
		body    string
		sa      string
		allowed bool
	}{
		"exact sub matches": {
			trustJSON(`,"Condition":{"StringEquals":{"oidc.eks.eu-west-1.amazonaws.com/id/X:sub":"system:serviceaccount:web:api"}}`),
			"system:serviceaccount:web:api", true,
		},
		"different sa blocked": {
			trustJSON(`,"Condition":{"StringEquals":{"oidc.eks.eu-west-1.amazonaws.com/id/X:sub":"system:serviceaccount:ci:runner"}}`),
			"system:serviceaccount:web:api", false,
		},
		"StringLike wildcard matches": {
			trustJSON(`,"Condition":{"StringLike":{"oidc.eks.eu-west-1.amazonaws.com/id/X:sub":"system:serviceaccount:web:*"}}`),
			"system:serviceaccount:web:api", true,
		},
		"no sub condition trusts everyone": {
			trustJSON(``),
			"system:serviceaccount:web:api", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			res := checkAWSTrust("arn:aws:iam::123:role/ci", tc.sa, func(args ...string) ([]byte, error) {
				return []byte(tc.body), nil
			})
			if !res.Checked || res.Allowed != tc.allowed {
				t.Errorf("want checked=true allowed=%v, got %+v", tc.allowed, res)
			}
		})
	}
}

func TestSimulateAWS(t *testing.T) {
	okRes := simulateAWS("arn:aws:iam::123:role/ci", []string{"iam:PassRole", "lambda:CreateFunction"}, "*", func(args ...string) ([]byte, error) {
		return []byte(`{"EvaluationResults":[
			{"EvalActionName":"iam:PassRole","EvalDecision":"allowed"},
			{"EvalActionName":"lambda:CreateFunction","EvalDecision":"allowed"}
		]}`), nil
	})
	if !okRes.Checked || !okRes.Allowed {
		t.Fatalf("expected allowed, got %+v", okRes)
	}

	denyRes := simulateAWS("arn:aws:iam::123:role/ci", []string{"iam:PassRole", "lambda:CreateFunction"}, "*", func(args ...string) ([]byte, error) {
		return []byte(`{"EvaluationResults":[
			{"EvalActionName":"iam:PassRole","EvalDecision":"explicitDeny"},
			{"EvalActionName":"lambda:CreateFunction","EvalDecision":"allowed"}
		]}`), nil
	})
	if !denyRes.Checked || denyRes.Allowed || !strings.Contains(denyRes.Reason, "explicitDeny") {
		t.Fatalf("expected explicitDeny block, got %+v", denyRes)
	}
}
