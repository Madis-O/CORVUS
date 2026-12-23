//aws.go  Read-only AWS IAM trust policy + IAM Policy Simulator verification
// Uses `aws iam get-role` and `aws iam simulate-principal-policy` under the operator's own read-only credentials.
// Never calls sts:AssumeRole, never acts as the service account's identity. Results are labeled LIKELY (not PROVEN)
// because the IAM simulator can miss org-level SCPs or runtime context conditions.

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

const awsTimeout = 30 * time.Second

type awsRunner func(args ...string) ([]byte, error)

func runAWS(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), awsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "aws", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("aws %s timed out after %s", strings.Join(args[:min(2, len(args))], " "), awsTimeout)
		}
		return nil, fmt.Errorf("aws %s: %s (%w)", strings.Join(args[:min(2, len(args))], " "), firstLine(string(out)), err)
	}
	return out, nil
}

// TrustResult reports whether an AWS IAM role's AssumeRolePolicyDocument allows a K8s ServiceAccount via IRSA.
type TrustResult struct {
	Checked bool
	Allowed bool
	Reason  string
	Err     string
}

// SimResult reports what AWS IAM simulate-principal-policy decided for a set of actions on a role ARN.
type SimResult struct {
	Checked bool
	Allowed bool
	Reason  string
	Err     string
}

// CheckAWSTrust reads the role's AssumeRolePolicyDocument (get-role) and checks if saUser can assume it via WebIdentity.
func CheckAWSTrust(roleARN, saUser string) TrustResult {
	return checkAWSTrust(roleARN, saUser, runAWS)
}

func checkAWSTrust(roleARN, saUser string, run awsRunner) TrustResult {
	name := awsRoleName(roleARN)
	if name == "" {
		return TrustResult{Err: "empty role ARN"}
	}
	raw, err := run("iam", "get-role", "--role-name", name, "--output", "json")
	if err != nil {
		return TrustResult{Err: err.Error()}
	}
	var resp struct {
		Role struct {
			AssumeRolePolicyDocument json.RawMessage `json:"AssumeRolePolicyDocument"`
		} `json:"Role"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return TrustResult{Err: err.Error()}
	}
	doc, err := parseTrustDoc(resp.Role.AssumeRolePolicyDocument)
	if err != nil {
		return TrustResult{Err: err.Error()}
	}
	allowed, reason := evalIRSATrust(doc, saUser)
	return TrustResult{Checked: true, Allowed: allowed, Reason: reason}
}

// SimulateAWS runs `aws iam simulate-principal-policy` for the given role ARN and actions.
func SimulateAWS(roleARN string, actions []string, resource string) SimResult {
	return simulateAWS(roleARN, actions, resource, runAWS)
}

func simulateAWS(roleARN string, actions []string, resource string, run awsRunner) SimResult {
	if roleARN == "" || len(actions) == 0 {
		return SimResult{Err: "missing role ARN or actions"}
	}
	args := []string{"iam", "simulate-principal-policy", "--policy-source-arn", roleARN, "--action-names"}
	args = append(args, actions...)
	if resource != "" && resource != "*" {
		args = append(args, "--resource-arns", resource)
	}
	args = append(args, "--output", "json")

	raw, err := run(args...)
	if err != nil {
		return SimResult{Err: err.Error()}
	}
	var resp struct {
		EvaluationResults []struct {
			EvalActionName string `json:"EvalActionName"`
			EvalDecision   string `json:"EvalDecision"`
		} `json:"EvaluationResults"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return SimResult{Err: err.Error()}
	}
	if len(resp.EvaluationResults) == 0 {
		return SimResult{Err: "simulator returned 0 evaluation results"}
	}
	for _, r := range resp.EvaluationResults {
		if r.EvalDecision != "allowed" {
			return SimResult{
				Checked: true,
				Allowed: false,
				Reason:  fmt.Sprintf("AWS IAM simulator: %s on %s", r.EvalDecision, r.EvalActionName),
			}
		}
	}
	return SimResult{
		Checked: true,
		Allowed: true,
		Reason:  fmt.Sprintf("AWS IAM simulator: allowed (%s)", strings.Join(actions, ", ")),
	}
}

type trustDoc struct {
	Statement []trustStmt `json:"Statement"`
}

type trustStmt struct {
	Effect    string                    `json:"Effect"`
	Principal any                       `json:"Principal"`
	Action    any                       `json:"Action"`
	Condition map[string]map[string]any `json:"Condition"`
}

func parseTrustDoc(raw json.RawMessage) (trustDoc, error) {
	var d trustDoc
	if err := json.Unmarshal(raw, &d); err == nil && len(d.Statement) > 0 {
		return d, nil
	}
	// AWS IAM sometimes returns URL-encoded JSON as a string
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && s != "" {
		if unesc, err := url.QueryUnescape(s); err == nil {
			s = unesc
		}
		if err := json.Unmarshal([]byte(s), &d); err == nil {
			return d, nil
		}
	}
	return trustDoc{}, fmt.Errorf("could not parse AssumeRolePolicyDocument")
}

func evalIRSATrust(doc trustDoc, saUser string) (bool, string) {
	// Explicit Deny always wins
	for _, st := range doc.Statement {
		if strings.EqualFold(st.Effect, "Deny") && stmtHasWebIdentity(st.Action) && condMatchesSub(st.Condition, saUser) {
			return false, "trust policy explicitly denies " + saUser
		}
	}
	for _, st := range doc.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		if !stmtHasWebIdentity(st.Action) || !hasFederatedPrincipal(st.Principal) {
			continue
		}
		if !hasSubCondition(st.Condition) {
			return true, "trust policy allows any serviceaccount on OIDC provider (missing :sub condition)"
		}
		if condMatchesSub(st.Condition, saUser) {
			return true, "trust policy allows " + saUser
		}
	}
	return false, "trust policy does not allow " + saUser
}

func stmtHasWebIdentity(act any) bool {
	check := func(s string) bool {
		low := strings.ToLower(s)
		return low == "*" || low == "sts:*" || low == "sts:assumerolewithwebidentity"
	}
	switch v := act.(type) {
	case string:
		return check(v)
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && check(s) {
				return true
			}
		}
	}
	return false
}

func hasFederatedPrincipal(p any) bool {
	switch v := p.(type) {
	case string:
		return v == "*"
	case map[string]any:
		if _, ok := v["Federated"]; ok {
			return true
		}
	}
	return false
}

func hasSubCondition(cond map[string]map[string]any) bool {
	for _, kv := range cond {
		for k := range kv {
			if strings.HasSuffix(k, ":sub") || k == "sub" {
				return true
			}
		}
	}
	return false
}

func condMatchesSub(cond map[string]map[string]any, saUser string) bool {
	if !hasSubCondition(cond) {
		return true
	}
	for op, kv := range cond {
		isLike := strings.Contains(strings.ToLower(op), "like")
		for k, val := range kv {
			if !strings.HasSuffix(k, ":sub") && k != "sub" {
				continue
			}
			for _, pat := range toStrings(val) {
				if isLike {
					if wildMatch(pat, saUser) {
						return true
					}
				} else if pat == saUser {
					return true
				}
			}
		}
	}
	return false
}

func toStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func wildMatch(pat, s string) bool {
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

func awsRoleName(arn string) string {
	arn = strings.TrimPrefix(strings.TrimSpace(arn), "cloud/aws ")
	arn = strings.TrimPrefix(arn, "aws ")
	if i := strings.LastIndex(arn, ":role/"); i >= 0 {
		name := arn[i+len(":role/"):]
		if j := strings.LastIndex(name, "/"); j >= 0 {
			name = name[j+1:]
		}
		return name
	}
	return arn
}
