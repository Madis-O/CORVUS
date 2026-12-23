//tf.go  Lightweight Terraform IAM reader
// Reads aws_iam_role, aws_iam_policy, aws_iam_role_policy and aws_iam_role_policy_attachment straight out of .tf files.
// Zero HCL dependency, handles heredocs (<<EOF / <<-EOF) and literal JSON strings.

package cloud

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	reResource = regexp.MustCompile(`resource\s+"(aws_iam_role|aws_iam_policy|aws_iam_role_policy|aws_iam_role_policy_attachment)"\s+"([^"]+)"\s*\{`)
	reAttrStr  = regexp.MustCompile(`(?m)^\s*([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"`)
	reAttrRef  = regexp.MustCompile(`(?m)^\s*([a-zA-Z0-9_]+)\s*=\s*([a-zA-Z0-9_.-]+)\s*$`)
	reHeredoc  = regexp.MustCompile(`(?m)^\s*([a-zA-Z0-9_]+)\s*=\s*<<-?([A-Za-z0-9_]+)\r?\n`)
)

type tfBlock struct {
	kind, id, body, file string
}

func extractTFBlocks(src, file string) []tfBlock {
	var blocks []tfBlock
	for _, loc := range reResource.FindAllStringSubmatchIndex(src, -1) {
		kind := src[loc[2]:loc[3]]
		id := src[loc[4]:loc[5]]
		start := loc[1]
		end := matchBrace(src, start-1)
		if end > start {
			blocks = append(blocks, tfBlock{kind, id, src[start:end], file})
		}
	}
	return blocks
}

func (iam *IAM) applyTFBlocks(blocks []tfBlock) {
	if len(blocks) == 0 {
		return
	}

	roleByTF := map[string]string{}   // tf resource id -> role name
	policyByTF := map[string]string{} // tf resource id -> policy key/arn

	// pass 1: roles and standalone policies across all .tf files
	for _, b := range blocks {
		attrs := parseAttrs(b.body)
		switch b.kind {
		case "aws_iam_role":
			name := attrs["name"]
			if name == "" {
				name = b.id
			}
			roleByTF[b.id] = name
			r := Role{Name: name, ARN: attrs["arn"], Source: b.file}
			if raw := attrs["assume_role_policy"]; raw != "" {
				if d, ok := decodeDoc(json.RawMessage(raw)); ok {
					r.Trust = d
				}
			}
			if bnd := attrs["permissions_boundary"]; bnd != "" {
				r.Boundary = bnd
			}
			iam.AddRole(r)
		case "aws_iam_policy":
			name := attrs["name"]
			if name == "" {
				name = b.id
			}
			key := "arn:aws:iam::000000000000:policy/" + name
			policyByTF[b.id] = key
			if raw := attrs["policy"]; raw != "" {
				if d, ok := decodeDoc(json.RawMessage(raw)); ok {
					iam.Policies[key] = d
				}
			}
		}
	}

	// resolve boundary refs like aws_iam_policy.guard.arn
	for i := range iam.Roles {
		if k, ok := resolveRef(iam.Roles[i].Boundary, "aws_iam_policy", policyByTF); ok {
			iam.Roles[i].Boundary = k
		}
	}

	// pass 2: inline role policies and managed attachments across all .tf files
	for _, b := range blocks {
		attrs := parseAttrs(b.body)
		rname := attrs["role"]
		if resolved, ok := resolveRef(rname, "aws_iam_role", roleByTF); ok {
			rname = resolved
		}
		if rname == "" {
			continue
		}
		switch b.kind {
		case "aws_iam_role_policy":
			pname := attrs["name"]
			if pname == "" {
				pname = b.id
			}
			if raw := attrs["policy"]; raw != "" {
				if d, ok := decodeDoc(json.RawMessage(raw)); ok {
					iam.AddRole(Role{Name: rname, Source: b.file, Inline: []NamedDoc{{Name: "aws_iam_role_policy/" + pname, Doc: d}}})
				}
			}
		case "aws_iam_role_policy_attachment":
			parn := attrs["policy_arn"]
			if resolved, ok := resolveRef(parn, "aws_iam_policy", policyByTF); ok {
				parn = resolved
			}
			if parn != "" {
				iam.AddRole(Role{Name: rname, Source: b.file, Attached: []string{parn}})
			}
		}
	}
}

func resolveRef(val, prefix string, m map[string]string) (string, bool) {
	if !strings.HasPrefix(val, prefix+".") {
		return "", false
	}
	parts := strings.Split(val, ".")
	if len(parts) < 2 {
		return "", false
	}
	v, ok := m[parts[1]]
	return v, ok
}

func parseAttrs(body string) map[string]string {
	out := map[string]string{}
	// heredocs first so quoted strings inside JSON don't collide
	cleaned := body
	for _, loc := range reHeredoc.FindAllStringSubmatchIndex(body, -1) {
		key := body[loc[2]:loc[3]]
		delim := body[loc[4]:loc[5]]
		rest := body[loc[1]:]
		lines := strings.Split(rest, "\n")
		var buf []string
		for _, line := range lines {
			if strings.TrimSpace(line) == delim {
				break
			}
			buf = append(buf, line)
		}
		out[key] = strings.TrimSpace(strings.Join(buf, "\n"))
	}
	for _, m := range reAttrStr.FindAllStringSubmatch(cleaned, -1) {
		if _, exists := out[m[1]]; !exists {
			out[m[1]] = m[2]
		}
	}
	for _, m := range reAttrRef.FindAllStringSubmatch(cleaned, -1) {
		if _, exists := out[m[1]]; !exists {
			out[m[1]] = m[2]
		}
	}
	return out
}

func matchBrace(s string, open int) int {
	depth := 0
	inStr := false
	for i := open; i < len(s); i++ {
		if !inStr {
			if s[i] == '#' || (s[i] == '/' && i+1 < len(s) && s[i+1] == '/') {
				for i < len(s) && s[i] != '\n' {
					i++
				}
				continue
			}
		}
		switch s[i] {
		case '"':
			if i == 0 || s[i-1] != '\\' {
				inStr = !inStr
			}
		case '{':
			if !inStr {
				depth++
			}
		case '}':
			if !inStr {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}
