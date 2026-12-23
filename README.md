# CORVUS

[![CI](https://github.com/Madis-O/CORVUS/actions/workflows/ci.yml/badge.svg)](https://github.com/Madis-O/CORVUS/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

My own Kubernetes + cloud attack path prover written in Go. Started this for the same reason I built [TYTO](https://github.com/Madis-O/TYTO) (my Linux IDS based on that whole ass owl) and [CVEngine](https://github.com/Madis-O/CVEngine): I sit in a SOC doing triage ALL day and scanners LOVE dumping 400 static warnings on you when 95% of em go nowhere (mainly firewalls smh). CORVUS reads your cluster YAML (or a live cluster) plus any AWS IAM JSON or Terraform `.tf` sitting next to it, maps the shortest real route from an exposed door to the worst thing behind it, checks every hop read-only against the real API server so noise gets dropped, tells you the smallest fix that kills the chain, and shows you which hops your SOC would've missed completely. 'Sides this is a portfolio project as I wanna do Cloud Sec Engineer.

Same deal as [HEPHAESTUS](https://github.com/Madis-O/HEPHAESTUS): don't trust static guesses until they're checked against the real thing. Single Go binary, zero Neo4j/MongoDB/JanusGraph stack to babysit.

Want rawdogged terminal output instead of just some bumass claims ?? Check **[PROOF.md](PROOF.md)** for unedited runs and **[benchmarks/README.md](benchmarks/README.md)** for the full benchmark suite and repro scripts.

## Benchmarks & Reality Checks

**Read this first:** the 100 clusters in `corpus/` (53 real chains, 47 hard false-positive traps) were written alongside the engine. Sooo treat that score as a regression gate, not really independent proof. External checks against a real k3s 1.37 cluster and BishopFox's BadPods are right below it. (same shit as CVEngine I know I know)

| Suite | Result | Speed / Footprint | Notes |
|---|---|---|---|
| Built-in corpus (100 clusters: 53 bad, 47 benign traps) | **100.0% Youden's J** (53 TP / 0 FN / 0 FP / 47 TN) | **58.7 ms** total in-process (0.59 ms/cluster, 16.5 ms median CLI) | Zero external DB, 100/100 exact chain match |
| Live k3s 1.37 parity (88 corpus clusters applied & read back) | **87 / 88 identical** | Live `--live` read | The 1 diff was a pod CORVUS predicted admission would reject, and k3s rejected it |
| [BadPods](https://github.com/BishopFox/badPods) (external) | **8 / 8 right** | Static scan | Flags the 4 real node-escape pods, stays quiet on the other 4 |
| Live k3s audit log check | Verified real verb behavior | Real k3s audit log | Modern `kubectl exec` (WebSockets) logs as `get`, not `create`, so `rules` and `verify-audit` watch both |

Run the corpus benchmark yourself (or pass `--compare-tools` if you have `trivy` or `kubescape` on your `PATH` to score them head-to-head on the exact same 100 clusters):

```bash
go build -o corvus .
python benchmarks/run_benchmark.py
go test -bench . -benchmem ./benchmarks
```

## What it does

You hand it a folder of k8s YAML (or point it straight at a cluster) plus any Terraform `.tf` or AWS IAM JSON sitting next to it. CORVUS maps how someone gets from an exposed pod to cluster-admin, the node, all your secrets, or a cloud role, checks every hop read-only against the real thing, and tells you the smallest fix and what your SOC would miss.

- 25 attack tricks with MITRE ATT&CK IDs across pods (`token`, `exec`, `ephemeral`, `podpatch`, `runpod`, `workload`), node escapes (`escape`, `privpod`, `node`, `nodeproxy`), keys/RBAC (`secret`, `plant`, `tokenreq`, `impersonate`, `csr`, `admin`, `bind`, `escalate`, `webhook`), and cloud (`cloud`, `imds`, `aws-admin`, `aws-privesc`, `aws-assume`, `aws-secrets`)
- Knows when to shut up: respects Pod Security Admission, `NetworkPolicy` CIDRs/excepts (and catches `hostNetwork: true` skipping em), namespaced RoleBindings, `resourceNames`, aggregated ClusterRoles, non-root caps, K8s 1.35+ WebSocket exec rules, and AWS explicit `Deny` + `PermissionsBoundary`
- Bridges k8s IRSA straight into local Terraform `.tf` and AWS IAM JSON (`PassRole` + Lambda/EC2/ECS/Glue, `AttachRolePolicy`, `AssumeRole`, Secrets Manager/SSM, `AdministratorAccess`)
- `corvus prove` checks every hop read-only with zero mutations (`SubjectAccessReview`, `--dry-run=server --as=<sa>` through PSA/Kyverno/Gatekeeper/CEL, live pod/token/node co-location, OCI image layer scan for `/bin/sh` to catch distroless pods without exec, and AWS `get-role` + `simulate-principal-policy`)
- Splits confidence honestly instead of calling everything proven: `[PROVEN]` for live k8s API proof, `[LIKELY]` for image scans and AWS IAM simulation, and blocked hops get dropped
- `[BLAST]`, `[FIX]` (cuts each fix and re-searches so there's no bypass around it), `[REVOKE]` (catches resurrected Secret tokens), and `[CHECK]` (catches stale pods still holding a token after a YAML "fix")
- `corvus rules` spits out tailored Falco, Cilium Tetragon and k8s audit policies, `verify-audit` grades a real `audit.jsonl` against em, and `patch` writes CEL `ValidatingAdmissionPolicy`, PSA, IMDS `NetworkPolicy` YAML and reviewable `kubectl` commands
- Exports `.json`, `.md`, offline `.html`, and `.sarif`, with `--baseline` + `--fail` CI gates, live cluster `diff`, stripped `snapshot`, arrow-key TUI menu, crow-purple `dark`/`light`/`mono` themes, and a read-only MCP server like [CVEngine](https://github.com/Madis-O/CVEngine)

No passwords-in-env-vars tracing YET and custom admission webhooks only get caught when you run `--ask` or `prove` against the real cluster.

### What it looks like

```text
[MAYBE] #1  pod/web/public-api -> cluster-admin  4 hops
  door  : NodePort service/web/public-api
  hop 1 : token     pod/web/public-api -> sa/web/public-api
          token is mounted in the pod  lab/ci-leak/web.yaml:8
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 2 : exec      sa/web/public-api -> pod/ci/runner
          create pods/exec from rolebinding/ci/api-debug  lab/ci-leak/ci.yaml:27
          look for get or create pods/exec in ci by system:serviceaccount:web:public-api  T1609
  hop 3 : token     pod/ci/runner -> sa/ci/runner
          token is mounted in the pod  lab/ci-leak/ci.yaml:8
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 4 : admin     sa/ci/runner -> cluster-admin
          * on * from clusterrolebinding/runner-admin  lab/ci-leak/ci.yaml:34
          look for anything its app never does, by system:serviceaccount:ci:runner  T1078
  seen  : audit log sees 2 of 4 hops, first one at hop 2

[BLAST] if this falls, what falls with it  biggest first
  • pod/web/public-api  everything, it gets to cluster-admin

[FIX] pick one  searched again after it, 0 of 1 chains left
  • stop mounting the token in pod/ci/runner
  • stop mounting the token in pod/web/public-api
  • take * on * away from clusterrolebinding/runner-admin, give it only what it needs
  • take create pods/exec away from rolebinding/ci/api-debug

[WATCH] fix first, then put an alert here  the audit log misses the first hop
  • pod/web/public-api, reading a file inside the pod, needs something on the node like Falco
      app never talks to k8s -> any read is weird, look at every hit
      app needs its token -> leave the app itself out of the rule, or you drown in false positives

1 door, 1 chain, 1 all the way to cluster-admin
```

## Platforms

- **Windows:** built, tested, and benchmarked live (CI tested too).
- **Linux & macOS:** pure Go stdlib + `yaml/v3`, `go vet` and full test suite run in CI on all 3 OSes.

## Install & Run

Needs Go 1.27+. Optional: `kubectl` for `--ask`/`--live`/`prove`, and `aws` CLI (read-only operator creds) if you want AWS trust + IAM Policy Simulator checks inside `prove`.

```bash
git clone https://github.com/Madis-O/CORVUS.git
cd CORVUS
go build -o corvus .

# updating later (works on Windows, macOS, Linux)
./corvus update --check
./corvus update
```

### Quick start

```bash
./corvus                                       # interactive arrow-key menu
./corvus run lab/choke                         # 3 public apps, 3 tricks, 1 choke-point fix
./corvus run lab/irsa-admin                    # k8s + Terraform AWS IAM -> cloud-admin
./corvus run ./infra                           # scan your own yaml (+ optional .tf / iam .json)
./corvus run ./infra --from pod/web/shop       # assume-breach mode from any internal pod or SA

# Live cluster checks (read-only, zero mutations; you always name the context yourself)
./corvus prove my-cluster                      # read live cluster + prove every hop (PROVEN / LIKELY / BLOCKED)
./corvus prove ./infra my-cluster              # verify yaml chains against a real cluster, drops false positives
./corvus run ./infra --ask my-cluster          # lighter live RBAC + pod check on yaml
./corvus diff ./infra --live my-cluster        # catch drift (what someone clicked together at 3 AM)
./corvus snapshot my-cluster cluster.json      # stripped cluster map to scan offline later

# SOC rules, audit grading & hardening patches
./corvus rules ./infra ./alerts                # writes falco.yaml, tetragon.yaml, audit-policy.yaml
./corvus verify-audit ./infra ./audit.jsonl    # grade a real k8s audit log against every observable hop
./corvus patch ./infra ./hardening             # writes CEL ValidatingAdmissionPolicy, PSA, NetworkPolicy + commands.sh
```

### CI / Pipeline gating

```bash
./corvus run ./infra --out old.json
./corvus run ./infra --baseline old.json --fail new --out report.sarif,report.html,report.md
./corvus prove ./infra my-cluster --fail likely --out report.sarif
```

Exit codes: `0` clean, `1` runtime error, `2` bad flags/usage, `3` policy gate triggered (`--fail`).

## MCP Server (For AI Agents & Coding Assistants)

Same pattern as [CVEngine](https://github.com/Madis-O/CVEngine) and [HEPHAESTUS](https://github.com/Madis-O/HEPHAESTUS): zero-dependency STDIO MCP server (`corvus mcp`). Strictly `readOnlyHint: true`, zero network listener, only reads local YAML/Terraform, never touches a live cluster.

```bash
claude mcp add corvus -- /path/to/corvus mcp
```

Or drop it into `.cursor/mcp.json` / Claude Desktop:

```json
{
  "mcpServers": {
    "corvus": {
      "command": "/path/to/corvus",
      "args": ["mcp"]
    }
  }
}
```

| Tool | Inputs | What it returns |
|---|---|---|
| `scan_manifests` | `path`, `from?` | Full attack paths, blast radius, verified fixes, revoke warnings and audit blind spots |
| `new_chains` | `path`, `baseline` | Marks only new or shorter chains opened compared to an older CORVUS JSON report |
| `suggest_patches` | `path`, `from?` | Minimal fix list plus generated CEL/PSA/NetworkPolicy YAML and reviewable `kubectl` commands |

## Package Layout

One folder per job:

| Path | What it does |
|---|---|
| `k8s/` | YAML reader, RBAC evaluator, `NetworkPolicy` CIDR/selector engine, exposure doors, PSA levels |
| `cloud/` | Pure-Go AWS IAM policy evaluator (explicit `Deny` + `PermissionsBoundary`) and Terraform `.tf` reader |
| `hops/` | 25 attacker tricks (one small file per trick) + MITRE ATT&CK map + crown ranking |
| `graph/` | In-memory attack graph, BFS pathfinder, blast radius reachability, minimal-cut fix solver |
| `live/` | Read-only cluster client: `SubjectAccessReview`, `--dry-run=server` admission probes, live pod/token/node state, OCI v2 image shell scanner, AWS trust + IAM simulator |
| `scan/` | Orchestrates loading, graph build, live verification (`PROVEN` / `LIKELY` / `PARTIAL` / `MAYBE`), and fix planning |
| `rules/` | Generates Falco rules, Cilium Tetragon `TracingPolicy` YAML, K8s Audit Policies, and grades real `audit.jsonl` files |
| `patch/` | Generates CEL `ValidatingAdmissionPolicy`, PSA namespace labels, IMDS `NetworkPolicy` YAML, and reviewable `kubectl` commands |
| `report/` | JSON, Markdown, single-file offline HTML, SARIF 2.1.0 exporters and `--baseline` diffing |
| `mcp/` | Zero-dependency read-only STDIO MCP server |
| `update/` | Cross-platform self-updater (`corvus update` / `--check`) with Windows `.exe` rename-dance |
| `sink/` & `ui/` | Terminal card formatting, crow-purple WCAG themes (`dark`/`light`/`mono`), `NO_COLOR`, and arrow-key TUI menu |
| `lab/` & `corpus/` | 7 playable broken labs + 100 ground-truth benchmark clusters (53 bad, 47 benign traps) |
| `benchmarks/` | Ground-truth Youden's J runner (`--compare-tools` for Trivy/Kubescape) and Go in-process speed benchmarks |

## Running Tests

```bash
go test -count=1 ./...
python benchmarks/run_benchmark.py
```

## Yet Another Heads Up

- Helm or Kustomize? Render it to plain YAML first (`helm template` / `kubectl kustomize`), CORVUS stops loudly on template syntax instead of quietly missing half your cluster.
- `no chains` doesn't mean you're bulletproof, just nothing CORVUS knows. Passwords in env vars and custom runtime app bugs aren't modeled yet.
- `corvus prove` is 100% read-only (uses `--dry-run=server`, OCI registry pulls, and AWS `get-role` / `simulate-principal-policy`), so nothing gets modified on your cluster. Still, treat `LIKELY` honestly: AWS IAM simulator can miss org SCPs, and OCI image scans can't see binaries injected at runtime.
- `corvus snapshot` strips env, args and secret values, but it's still a map of your cluster's layout, so don't commit it.
- Don't deploy anything from `lab/` or `corpus/` anywhere you care about.

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>
