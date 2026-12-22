# CORVUS Ground-Truth Benchmarks

Unit tests prove individual functions behave. This folder measures real **Recall (TPR)**, **Precision**, **False Positive Rate (FPR)**, **F1**, **Youden's J (`TPR - FPR`)**, exact chain accuracy, and scan speed across the full end-to-end pipeline.

## 1. Built-in 100-case corpus (53 bad, 47 benign traps)

Balanced across 53 clusters with real attack paths (RBAC, workloads, container escapes, control-plane pivots, IMDS, AWS IRSA + Terraform IAM) and 47 benign false-positive traps (Pod Security Admission blocking escapes/IMDS, `NetworkPolicy` blocking public ingress, namespaced `RoleBinding -> ClusterRole`, `resourceNames` scoping, K8s 1.35+ WebSocket exec rules, non-root Linux caps, different nodes, `automountServiceAccountToken: false`).

**Honest caveat:** I wrote these 100 cases alongside the engine, so 100% here is a regression check, not external proof. For external checks, see `PROOF.md` (real k3s 1.37 live validation and BadPods).

```bash
go build -o corvus .
python benchmarks/run_benchmark.py
```

Measured on Windows (Intel Core Ultra 9 386H, Go 1.27):

| Tool | Youden J | Recall | FPR | F1 | TP / FN / FP / TN | Total CLI time (100 runs) |
|---|---|---|---|---|---|---|
| **CORVUS** | **100.0%** | **100.0%** | **0.0%** | **100.0%** | 53 / 0 / 0 / 47 | 1.98s (16.8ms median) |

## 2. In-process speed and memory (zero external DB)

KubeHound needs Docker Compose, MongoDB and JanusGraph to answer graph queries. CORVUS runs in memory in a single Go binary:

```bash
go test -bench . -benchmem ./benchmarks
```

| Benchmark | Time / op | Memory / op | Allocs / op |
|---|---|---|---|
| `lab/choke` (3 doors, 3 chains, `[BLAST]` + `[FIX]` cut solver) | **1.14 ms** | 261 KB | 3,631 |
| `lab/irsa-admin` (K8s YAML + Terraform `.tf` AWS IAM bridge) | **1.04 ms** | 79 KB | 1,009 |
| Full 100-cluster corpus (`corpus/bad` + `corpus/fine`) | **58.7 ms** (0.59 ms/cluster) | 14.1 MB | 147,109 |

## 3. Head-to-head against Trivy and Kubescape

If `trivy` or `kubescape` are on your `PATH`, score them on the exact same 100 YAML clusters with the same Youden's J scorer:

```bash
python benchmarks/run_benchmark.py --compare-tools
```

Save a baseline snapshot and fail CI on any regression:

```bash
python benchmarks/run_benchmark.py --json /tmp/before.json
python benchmarks/run_benchmark.py --compare /tmp/before.json
```
