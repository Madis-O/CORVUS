# CORVUS Proof

Unedited terminal runs and real cluster checks. No marketing slides, just what actually came out of the binary.

## 1. Ground-truth corpus + speed

```text
$ python benchmarks/run_benchmark.py
Tool                    Youden J   Recall     FPR       F1      TP/FN/FP/TN     Time
------------------------------------------------------------------------------------
CORVUS                    100.0%   100.0%    0.0%   100.0%        53/0/0/47    1.98s

CORVUS exact chain match: 100/100  (median 16.81ms, p95 18.36ms per CLI run)
```

```text
$ go test -bench . -benchmem ./benchmarks
goos: windows
goarch: amd64
pkg: github.com/Madis-O/CORVUS/benchmarks
cpu: Intel(R) Core(TM) Ultra 9 386H
BenchmarkLabChoke-16        	     901	   1138045 ns/op	  261627 B/op	    3631 allocs/op
BenchmarkLabIRSAAdmin-16    	    1054	   1040590 ns/op	   78925 B/op	    1009 allocs/op
BenchmarkFullCorpus-16      	      18	  58665950 ns/op	14062463 B/op	  147109 allocs/op
PASS
```

## 2. Live k3s 1.37 reality checks

- **YAML vs live cluster parity:** applied 88 corpus clusters onto a real throwaway k3s 1.37 cluster and had CORVUS read the live cluster back (`--live`). 87 matched YAML identically; the 1 difference was a pod CORVUS predicted k8s admission would refuse, and k3s refused it.
- **BadPods (BishopFox):** flagged the 4 manifests with real node escape paths, stayed quiet on the 4 without one.
- **Audit log check:** tested `kubectl exec` against a real k3s audit log. Modern `kubectl exec` (WebSockets) shows up as verb `get`, not `create`, so `corvus rules` and `corvus verify-audit` check both `get` and `create`.
- **Stale pod & resurrected Secret checks:** tested live on k3s:
  - Editing `automountServiceAccountToken: false` leaves the token in the running pod until rollout restart (`[CHECK]` catches it).
  - Deleting a `kubernetes.io/service-account-token` Secret kills a stolen copy within ~20s, but re-applying the exact same YAML brings the exact same JWT back to life (`[REVOKE]` warns you).

## 3. Multi-path choke point (`lab/choke`)

Three public apps, three different attack vectors (`exec`, `runpod`, `secret`), one verified fix that kills all three:

```text
$ ./corvus run lab/choke

[MAYBE] #1  pod/web/shop -> cluster-admin  3 hops
  door  : NodePort service/web/shop
  hop 1 : token     pod/web/shop -> sa/web/shop
          token is mounted in the pod  lab/choke/choke.yaml:32
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 2 : runpod    sa/web/shop -> sa/ci/runner
          create pods from rolebinding/ci/shop-make-pods  lab/choke/choke.yaml:111
          look for create pods in ci by system:serviceaccount:web:shop  T1610
  hop 3 : admin     sa/ci/runner -> cluster-admin
          * on * from clusterrolebinding/runner-admin  lab/choke/choke.yaml:85
          look for anything its app never does, by system:serviceaccount:ci:runner  T1078
  seen  : audit log sees 2 of 3 hops, first one at hop 2

[MAYBE] #2  pod/web/api -> cluster-admin  3 hops
  door  : NodePort service/web/api
  hop 1 : token     pod/web/api -> sa/web/api
          token is mounted in the pod  lab/choke/choke.yaml:51
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 2 : secret    sa/web/api -> sa/ci/runner
          get secrets from rolebinding/ci/api-read-secrets, token is in runner-token  lab/choke/choke.yaml:124
          look for get secrets in ci by system:serviceaccount:web:api  T1552.007
  hop 3 : admin     sa/ci/runner -> cluster-admin
          * on * from clusterrolebinding/runner-admin  lab/choke/choke.yaml:85
          look for anything its app never does, by system:serviceaccount:ci:runner  T1078
  seen  : audit log sees 2 of 3 hops, first one at hop 2

[MAYBE] #3  pod/web/blog -> cluster-admin  4 hops
  door  : NodePort service/web/blog
  hop 1 : token     pod/web/blog -> sa/web/blog
          token is mounted in the pod  lab/choke/choke.yaml:13
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 2 : exec      sa/web/blog -> pod/ci/runner
          create pods/exec from rolebinding/ci/blog-exec  lab/choke/choke.yaml:98
          look for get or create pods/exec in ci by system:serviceaccount:web:blog  T1609
  hop 3 : token     pod/ci/runner -> sa/ci/runner
          token is mounted in the pod  lab/choke/choke.yaml:70
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 4 : admin     sa/ci/runner -> cluster-admin
          * on * from clusterrolebinding/runner-admin  lab/choke/choke.yaml:85
          look for anything its app never does, by system:serviceaccount:ci:runner  T1078
  seen  : audit log sees 2 of 4 hops, first one at hop 2

[BLAST] if this falls, what falls with it  biggest first
  • pod/web/blog  everything, it gets to cluster-admin
  • pod/web/api  everything, it gets to cluster-admin
  • pod/web/shop  everything, it gets to cluster-admin

[FIX] do this  searched again after it, 0 of 3 chains left
  • take * on * away from clusterrolebinding/runner-admin, give it only what it needs

[REVOKE] a copied key still works after the fix  act like someone already has it
  • secret/ci/runner-token, key to sa/ci/runner
      delete it and take it out of your yaml, apply the same one again and the old copy works again
      replacing pods doesnt kill it, this key isnt tied to a pod
      then check everything system:serviceaccount:ci:runner did in the audit log

[WATCH] fix first, then put an alert here  the audit log misses the first hop
  • pod/web/shop, reading a file inside the pod, needs something on the node like Falco
  • pod/web/api, reading a file inside the pod, needs something on the node like Falco
  • pod/web/blog, reading a file inside the pod, needs something on the node like Falco
      app never talks to k8s -> any read is weird, look at every hit
      app needs its token -> leave the app itself out of the rule, or you drown in false positives

3 doors, 3 chains, 3 all the way to cluster-admin
```

## 4. Kubernetes + Terraform AWS IAM bridge (`lab/irsa-admin`)

The Kubernetes side has `pod-security: restricted`, `automountServiceAccountToken: false` and zero K8s RBAC. CORVUS reads `iam.tf` next to `k8s.yaml` and traces the IRSA role straight to `cloud-admin`:

```text
$ ./corvus run lab/irsa-admin

[MAYBE] #1  pod/web/api -> cloud-admin  2 hops
  door  : LoadBalancer service/web/api
  hop 1 : cloud     pod/web/api -> cloud/aws arn:aws:iam::123456789012:role/ci-deploy
          sa/web/api is tied to aws arn:aws:iam::123456789012:role/ci-deploy  lab/irsa-admin/k8s.yaml:11
          blind spot not in the audit log. login to the cloud role, thats in the logs of your cloud (CloudTrail and friends)  T1078.004
  hop 2 : aws-privesc cloud/aws arn:aws:iam::123456789012:role/ci-deploy -> cloud-admin
          iam:PassRole + Lambda create/invoke executes code as a privileged role (via aws_iam_role_policy/ci-deploy-lambda)
          blind spot not in the audit log. CloudTrail: PassRole + CreateFunction + Invoke by arn:aws:iam::123456789012:role/ci-deploy  T1098
  seen  : audit log sees nothing of this chain

[BLAST] if this falls, what falls with it  biggest first
  • pod/web/api  gets to cloud-admin and 1 more

[FIX] do this  searched again after it, 0 of 1 chains left
  • give pod/web/api an account without the cloud role

[WATCH] fix first, then put an alert here  the audit log misses the first hop
  • pod/web/api, login to the cloud role, thats in the logs of your cloud (CloudTrail and friends)

1 door, 1 chain
```

## 5. Node escape (`lab/priv-pod`)

Zero RBAC rights on `website`, privileged container on `worker-1` alongside `runner`:

```text
$ ./corvus run lab/priv-pod

[MAYBE] #1  pod/web/website -> cluster-admin  4 hops
  door  : NodePort service/web/website
  hop 1 : escape    pod/web/website -> node/worker-1
          container runs privileged, walls to the node are down  lab/priv-pod/website.yaml:8
          blind spot not in the audit log. happens on the node itself, needs something on the node like Falco  T1611
  hop 2 : node      node/worker-1 -> pod/ci/runner
          same node, node can read its pods  lab/priv-pod/website.yaml:32
          blind spot not in the audit log. happens on the node itself, needs something on the node like Falco  T1528
  hop 3 : token     pod/ci/runner -> sa/ci/runner
          token is mounted in the pod  lab/priv-pod/website.yaml:32
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco  T1528
  hop 4 : admin     sa/ci/runner -> cluster-admin
          * on * from clusterrolebinding/runner-admin  lab/priv-pod/website.yaml:42
          look for anything its app never does, by system:serviceaccount:ci:runner  T1078
  seen  : audit log sees 1 of 4 hops, first one at hop 4. too late, they already have it all

[BLAST] if this falls, what falls with it  biggest first
  • pod/web/website  everything, it gets to cluster-admin

[FIX] do this  searched again after it, 0 of 1 chains left
  • turn off privileged in pod/web/website

[WATCH] fix first, then put an alert here  the audit log misses the first hop
  • pod/web/website, happens on the node itself, needs something on the node like Falco

1 door, 1 chain, 1 all the way to cluster-admin
```
