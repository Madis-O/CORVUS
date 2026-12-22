# CORVUS

My own attack path prover for Kubernetes, written in Go. You hand it your cluster yaml, it looks for ways an attacker could hop from a public pod all the way to cluster-admin. Still super early so bear with me !!

Scanners love dumping 400 warnings on you and most of em go nowhere. I do SOC work, I've seen enough of that lol. So the plan is that CORVUS doesn't just say a chain exists, it runs the whole thing on a throwaway copy of your cluster and checks if anything would've caught it. Same deal as [HEPHAESTUS](https://github.com/Madis-O/HEPHAESTUS) (my CAD engine): don't trust the math until it's checked against the real thing.

## What it does right now

Reads a folder of k8s yaml, builds a graph of who can get to what, and prints the shortest way in per exposed pod. Then it tells you the one fix that closes the most chains. It takes that fix off the map and searches again first, so it won't sell you a fix that has a way around it.

- `token`: own a pod -> own its service account
- `exec`: allowed to exec -> shell in someone else's pod
- `runpod`: allowed to create pods -> become any account in that namespace
- `secret`: allowed to read secrets -> become whoever left a token in there
- `escape`: privileged pod -> reach the node and the other pods running on it
- `admin`: everything on everything, whatever the role is called

```
[MAYBE] #1  pod/web/public-api -> cluster-admin  4 hops
  hop 1 : token   pod/web/public-api -> sa/web/public-api
          token is mounted in the pod
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco
  hop 2 : exec    sa/web/public-api -> pod/ci/runner
          pods/exec from rolebinding/ci/api-debug
          look for pods/exec in ci by system:serviceaccount:web:public-api
  hop 3 : token   pod/ci/runner -> sa/ci/runner
          token is mounted in the pod
          blind spot not in the audit log. reading a file inside the pod, needs something on the node like Falco
  hop 4 : admin   sa/ci/runner -> cluster-admin
          * on * from clusterrolebinding/runner-admin
          look for anything its app never does, by system:serviceaccount:ci:runner
  seen  : audit log sees 2 of 4 hops, first one at hop 2

[BLAST] if this pod falls, what falls with it  biggest first
  • pod/web/public-api  everything, it gets to cluster-admin

[FIX] pick one  searched again after it, 0 of 1 chains left
  • stop mounting the token in pod/ci/runner
  • stop mounting the token in pod/web/public-api
  • take * on * away from clusterrolebinding/runner-admin, give it only what it needs
  • take pods/exec away from rolebinding/ci/api-debug

[WATCH] fix first, then put an alert here  the audit log misses the first hop
  • pod/web/public-api, reading a file inside the pod, needs something on the node like Falco
      app never talks to k8s -> any read is weird, look at every hit
      app needs its token -> leave the app itself out of the rule, or you drown in false positives

1 exposed pod, 1 chain to cluster-admin
```

`look for` is what shows up in the k8s audit log if someone really does it. `blind spot` means that log can't see it. `seen` tells you how early you'd notice, if it's only at the last hop you're too late. `[BLAST]` is how far someone gets from each public pod, also when it's not all the way to admin. `[FIX]` closes the hole, `[REVOKE]` is for keys that still work after that if someone copied them, `[WATCH]` is where to put an alert. Fix first. CORVUS can't tell if your app really needs its token, so it gives you both cases and you pick. The audit log is often off by default, so check that first.

It says `MAYBE` because nothing gets proven yet. Yaml can be old too, so with `--ask` it checks every arrow about rights against a real cluster and drops the ones that get a no. If a pod in the chain is down it keeps the chain and tells you, cause down isn't gone. And if your yaml says a pod has no token, it looks if the running one really has none (`[CHECK]`), cause a pod keeps its token until you replace it. It only asks, it doesn't change anything. That still isn't proof, and it doesn't go looking for rights the yaml doesn't know about. And no chain doesn't mean you're safe, it knows 6 tricks so far. It only looks for account tokens in secrets (not other passwords), and only checks `privileged: true` for node access (no hostPath or Linux caps yet). No AWS yet either.

## Where it's going

1. **find** the chains (this part, started)
2. **prove** them on a throwaway k3s on Monolith (my homelab), so `MAYBE` turns into `PROVEN` or gets thrown out
3. **watch** with eBPF and the k8s audit log while it hacks itself, and show which hops nobody would've seen
4. **fix**: it already picks the fix on paper, later it attacks again for real to be sure

## Run it

Needs Go 1.27+.

```
go build -o corvus .
./corvus                       # menu, arrow keys
./corvus run lab/ci-leak       # broken on purpose, finds the chain
./corvus run lab/ci-locked     # same thing minus one line, stays quiet
./corvus run lab/front-door    # a safe blog and a bad shop, the shop hides behind an Ingress
./corvus run lab/old-token     # someone left a token in a secret
./corvus run lab/priv-pod      # zero RBAC rights, but the pod runs privileged on the same node as runner
./corvus run lab/choke         # three apps, three ways in, one fix

# check it against a real cluster too, needs kubectl. you always name the cluster yourself
./corvus run ./infra --ask my-cluster
```

`--theme dark`, `light` or `mono` if the colors bother you, `NO_COLOR` works too.

Helm or kustomize? Render it to plain yaml first. Don't deploy anything from `lab/` anywhere you care about.

## Layout

- `k8s/` reads the yaml and works out who can do what
- `hops/` the attacker tricks, one file each
- `graph/` the graph, the path finding and what to cut
- `live/` asks a real cluster if the yaml is right
- `sink/` what gets printed
- `ui/` colors, banner and the menu
- `lab/` small broken clusters to test on

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>
