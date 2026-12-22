# CORVUS

My own attack path prover for Kubernetes, written in Go. You hand it your cluster yaml, it looks for ways an attacker could hop from a public pod all the way to cluster-admin. Still super early so bear with me !!

Scanners love dumping 400 warnings on you and most of em go nowhere. I do SOC work, I've seen enough of that lol. So the plan is that CORVUS doesn't just say a chain exists, it runs the whole thing on a throwaway copy of your cluster and checks if anything would've caught it. Same deal as [HEPHAESTUS](https://github.com/Madis-O/HEPHAESTUS) (my CAD engine): don't trust the math until it's checked against the real thing.

## What it does right now

Reads your k8s yaml (or a real cluster), builds a graph of who can get to what, and shows one chain per public door: the shortest way to the worst thing behind it. Worst is cluster-admin, then the node, then all your secrets, then a cloud role.

- pods: `token` `exec` `ephemeral` `podpatch` `runpod` `workload`
- node: `escape` (privileged, capabilities, host folders) `privpod` `node` `nodeproxy`
- keys: `secret` `plant` `tokenreq` `impersonate` `csr`
- rights: `admin` `bind` `escalate` `webhook`
- out of the cluster: `cloud` (aws, google, azure)

It also tries hard to shut up. A privileged pod in a namespace that refuses em isn't a chain, a capability when you're not root isn't either, and making bindings without the `bind` verb gets you nowhere.

```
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

- `look for` is what shows up in the k8s audit log if someone really does it, `blind spot` means that log can't see it
- `[BLAST]` is how far someone gets from each door, also when it's not all the way
- `[FIX]` gets taken off the map and searched again first. If one fix isn't enough it gives you the set that is
- `[REVOKE]` is for keys that still work after the fix if someone copied them
- `[WATCH]` is where to put an alert, and when that alert is only gonna spam you

It says `MAYBE` because nothing gets attacked or proven yet. And no chain doesn't mean you're safe, just nothing CORVUS knows.

## Does it work?

- 47 tiny clusters with a real chain and 44 that look scary but are fine, all in `corpus/`. It gets all of em right, but I wrote those myself so that alone doesn't say much
- so I put 88 of em on a real k3s 1.37 and read the cluster back. 87 came out exactly the same. The other one is a pod CORVUS said k8s would refuse, and k8s refused it
- [BadPods](https://github.com/BishopFox/badPods): finds the 4 that go straight to the node, stays quiet on the other 4
- the audit log lines come from a real audit log too. Fun one: `kubectl exec` shows up as `get`, not `create`, so an alert on create misses it

## Where it's going

1. **find** the chains (this part, works)
2. **prove** them on a throwaway k3s on Monolith (my homelab), so `MAYBE` turns into `PROVEN` or gets thrown out
3. **watch** what the alerts really catch while that happens, and show which hops nobody would've seen
4. **fix**: it already checks the fix on paper, later on the throwaway cluster too

What it can't see yet: network policies, custom admission rules (`--ask` tries those with a dry run), passwords in env vars, and what your cloud role can do once someone has it.

## Run it

Needs Go 1.27+, and kubectl if you want it to look at a real cluster.

```
go build -o corvus .
./corvus                                # menu, arrow keys
./corvus run lab/choke                  # three apps, three ways in, one fix
./corvus run ./infra                    # your own yaml
./corvus run ./infra --ask my-cluster   # check it with a real cluster too
./corvus run --live my-cluster          # no yaml, just the cluster
./corvus diff ./infra --live my-cluster # what did someone do by hand
./corvus run ./infra --from pod/web/shop  # pretend that one is already owned
./corvus rules ./infra ./alerts         # Falco rules and an audit policy for what it found
```

It only reads. The one thing it sends that looks scary is a dry run of a privileged pod, k8s checks it and throws it away. You always name the cluster yourself.

In a pipeline, so it only complains about what you just made:

```
./corvus run ./infra --out old.json
./corvus run ./infra --baseline old.json --fail new --out report.sarif
```

`--out` does `.json`, `.md`, `.html` and `.sarif`. `corvus mcp` is for your ai editor, that one only reads yaml. A snapshot (`corvus snapshot my-cluster file.json`) has no secrets in it, but it's still a map of your cluster so don't commit it.

Helm or kustomize? Render it to plain yaml first. Don't deploy anything from `lab/` or `corpus/` anywhere you care about.

## Layout

- `k8s/` reads the yaml and works out who can do what
- `hops/` the attacker tricks, one file each
- `graph/` the graph, the path finding and what to cut
- `live/` everything that talks to a real cluster
- `scan/` puts it all together
- `report/` `rules/` `mcp/` the files, the alerts and the ai editor
- `sink/` what gets printed
- `ui/` colors, banner and the menu
- `lab/` small broken clusters to play with, `corpus/` the ones it gets tested on

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>
