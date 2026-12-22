//help.go  CORVUS help screen
// Short on purpose, with examples you can copy.

package main

const help = `usage: corvus [command] [flags]

  run <folder>                   find the ways in, in a folder of k8s yaml or a snapshot
  run --live <context>           same, but straight from a real cluster, only reads
  prove <context>                read live cluster and verify every hop via apiserver SAR + dry-run=server (PROVEN vs BLOCKED)
  prove <folder> <context>       verify yaml chains against a real cluster, dropping false positives
  diff <folder> --live <c>       which chains are only in your yaml, or only on the cluster
  snapshot <context> <file> save what CORVUS sees of a cluster, to scan it later or somewhere else
  rules <folder> <outdir>        make Falco, Tetragon and audit policy rules for what it finds
  patch <folder> <outdir>        make ValidatingAdmissionPolicy (CEL), PSA, NetworkPolicy and kubectl fixes
  verify-audit <folder> <jsonl>  check a real k8s audit.jsonl against the chains CORVUS found
  update [--check]               pull and rebuild the latest commit from GitHub
  mcp                            for your ai editor, talks over stdin, only reads yaml

flags:
  --ask <context>        check the yaml with a real cluster, only asks, changes nothing
  --prove <context>      full zero-mutation proof (SAR + dry-run=server admission + live pod/node/secret state)
  --from <id>            pretend this is already owned, like pod/web/shop or sa/ci/runner
  --out <files>          write a report, .json .md .html .sarif, comma for more than one
  --baseline <json>      an older json report, marks whats new since then
  --fail <any|new|proven|likely> exit 3 on any, new, PROVEN-only, or PROVEN+LIKELY chains
  --k8s <1.x>         which k8s its for, older ones have extra holes
  --theme <name>         dark, light or mono, NO_COLOR works too
  --check                with update: only check if a newer commit exists
  --version              print the version and stop
  -h, --help          this

examples:
  corvus                                          menu
  corvus run ./infra                              scan a folder
  corvus run ./infra --ask my-cluster             scan and check with a real cluster
  corvus run ./infra --baseline old.json --fail new   for in your pipeline
`
