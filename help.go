//help.go  CORVUS help screen
// Short on purpose, with examples you can copy.

package main

const help = `usage: corvus [command] [flags]

  run <folder>              find the ways in, in a folder of k8s yaml

flags:
  --ask <context>     check the yaml with a real cluster, only asks, changes nothing
  --from <id>         pretend this is already owned, like pod/web/shop or sa/ci/runner
  --out <files>       write a report, .json .md .html .sarif, comma for more than one
  --k8s <1.x>         which k8s its for, older ones have extra holes
  --theme <name>      dark, light or mono, NO_COLOR works too
  --version           print the version and stop
  -h, --help          this

examples:
  corvus                                          menu
  corvus run ./infra                              scan a folder
  corvus run ./infra --ask my-cluster             scan and check with a real cluster
`
