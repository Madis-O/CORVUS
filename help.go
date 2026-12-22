//help.go  CORVUS help screen
// Short on purpose, with examples you can copy.

package main

const help = `usage: corvus [command] [flags]

  run <folder>              find the ways in, in a folder of k8s yaml

flags:
  --ask <context>     check the yaml with a real cluster, only asks, changes nothing
  --theme <name>      dark, light or mono, NO_COLOR works too
  --version           print the version and stop
  -h, --help          this

examples:
  corvus                                          menu
  corvus run ./infra                              scan a folder
  corvus run ./infra --ask my-cluster             scan and check with a real cluster
`
