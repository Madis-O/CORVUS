//commands.go  What the commands do
// Every command is one short function, the real work is in scan, report and rules.

package main

import (
	"log"
	"os"

	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/sink"
	"github.com/Madis-O/CORVUS/ui"
)

type options struct {
	scan.Options
}

func run(o options) {
	r, err := look(o.Options)
	if err != nil {
		log.Fatal(err)
	}
	say(r)
	sink.Print(os.Stdout, r)
}

func look(o scan.Options) (*scan.Result, error) {
	if at := o.Ask; at != "" {
		ui.Busy("asking %s ...", ui.Clean(at))
		defer ui.ClearBusy()
	}
	return scan.Run(o)
}

func say(r *scan.Result) {
	for _, n := range r.Notes {
		log.Print("heads up, ", ui.Clean(n))
	}
	for _, d := range r.Dropped {
		log.Print(ui.Clean(d))
	}
}
