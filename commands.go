//commands.go  What the commands do
// Every command is one short function, the real work is in scan, report and rules.

package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/Madis-O/CORVUS/report"
	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/sink"
	"github.com/Madis-O/CORVUS/ui"
)

type options struct {
	scan.Options
	out string
}

func run(o options) {
	r, err := look(o.Options)
	if err != nil {
		log.Fatal(err)
	}
	say(r)
	sink.Print(os.Stdout, r)
	if o.out != "" {
		for _, path := range strings.Split(o.out, ",") {
			if err := report.Write(path, report.From(r, version)); err != nil {
				log.Fatal(err)
			}
			fmt.Println(ui.Muted("wrote " + ui.Clean(path)))
		}
	}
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
