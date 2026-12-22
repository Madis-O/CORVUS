//card.go  The human one
// Prints a chain hop by hop. Says MAYBE because nothing got proven yet.

package sink

import (
	"fmt"
	"io"

	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/ui"
)

// down = pods that are not up right now, nil when nobody looked
func Card(w io.Writer, n int, c scan.Chain, down map[string]bool, where map[string]string) {
	path := c.Path
	last := len(path) - 1
	badge := ui.Maybe("[MAYBE]")
	switch c.Verdict {
	case "PROVEN":
		badge = ui.Crown("[PROVEN]")
	case "LIKELY":
		badge = ui.Accent("[LIKELY]")
	case "PARTIAL":
		badge = ui.Maybe("[PARTIAL]")
	}
	fmt.Fprintf(w, "\n%s %s  %s %s %s  %s\n", badge, ui.Accent(fmt.Sprintf("#%d", n)),
		ui.Text(ui.Clean(path[0].From)), ui.Muted("->"), ui.Crown(ui.Clean(path[last].To)), ui.Muted(plural(len(path), "hop"))+fresh(c.New))
	fmt.Fprintf(w, "  %s %s\n", ui.Muted("door  :"), ui.Text(ui.Clean(c.Door)))
	if down[path[0].From] {
		note(w, path[0].From)
	}
	for i, e := range path {
		to := ui.Text(ui.Clean(e.To))
		if i == last {
			to = ui.Crown(ui.Clean(e.To))
		}
		fmt.Fprintf(w, "  %s %s %s %s %s\n", ui.Muted(fmt.Sprintf("hop %d :", i+1)), ui.Accent(fmt.Sprintf("%-9s", e.How)),
			ui.Text(ui.Clean(e.From)), ui.Muted("->"), to)
		why := e.Why
		if e.Proof != "" {
			// shown on its own proved line below
		} else if e.Asked {
			why += " · real cluster says yes"
		}
		at := ""
		if line := where[e.Src]; line != "" {
			at = "  " + ui.Dim(ui.Clean(line))
		}
		fmt.Fprintf(w, "          %s%s\n", ui.Muted(ui.Clean(why)), at)
		if e.Proof != "" {
			switch e.Confidence {
			case "PROVEN":
				fmt.Fprintf(w, "          %s %s\n", ui.Fix("proved"), ui.Text(ui.Clean(e.Proof)))
			case "LIKELY":
				fmt.Fprintf(w, "          %s %s\n", ui.Accent("likely"), ui.Text(ui.Clean(e.Proof)))
			default:
				fmt.Fprintf(w, "          %s %s\n", ui.Maybe("check"), ui.Text(ui.Clean(e.Proof)))
			}
		}
		id := "  " + ui.Dim(hops.Mitre[e.How])
		if e.Blind {
			fmt.Fprintf(w, "          %s %s\n", ui.Maybe("blind spot"), ui.Text("not in the audit log. "+ui.Clean(e.Look))+id)
		} else {
			fmt.Fprintf(w, "          %s %s\n", ui.Accent("look for"), ui.Text(ui.Clean(e.Look))+id)
		}
		if down[e.To] {
			note(w, e.To)
		}
	}
	line, late := seen(path)
	color := ui.Text
	if late {
		color = ui.Maybe
	}
	fmt.Fprintf(w, "  %s %s\n", ui.Muted("seen  :"), color(line))
}

func fresh(is bool) string {
	if !is {
		return ""
	}
	return "  " + ui.Maybe("new")
}

func note(w io.Writer, pod string) {
	fmt.Fprintf(w, "          %s %s\n", ui.Maybe("watch out"), ui.Text(ui.Clean(pod)+" is down right now, but this can still bite you when its back"))
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}
