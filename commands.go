//commands.go  What the commands do
// Every command is one short function, the real work is in scan, report and rules.

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Madis-O/CORVUS/live"
	"github.com/Madis-O/CORVUS/patch"
	"github.com/Madis-O/CORVUS/report"
	"github.com/Madis-O/CORVUS/rules"
	"github.com/Madis-O/CORVUS/scan"
	"github.com/Madis-O/CORVUS/sink"
	"github.com/Madis-O/CORVUS/ui"
	"github.com/Madis-O/CORVUS/update"
)

type options struct {
	scan.Options
	out, baseline, fail string
}

func run(o options) {
	r, err := look(o.Options)
	if err != nil {
		log.Fatal(err)
	}
	if o.baseline != "" {
		if err := report.Compare(r, o.baseline); err != nil {
			log.Fatal(err)
		}
	}
	say(r)
	sink.Print(os.Stdout, r)
	if o.baseline != "" {
		fmt.Println(ui.Text(fmt.Sprintf("%d new since %s", r.New(), ui.Clean(filepath.Base(o.baseline)))))
	}
	if o.out != "" {
		for _, path := range strings.Split(o.out, ",") {
			if err := report.Write(path, report.From(r, version)); err != nil {
				log.Fatal(err)
			}
			fmt.Println(ui.Muted("wrote " + ui.Clean(path)))
		}
	}
	// 1 is broken and 2 is a typo, so your pipeline can tell the difference
	if o.fail == "any" && len(r.Chains) > 0 || o.fail == "new" && r.New() > 0 || o.fail == "proven" && r.ProvenCount() > 0 || o.fail == "likely" && r.LikelyCount() > 0 {
		os.Exit(3)
	}
}

func look(o scan.Options) (*scan.Result, error) {
	if at := o.Prove; at != "" {
		ui.Busy("proving against %s ...", ui.Clean(at))
		defer ui.ClearBusy()
	} else if at := o.Ask + o.Live; at != "" {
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

func diff(o options) {
	side := func(o scan.Options) *scan.Result {
		r, err := look(o)
		if errors.Is(err, scan.ErrNoDoors) {
			return &scan.Result{}
		}
		if err != nil {
			log.Fatal(err)
		}
		say(r)
		return r
	}
	yaml := side(scan.Options{Dir: o.Dir, From: o.From, Minor: o.Minor})
	real := side(scan.Options{Live: o.Live, From: o.From, Minor: o.Minor})
	sink.Diff(os.Stdout, yaml.Chains, real.Chains)
	if o.fail == "any" && len(sink.Missing(real.Chains, yaml.Chains)) > 0 {
		os.Exit(3)
	}
}

func snapshot(context, path string) {
	ui.Busy("reading %s ...", ui.Clean(context))
	raw, notes, err := live.Read(context)
	ui.ClearBusy()
	if err != nil {
		log.Fatal(err)
	}
	say(&scan.Result{Notes: notes})
	// its a map of how to break in, so nobody else on this machine needs it
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Println("wrote", ui.Clean(path)+", no secrets in there but its still a map of your cluster. dont commit it")
}

func writeRules(o options, dir string) {
	r, err := look(o.Options)
	if err != nil {
		log.Fatal(err)
	}
	say(r)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	for name, make := range map[string]func([]scan.Chain) ([]byte, error){
		"falco.yaml":        rules.Falco,
		"tetragon.yaml":     rules.Tetragon,
		"audit-policy.yaml": rules.Audit,
	} {
		raw, err := make(r.Chains)
		if err != nil {
			log.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", ui.Clean(path))
	}
}

func verifyAudit(o options, logPath string) {
	r, err := look(o.Options)
	if err != nil {
		log.Fatal(err)
	}
	say(r)
	f, err := os.Open(logPath)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	rep, err := rules.VerifyAudit(r.Chains, f)
	if err != nil {
		log.Fatal(err)
	}
	rep.Format(os.Stdout)
	if o.fail == "any" && rep.Missed > 0 {
		os.Exit(3)
	}
}

func writePatch(o options, dir string) {
	r, err := look(o.Options)
	if err != nil {
		log.Fatal(err)
	}
	say(r)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	b := patch.Generate(r)
	for name, raw := range map[string][]byte{"guardrails.yaml": b.Guardrails, "commands.sh": b.Commands} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", ui.Clean(p))
	}
}

func runUpdate(checkOnly bool) {
	res, err := update.Run(version, checkOnly, func(msg string) {
		ui.Busy("%s", msg)
	})
	ui.ClearBusy()
	if err != nil {
		log.Fatal(err)
	}
	cur := res.LocalSHA
	if cur == "" {
		cur = version
	}
	if checkOnly {
		state := ui.Maybe("update available")
		if res.Ahead {
			state = ui.Fix("ahead of origin/main")
		} else if res.UpToDate {
			state = ui.Fix("up to date")
		}
		fmt.Printf("%s %s | latest main: %s (%s)\n", ui.Accent("CORVUS"), ui.Muted(cur), ui.Text(res.RemoteSHA), state)
		if res.Message != "" {
			fmt.Printf("  %s %s\n", ui.Muted("latest commit:"), ui.Text(ui.Clean(res.Message)))
		}
		if !res.UpToDate {
			fmt.Println("  " + ui.Muted("run `corvus update` to install it"))
		}
		return
	}
	switch {
	case res.Ahead:
		fmt.Printf("CORVUS is ahead of origin/main (%s, remote %s).\n", ui.Accent(cur), ui.Muted(res.RemoteSHA))
	case !res.Updated:
		sha := res.RemoteSHA
		if sha == "" {
			sha = cur
		}
		fmt.Printf("CORVUS is already up to date (%s).\n", ui.Fix(sha))
	default:
		fmt.Printf("%s CORVUS (%s): %s -> %s\n", ui.Fix("Updated"), res.Method, ui.Muted(cur), ui.Accent(res.RemoteSHA))
		if res.Message != "" {
			fmt.Printf("  %s\n", ui.Muted(ui.Clean(res.Message)))
		}
	}
}
