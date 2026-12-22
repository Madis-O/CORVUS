//main.go  CORVUS central entry point
// Works out what you want from the flags or the menu, the commands themselves are in commands.go.

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/Madis-O/CORVUS/mcp"
	"github.com/Madis-O/CORVUS/ui"
	"github.com/Madis-O/CORVUS/update"
)

// set at build: go build -ldflags "-X main.version=0.1.0"
var version = "dev"

func main() {
	log.SetFlags(0)
	log.SetPrefix(ui.LogPrefix() + "corvus: ")
	update.CleanupOld()

	saved, err := loadSettings()
	if err != nil {
		log.Fatal(err)
	}
	fs := flag.NewFlagSet("corvus", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o options
	fs.StringVar(&o.Ask, "ask", "", "")
	fs.StringVar(&o.Live, "live", "", "")
	fs.StringVar(&o.Prove, "prove", "", "")
	fs.StringVar(&o.From, "from", "", "")
	fs.StringVar(&o.out, "out", "", "")
	fs.StringVar(&o.baseline, "baseline", "", "")
	fs.StringVar(&o.fail, "fail", "", "")
	k8sVersion := fs.String("k8s", "", "")
	theme := fs.String("theme", saved.Theme, "")
	checkOnly := fs.Bool("check", false, "")
	showVersion := fs.Bool("version", false, "")
	words, err := parse(fs, os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(help)
		return
	}
	if err != nil {
		usage(err.Error())
	}
	if err := ui.SetTheme(*theme); err != nil {
		usage(err.Error())
	}
	if *showVersion {
		fmt.Println("corvus", version)
		return
	}
	// an empty name is mostly a typo in a script, so dont act like it wasnt there
	flags := 0
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			usage("--" + f.Name + " is empty")
		}
		if f.Name != "theme" {
			flags++
		}
	})
	if *k8sVersion != "" {
		if _, err := fmt.Sscanf(*k8sVersion, "1.%d", &o.Minor); err != nil {
			usage("--k8s has to look like 1.34")
		}
	}
	if o.fail != "" && o.fail != "any" && o.fail != "new" && o.fail != "proven" && o.fail != "likely" {
		usage("--fail is any, new, proven or likely")
	}
	if o.fail == "new" && o.baseline == "" {
		usage("--fail new needs a --baseline to compare with")
	}
	if (o.fail == "proven" || o.fail == "likely") && o.Prove == "" && (len(words) == 0 || words[0] != "prove") {
		usage("--fail " + o.fail + " needs --prove <context> or corvus prove")
	}
	if o.Ask != "" && o.Live != "" {
		usage("--ask checks your yaml, --live skips it. pick one")
	}
	if o.Ask != "" && o.Prove != "" {
		usage("--prove already does everything --ask does. pick one")
	}

	cmd := ""
	if len(words) > 0 {
		cmd, words = words[0], words[1:]
	}
	if *checkOnly && cmd != "update" {
		usage("--check is for: corvus update --check")
	}
	switch {
	case cmd == "run" && len(words) == 1 && o.Live == "":
		o.Dir = words[0]
		run(o)
	case cmd == "run" && len(words) == 0 && o.Live != "":
		run(o)
	case cmd == "prove" && len(words) == 2 && o.Live == "":
		o.Dir, o.Prove = words[0], words[1]
		run(o)
	case cmd == "prove" && len(words) == 1 && o.Live == "":
		// corvus prove <context> -> reads live cluster AND proves every hop against it
		o.Live, o.Prove = words[0], words[0]
		run(o)
	case cmd == "prove" && len(words) == 0 && o.Live != "":
		o.Prove = o.Live
		run(o)
	case cmd == "diff" && len(words) == 1 && o.Live != "":
		o.Dir = words[0]
		diff(o)
	case cmd == "snapshot" && len(words) == 2:
		snapshot(words[0], words[1])
	case cmd == "rules" && len(words) == 2:
		o.Dir = words[0]
		writeRules(o, words[1])
	case cmd == "verify-audit" && len(words) == 2:
		o.Dir = words[0]
		verifyAudit(o, words[1])
	case cmd == "patch" && len(words) == 2:
		o.Dir = words[0]
		writePatch(o, words[1])
	case cmd == "update" && len(words) == 0:
		runUpdate(*checkOnly)
	case cmd == "mcp" && len(words) == 0:
		if err := mcp.Serve(os.Stdin, os.Stdout, version); err != nil {
			log.Fatal(err)
		}
	case cmd == "" && flags == 0 && ui.Interactive():
		ui.Banner(version, "find · prove · fix  |  "+shortDir("."))
		pick, err := menu()
		if err != nil {
			log.Fatal(err)
		}
		if pick.Dir != "" || pick.Live != "" {
			run(pick)
		}
	default:
		usage("tell me what to scan, like: corvus run ./infra")
	}
}

// go stops at the first word thats not a flag, this lets you put them anywhere
func parse(fs *flag.FlagSet, args []string) (words []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return words, nil
		}
		words = append(words, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func usage(why string) {
	log.Print(why)
	fmt.Fprint(os.Stderr, "\n", help)
	os.Exit(2)
}
