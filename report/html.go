//html.go  One page you can mail to someone
// No scripts, no fonts, nothing from the internet. Works offline and in 10 years too.

package report

import (
	_ "embed"
	"html/template"
	"io"
	"strings"

	"github.com/Madis-O/CORVUS/hops"
)

//go:embed page.html
var page string

var pageT = template.Must(template.New("page").Funcs(template.FuncMap{
	"inc":   func(i int) int { return i + 1 },
	"bad":   func(to string) bool { return hops.Rank(to) >= 4 },
	"upper": strings.ToUpper,
	"provenCount": func(cs []Chain) int {
		n := 0
		for _, c := range cs {
			if c.Verdict == "proven" {
				n++
			}
		}
		return n
	},
	"likelyCount": func(cs []Chain) int {
		n := 0
		for _, c := range cs {
			if c.Verdict == "likely" {
				n++
			}
		}
		return n
	},
}).Parse(page))

func html(w io.Writer, r Report) error { return pageT.Execute(w, r) }
