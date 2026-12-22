//html.go  One page you can mail to someone
// No scripts, no fonts, nothing from the internet. Works offline and in 10 years too.

package report

import (
	_ "embed"
	"html/template"
	"io"

	"github.com/Madis-O/CORVUS/hops"
)

//go:embed page.html
var page string

var pageT = template.Must(template.New("page").Funcs(template.FuncMap{
	"inc": func(i int) int { return i + 1 },
	"bad": func(to string) bool { return hops.Rank(to) >= 4 },
}).Parse(page))

func html(w io.Writer, r Report) error { return pageT.Execute(w, r) }
