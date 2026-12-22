//check_test.go  Dont close a ticket on a promise
// Still there, gone, and no idea are three different answers.

package sink

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/live"
)

func TestCheck(t *testing.T) {
	for want, c := range map[string]live.TokenCheck{
		"still has it": {Pod: "x", Found: true, Still: true},
		"gone":         {Pod: "x", Found: true},
		"cant check":   {Pod: "x"},
	} {
		var b bytes.Buffer
		Check(&b, []live.TokenCheck{c})
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %q, got %q", want, b.String())
		}
	}
}
