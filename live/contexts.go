//contexts.go  Which clusters does kubectl know
// So the menu can show a list instead of you typing the name.

package live

import (
	"fmt"
	"os/exec"
	"strings"
)

func Contexts() ([]string, error) {
	out, err := exec.Command("kubectl", "config", "get-contexts", "-o", "name").Output()
	if err != nil {
		return nil, fmt.Errorf("kubectl cant list your clusters: %w", err)
	}
	return strings.Fields(string(out)), nil
}
