//kubectl.go  The only place that talks to a cluster
// You always have to name it, so it never asks whatever kubectl happens to point at.

package live

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

func kubectl(context string, in []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("kubectl", append([]string{"--context", context}, args...)...)
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("kubectl: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
