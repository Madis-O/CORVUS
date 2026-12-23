//image.go  Read-only OCI image layer inspector for shell binaries
// Pulls image manifests/layers via OCI Registry v2 (or reads a local tar) and checks for sh/bash/ash/dash/busybox.
// Never runs a container, never execs into a pod. Handles OCI .wh. whiteout files so deleted shells arent false positives.

package live

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
)

// ShellResult describes what the read-only image layer scan found.
type ShellResult struct {
	Image   string
	Checked bool
	Found   bool
	Path    string // e.g. "/bin/sh"
	Err     string
}

var shellNames = []string{"sh", "bash", "ash", "dash", "zsh", "ksh", "busybox"}

// knownDistroless catches common shell-less base images immediately even offline.
// :debug variants (e.g. gcr.io/distroless/base:debug) ship /busybox/sh, so never short-circuit those.
func isKnownDistroless(img string) bool {
	low := strings.ToLower(img)
	if strings.Contains(low, ":debug") || strings.HasSuffix(low, "-debug") {
		return false
	}
	return strings.Contains(low, "gcr.io/distroless/") ||
		strings.Contains(low, "registry.k8s.io/pause") ||
		strings.Contains(low, "k8s.gcr.io/pause") ||
		strings.HasPrefix(low, "cgr.dev/chainguard/static")
}

// InspectImageShell pulls the OCI manifest and inspects layer tar headers for a shell binary.
func InspectImageShell(image string) ShellResult {
	res := ShellResult{Image: image}
	if image == "" {
		res.Err = "empty image reference"
		return res
	}
	if isKnownDistroless(image) {
		res.Checked = true
		res.Found = false
		return res
	}
	reg, repo, ref := parseImageRef(image)
	client := &http.Client{Timeout: 20 * time.Second}
	token, _ := fetchBearerToken(client, reg, repo)

	digests, err := fetchLayerDigests(client, reg, repo, ref, token)
	if err != nil {
		res.Err = err.Error()
		return res
	}

	// Track live files across layers in order so whiteouts (.wh.sh) accurately remove earlier layers' shells.
	present := map[string]bool{}
	for _, digest := range digests {
		url := fmt.Sprintf("https://%s/v2/%s/blobs/%s", reg, repo, digest)
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			res.Err = err.Error()
			return res
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			res.Err = err.Error()
			return res
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			res.Err = fmt.Sprintf("registry %s returned %d for blob %s", reg, resp.StatusCode, digest)
			return res
		}
		err = scanLayerStream(io.LimitReader(resp.Body, 256<<20), present)
		resp.Body.Close()
		if err != nil {
			res.Err = err.Error()
			return res
		}
	}

	res.Checked = true
	if found := pickShell(present); found != "" {
		res.Found = true
		res.Path = found
	}
	return res
}

// scanLayerStream scans a single gzipped or plain tar layer stream, updating present shell paths
// while respecting OCI whiteout entries (.wh.<name> and .wh..wh..opq).
func scanLayerStream(r io.Reader, present map[string]bool) error {
	// Peek first 2 bytes to handle both gzip (1f 8b) and uncompressed tar layers.
	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	if n == 0 {
		return nil
	}
	combined := io.MultiReader(strings.NewReader(string(hdr[:n])), r)
	var tr *tar.Reader
	if n == 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
		gz, err := gzip.NewReader(combined)
		if err != nil {
			return err
		}
		defer gz.Close()
		tr = tar.NewReader(gz)
	} else {
		tr = tar.NewReader(combined)
	}
	return scanTar(tr, present)
}

func scanTar(tr *tar.Reader, present map[string]bool) error {
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		p := "/" + strings.TrimLeft(path.Clean(h.Name), "./")
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")

		// Opaque whiteout: wipes everything under dir from previous layers
		if base == ".wh..wh..opq" {
			prefix := dir + "/"
			for k := range present {
				if strings.HasPrefix(k, prefix) {
					delete(present, k)
				}
			}
			continue
		}
		// Single-file whiteout: .wh.<target> removes <dir>/<target>
		if target, ok := strings.CutPrefix(base, ".wh."); ok {
			full := dir + "/" + target
			delete(present, full)
			prefix := full + "/"
			for k := range present {
				if strings.HasPrefix(k, prefix) {
					delete(present, k)
				}
			}
			continue
		}
		if isShellPath(p) && (h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink) {
			present[p] = true
		}
	}
}

func isShellPath(p string) bool {
	base := path.Base(p)
	if !slices.Contains(shellNames, base) {
		return false
	}
	dir := path.Dir(p)
	switch dir {
	case "/bin", "/usr/bin", "/sbin", "/usr/sbin", "/busybox", "/usr/local/bin":
		return true
	}
	return false
}

func pickShell(present map[string]bool) string {
	// Prefer canonical paths in predictable order
	for _, want := range []string{"/bin/sh", "/usr/bin/sh", "/bin/bash", "/usr/bin/bash", "/bin/ash", "/bin/dash", "/bin/busybox", "/busybox/sh"} {
		if present[want] {
			return want
		}
	}
	var rest []string
	for k := range present {
		rest = append(rest, k)
	}
	slices.Sort(rest)
	if len(rest) > 0 {
		return rest[0]
	}
	return ""
}

func parseImageRef(img string) (registry, repo, ref string) {
	// Split tag or digest
	ref = "latest"
	name := img
	if i := strings.Index(img, "@"); i >= 0 {
		name, ref = img[:i], img[i+1:]
	} else {
		lastSlash := strings.LastIndex(img, "/")
		if i := strings.LastIndex(img, ":"); i > lastSlash {
			name, ref = img[:i], img[i+1:]
		}
	}
	parts := strings.SplitN(name, "/", 2)
	if len(parts) == 1 {
		return "registry-1.docker.io", "library/" + parts[0], ref
	}
	first := parts[0]
	if strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost" {
		if first == "docker.io" {
			first = "registry-1.docker.io"
		}
		return first, parts[1], ref
	}
	return "registry-1.docker.io", name, ref
}

func fetchBearerToken(client *http.Client, reg, repo string) (string, error) {
	// Challenge /v2/ to discover the token realm (standard OCI auth flow)
	resp, err := client.Get("https://" + reg + "/v2/")
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return "", nil
	}
	hdr := resp.Header.Get("WWW-Authenticate")
	realm, service := parseChallenge(hdr)
	if realm == "" {
		return "", nil
	}
	tokURL := realm + "?scope=repository:" + repo + ":pull"
	if service != "" {
		tokURL += "&service=" + service
	}
	tresp, err := client.Get(tokURL)
	if err != nil {
		return "", err
	}
	defer tresp.Body.Close()
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tresp.Body).Decode(&body); err != nil {
		return "", err
	}
	if body.Token != "" {
		return body.Token, nil
	}
	return body.AccessToken, nil
}

func parseChallenge(hdr string) (realm, service string) {
	hdr = strings.TrimPrefix(hdr, "Bearer ")
	for _, part := range strings.Split(hdr, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "realm":
			realm = v
		case "service":
			service = v
		}
	}
	return realm, service
}

func fetchLayerDigests(client *http.Client, reg, repo, ref, token string) ([]string, error) {
	const accept = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
	getManifest := func(r string) ([]byte, error) {
		req, err := http.NewRequest("GET", fmt.Sprintf("https://%s/v2/%s/manifests/%s", reg, repo, r), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("registry %s returned %d for %s:%s", reg, resp.StatusCode, repo, r)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	}

	raw, err := getManifest(ref)
	if err != nil {
		return nil, err
	}
	var m struct {
		Layers    []struct{ Digest string } `json:"layers"`
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	// Multi-arch manifest list / OCI index -> pick linux/amd64 (or first linux)
	if len(m.Layers) == 0 && len(m.Manifests) > 0 {
		chosen := m.Manifests[0].Digest
		for _, sub := range m.Manifests {
			if sub.Platform.OS == "linux" && sub.Platform.Architecture == "amd64" {
				chosen = sub.Digest
				break
			}
			if sub.Platform.OS == "linux" {
				chosen = sub.Digest
			}
		}
		raw, err = getManifest(chosen)
		if err != nil {
			return nil, err
		}
		m.Layers = nil
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
	}
	var out []string
	for _, l := range m.Layers {
		if l.Digest != "" {
			out = append(out, l.Digest)
		}
	}
	return out, nil
}
