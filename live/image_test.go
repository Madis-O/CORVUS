//image_test.go  Read-only OCI layer shell detection tests
// Checks normal shells, distroless images, whiteout removals (.wh.sh and .wh..wh..opq), and image ref parsing.

package live

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func makeLayer(t *testing.T, gzipped bool, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	var tw *tar.Writer
	var gw *gzip.Writer
	if gzipped {
		gw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for _, f := range files {
		hdr := &tar.Header{Name: f, Mode: 0o755, Size: 0, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	if gw != nil {
		gw.Close()
	}
	return buf.Bytes()
}

func TestScanLayerShellAndDistroless(t *testing.T) {
	// Layer 1 has /bin/sh (alpine/debian style)
	present := map[string]bool{}
	l1 := makeLayer(t, true, "bin/sh", "usr/bin/env", "etc/passwd")
	if err := scanLayerStream(bytes.NewReader(l1), present); err != nil {
		t.Fatal(err)
	}
	if got := pickShell(present); got != "/bin/sh" {
		t.Fatalf("want /bin/sh, got %q", got)
	}

	// Layer 2 deletes /bin/sh via OCI whiteout (.wh.sh) -> now shell-less!
	l2 := makeLayer(t, true, "bin/.wh.sh")
	if err := scanLayerStream(bytes.NewReader(l2), present); err != nil {
		t.Fatal(err)
	}
	if got := pickShell(present); got != "" {
		t.Errorf("whiteout deleted /bin/sh, want empty, got %q", got)
	}

	// Distroless: plain Go binary, no shell anywhere
	distroless := map[string]bool{}
	ld := makeLayer(t, false, "app/server", "etc/ssl/certs/ca-certificates.crt")
	if err := scanLayerStream(bytes.NewReader(ld), distroless); err != nil {
		t.Fatal(err)
	}
	if got := pickShell(distroless); got != "" {
		t.Errorf("distroless image should have no shell, got %q", got)
	}

	// Opaque whiteout on /bin wipes all shells in /bin
	opq := map[string]bool{"/bin/sh": true, "/bin/bash": true, "/usr/bin/ash": true}
	lo := makeLayer(t, true, "bin/.wh..wh..opq")
	if err := scanLayerStream(bytes.NewReader(lo), opq); err != nil {
		t.Fatal(err)
	}
	if got := pickShell(opq); got != "/usr/bin/ash" {
		t.Errorf("opaque whiteout should clear /bin only, want /usr/bin/ash, got %q", got)
	}
}

func TestKnownDistrolessShortCircuit(t *testing.T) {
	res := InspectImageShell("gcr.io/distroless/static-debian12:nonroot")
	if !res.Checked || res.Found {
		t.Errorf("expected known distroless to be checked=true found=false, got %+v", res)
	}
	if isKnownDistroless("gcr.io/distroless/base-debian12:debug") || isKnownDistroless("gcr.io/distroless/static:debug-nonroot") {
		t.Error("distroless :debug images ship /busybox/sh and must not short-circuit as shell-less")
	}
}

func TestParseImageRef(t *testing.T) {
	for _, tc := range []struct {
		in, reg, repo, ref string
	}{
		{"nginx:1.27", "registry-1.docker.io", "library/nginx", "1.27"},
		{"alpine", "registry-1.docker.io", "library/alpine", "latest"},
		{"myorg/app:v2", "registry-1.docker.io", "myorg/app", "v2"},
		{"ghcr.io/madis-o/app:1.0", "ghcr.io", "madis-o/app", "1.0"},
		{"gcr.io/distroless/base@sha256:abc", "gcr.io", "distroless/base", "sha256:abc"},
	} {
		r, repo, ref := parseImageRef(tc.in)
		if r != tc.reg || repo != tc.repo || ref != tc.ref {
			t.Errorf("%s -> want (%s, %s, %s), got (%s, %s, %s)", tc.in, tc.reg, tc.repo, tc.ref, r, repo, ref)
		}
	}
}
