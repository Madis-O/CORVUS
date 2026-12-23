//update_test.go  Self-updater tests
// Covers GitHub commit API parsing, zip-slip protection, binary swap, and Windows .old cleanup.

package update

import (
	"archive/zip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFetchLatest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"sha":"abcdef1234567890","commit":{"message":"new hop: something cool\n\ndetails"}}`))
	}))
	defer srv.Close()

	info, err := fetchLatestFrom(srv.URL, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if info.SHA != "abcdef1" || info.FullSHA != "abcdef1234567890" || info.Message != "new hop: something cool" {
		t.Errorf("got %+v", info)
	}
}

func TestResolveTargetExe(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "CORVUS")
	tmpExe := filepath.Join(os.TempDir(), "go-build123", "b001", "exe", "CORVUS")
	got := resolveTargetExe(tmpExe, repo)
	if filepath.Dir(got) != repo {
		t.Errorf("expected go-build temp exe to target repo %q, got %q", repo, got)
	}
	// A real binary already inside repo (even when repo lives under /tmp) must stay untouched.
	realExe := filepath.Join(repo, "my-corvus")
	if got := resolveTargetExe(realExe, repo); got != realExe {
		t.Errorf("expected %q unchanged, got %q", realExe, got)
	}
}

func TestExtractZipSafeBlocksZipSlip(t *testing.T) {
	dir := t.TempDir()
	badZip := filepath.Join(dir, "evil.zip")
	f, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../../escaped.txt")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("nope"))
	zw.Close()
	f.Close()

	if _, err := extractZipSafe(badZip, filepath.Join(dir, "out")); err == nil {
		t.Error("expected zip-slip path traversal to be rejected")
	}
}

func TestSwapAndCleanupOld(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "corvus.exe")
	stage := filepath.Join(dir, "corvus.exe.new")
	os.WriteFile(target, []byte("old-binary"), 0o755)
	os.WriteFile(stage, []byte("new-binary"), 0o755)

	if err := swapBinary(stage, target); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new-binary" {
		t.Fatalf("want new-binary, got %q (%v)", string(got), err)
	}

	cleanupOldIn(dir, "corvus.exe")
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "corvus.exe" {
		t.Errorf("expected leftover .old files cleaned up, got %v", entries)
	}
}

func TestFetchLatestHTTP404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	if _, err := fetchLatestFrom(srv.URL, "dev"); err == nil {
		t.Error("expected 404 to return error")
	}
}

func TestExtractZipSafeValidArchive(t *testing.T) {
	dir := t.TempDir()
	goodZip := filepath.Join(dir, "repo.zip")
	f, err := os.Create(goodZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("CORVUS-main/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("module github.com/Madis-O/CORVUS\n"))
	zw.Close()
	f.Close()

	top, err := extractZipSafe(goodZip, filepath.Join(dir, "out"))
	if err != nil {
		t.Fatal(err)
	}
	if !hasFile(filepath.Join(top, "go.mod")) {
		t.Errorf("expected go.mod inside %q", top)
	}
}
