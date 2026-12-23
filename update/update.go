//update.go  Cross-platform self-updater for CORVUS (Windows, macOS, Linux)
// Supports `corvus update` and `corvus update --check`: uses `git pull --ff-only` + rebuild in a git checkout,
// or downloads the latest GitHub archive and rebuilds into the active binary with Windows .exe rename-dance.

package update

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	RepoSlug    = "Madis-O/CORVUS"
	RepoBranch  = "main"
	CommitAPI   = "https://api.github.com/repos/" + RepoSlug + "/commits/" + RepoBranch
	ArchiveURL  = "https://github.com/" + RepoSlug + "/archive/refs/heads/" + RepoBranch + ".zip"
	FallbackURL = "https://api.github.com/repos/" + RepoSlug + "/zipball/" + RepoBranch
)

type RemoteInfo struct {
	SHA     string
	FullSHA string
	Message string
}

type Result struct {
	LocalSHA  string
	RemoteSHA string
	Message   string
	UpToDate  bool
	Ahead     bool
	Checked   bool
	Updated   bool
	Method    string // "git" or "archive"
}

// CleanupOld deletes leftover `corvus.exe.<pid>.old` files from an earlier Windows update.
func CleanupOld() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cleanupOldIn(filepath.Dir(exe), filepath.Base(exe))
}

func cleanupOldIn(dir, base string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix := strings.ToLower(base) + "."
	for _, e := range entries {
		low := strings.ToLower(e.Name())
		if strings.HasPrefix(low, prefix) && strings.HasSuffix(low, ".old") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func FetchLatest(version string) (RemoteInfo, error) {
	return fetchLatestFrom(CommitAPI, version)
}

func fetchLatestFrom(url, version string) (RemoteInfo, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return RemoteInfo{}, err
	}
	req.Header.Set("User-Agent", "CORVUS/"+version)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return RemoteInfo{}, fmt.Errorf("could not reach GitHub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return RemoteInfo{}, fmt.Errorf("GitHub returned HTTP %d (is %s public yet?)", resp.StatusCode, RepoSlug)
	}
	var payload struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
		} `json:"commit"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return RemoteInfo{}, fmt.Errorf("could not read GitHub response: %w", err)
	}
	fullSHA := strings.TrimSpace(payload.SHA)
	sha := fullSHA
	if len(sha) > 7 {
		sha = sha[:7]
	}
	msg, _, _ := strings.Cut(strings.TrimSpace(payload.Commit.Message), "\n")
	return RemoteInfo{SHA: sha, FullSHA: fullSHA, Message: strings.TrimSpace(msg)}, nil
}

// Run checks for updates, and unless checkOnly is true, pulls and rebuilds CORVUS cleanly.
func Run(version string, checkOnly bool, onStatus func(string)) (Result, error) {
	CleanupOld()
	emit := func(msg string) {
		if onStatus != nil {
			onStatus(msg)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		return Result{}, fmt.Errorf("could not locate corvus binary: %w", err)
	}
	if realExe, err := filepath.EvalSymlinks(exe); err == nil {
		exe = realExe
	}

	repoRoot := findGitRoot(filepath.Dir(exe))
	targetExe := resolveTargetExe(exe, repoRoot)
	localSHA := localVersionSHA(repoRoot, version)

	emit("checking GitHub for latest version ...")
	remote, err := FetchLatest(version)
	if err != nil {
		return Result{}, err
	}
	same := localSHA != "" && remote.SHA != "" && strings.EqualFold(localSHA, remote.SHA)
	ahead := !same && repoRoot != "" && remote.FullSHA != "" && isAheadOf(repoRoot, remote.FullSHA)
	res := Result{
		LocalSHA:  localSHA,
		RemoteSHA: remote.SHA,
		Message:   remote.Message,
		Checked:   checkOnly,
		Ahead:     ahead,
		UpToDate:  same || ahead,
	}
	if checkOnly || res.UpToDate {
		return res, nil
	}

	if _, err := exec.LookPath("go"); err != nil {
		return res, errors.New("go toolchain not found on PATH; install Go or run `go install github.com/Madis-O/CORVUS@latest`")
	}

	if repoRoot != "" {
		before, after, changed, err := updateFromGit(repoRoot, targetExe, emit)
		if err != nil {
			return res, err
		}
		if before != "" {
			res.LocalSHA = before
		}
		if after != "" {
			res.RemoteSHA = after
		}
		res.Method = "git"
		if !changed {
			res.UpToDate = true
			return res, nil
		}
		res.Updated = true
		writeMarkerSHA(after)
		return res, nil
	}

	if err := updateFromArchive(targetExe, remote.SHA, version, emit); err != nil {
		return res, err
	}
	res.Updated = true
	res.Method = "archive"
	writeMarkerSHA(remote.SHA)
	return res, nil
}

func resolveTargetExe(exe, repoRoot string) string {
	if repoRoot == "" {
		return exe
	}
	cleanExe := filepath.Clean(exe)
	cleanRepo := filepath.Clean(repoRoot)
	// If the binary already lives inside the git checkout (even if the checkout itself is under /tmp), keep it.
	if strings.EqualFold(filepath.Dir(cleanExe), cleanRepo) {
		return exe
	}
	low := strings.ToLower(cleanExe)
	if strings.Contains(low, "go-build") {
		name := "corvus"
		if runtime.GOOS == "windows" {
			name = "corvus.exe"
		}
		return filepath.Join(cleanRepo, name)
	}
	return exe
}

func findGitRoot(startDir string) string {
	for _, dir := range []string{startDir, "."} {
		abs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		if hasFile(filepath.Join(abs, "go.mod")) && hasPath(filepath.Join(abs, ".git")) {
			if raw, err := os.ReadFile(filepath.Join(abs, "go.mod")); err == nil && strings.Contains(string(raw), "github.com/"+RepoSlug) {
				return abs
			}
		}
	}
	return ""
}

func localGitHEAD(repoRoot string) string {
	if repoRoot == "" {
		return ""
	}
	out, err := exec.Command("git", "-C", repoRoot, "rev-parse", "--short=7", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isAheadOf(repoRoot, remoteFullSHA string) bool {
	return exec.Command("git", "-C", repoRoot, "merge-base", "--is-ancestor", remoteFullSHA, "HEAD").Run() == nil
}

func localVersionSHA(repoRoot, version string) string {
	if s := localGitHEAD(repoRoot); s != "" {
		return s
	}
	if s := readMarkerSHA(); s != "" {
		return s
	}
	if version != "" && version != "dev" {
		return version
	}
	return ""
}

func updateFromGit(repoRoot, targetExe string, emit func(string)) (before, after string, changed bool, err error) {
	// Never clobber local uncommitted changes
	status, err := exec.Command("git", "-C", repoRoot, "status", "--porcelain").Output()
	if err != nil {
		return "", "", false, fmt.Errorf("git status failed: %w", err)
	}
	if strings.TrimSpace(string(status)) != "" {
		return "", "", false, errors.New("working tree has uncommitted changes; commit or stash them before running corvus update")
	}

	before = localGitHEAD(repoRoot)
	emit("pulling latest commits ...")
	pull := exec.Command("git", "-C", repoRoot, "pull", "--ff-only")
	if out, err := pull.CombinedOutput(); err != nil {
		return before, "", false, fmt.Errorf("git pull failed: %s", strings.TrimSpace(string(out)))
	}
	after = localGitHEAD(repoRoot)
	if before != "" && after == before {
		return before, after, false, nil
	}
	emit("building CORVUS (" + after + ") ...")
	if err := buildAndSwap(repoRoot, targetExe, after); err != nil {
		return before, after, false, err
	}
	return before, after, true, nil
}

func updateFromArchive(targetExe, sha, version string, emit func(string)) error {
	tmpDir, err := os.MkdirTemp("", "corvus-update-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	emit("downloading CORVUS (" + sha + ") ...")
	zipPath := filepath.Join(tmpDir, "corvus.zip")
	if err := downloadArchive(zipPath, version); err != nil {
		return err
	}
	srcDir, err := extractZipSafe(zipPath, filepath.Join(tmpDir, "src"))
	if err != nil {
		return err
	}
	emit("building CORVUS (" + sha + ") ...")
	return buildAndSwap(srcDir, targetExe, sha)
}

func downloadArchive(dst, version string) error {
	client := &http.Client{Timeout: 60 * time.Second}
	var lastErr error
	for _, u := range []string{ArchiveURL, FallbackURL} {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "CORVUS/"+version)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("%s returned HTTP %d", u, resp.StatusCode)
			continue
		}
		f, err := os.Create(dst)
		if err != nil {
			resp.Body.Close()
			return err
		}
		_, err = io.Copy(f, io.LimitReader(resp.Body, 100<<20))
		resp.Body.Close()
		f.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	return fmt.Errorf("could not download archive: %w", lastErr)
}

// extractZipSafe extracts a GitHub repo zip with zip-slip protection and returns the top-level repo folder.
func extractZipSafe(zipPath, dstDir string) (string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	cleanDst := filepath.Clean(dstDir) + string(os.PathSeparator)
	topDir := ""
	for _, f := range zr.File {
		target := filepath.Join(dstDir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(filepath.Clean(target)+string(os.PathSeparator), cleanDst) && filepath.Clean(target) != filepath.Clean(dstDir) {
			return "", fmt.Errorf("unsafe path in archive: %s", f.Name)
		}
		if topDir == "" {
			if first, _, _ := strings.Cut(f.Name, "/"); first != "" {
				topDir = filepath.Join(dstDir, first)
			}
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return "", err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return "", err
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			return "", err
		}
		_, err = io.Copy(out, io.LimitReader(rc, 50<<20))
		rc.Close()
		out.Close()
		if err != nil {
			return "", err
		}
	}
	if topDir == "" {
		return "", errors.New("archive was empty")
	}
	return topDir, nil
}

func buildAndSwap(srcDir, targetExe, sha string) error {
	stageExe := targetExe + ".new"
	ldflags := "-X main.version=" + sha
	cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", stageExe, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(stageExe)
		return fmt.Errorf("go build failed: %s", strings.TrimSpace(string(out)))
	}
	return swapBinary(stageExe, targetExe)
}

// swapBinary replaces targetExe with stageExe.
// On Windows a running .exe cannot be overwritten, but it CAN be renamed aside (.pid.old) and cleaned up next run.
func swapBinary(stageExe, targetExe string) error {
	if runtime.GOOS != "windows" {
		if err := os.Rename(stageExe, targetExe); err != nil {
			_ = os.Remove(stageExe)
			return err
		}
		return nil
	}
	backup := fmt.Sprintf("%s.%d.old", targetExe, os.Getpid())
	if err := os.Rename(targetExe, backup); err != nil {
		_ = os.Remove(stageExe)
		return fmt.Errorf("could not move running binary aside: %w", err)
	}
	if err := os.Rename(stageExe, targetExe); err != nil {
		_ = os.Rename(backup, targetExe) // rollback
		_ = os.Remove(stageExe)
		return fmt.Errorf("could not install new binary: %w", err)
	}
	return nil
}

func markerPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".corvus.sha")
}

func readMarkerSHA() string {
	p := markerPath()
	if p == "" {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func writeMarkerSHA(sha string) {
	if p := markerPath(); p != "" && sha != "" {
		_ = os.WriteFile(p, []byte(sha+"\n"), 0o600)
	}
}

func hasFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func hasPath(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
