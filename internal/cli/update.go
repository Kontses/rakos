package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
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
	defaultRepoGitURL        = "https://github.com/Kontses/rakos.git"
	defaultRepoLatestRelease = "https://api.github.com/repos/Kontses/rakos/releases/latest"
	defaultRepoLatestCommit  = "https://api.github.com/repos/Kontses/rakos/commits/main"
)

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Name    string    `json:"name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type ghCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Message string `json:"message"`
	} `json:"commit"`
}

// cmdUpdate implements `rakos update` so users on Kali/Linux or Windows
// can upgrade Rakos with a single command from any directory.
func (a *App) cmdUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	checkOnly := fs.Bool("check", false, "check the latest available version on GitHub without installing")
	fromRelease := fs.Bool("release", false, "download a prebuilt binary from GitHub Releases instead of building from main")
	repoURL := fs.String("repo", defaultRepoGitURL, "Git repository URL for source updates")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	if *checkOnly {
		return a.checkRemoteStatus(ctx)
	}

	// If Rakos was installed via APT/dpkg (/usr/bin/rakos), delegate upgrades cleanly to apt-get
	// so package manager metadata and checksums stay consistent.
	if !*fromRelease && runtime.GOOS == "linux" && isManagedByDpkg() {
		fmt.Fprintln(a.Out, "[*] Detected APT/dpkg package installation — upgrading via apt-get...")
		updCmd := exec.CommandContext(ctx, "sudo", "apt-get", "update")
		updCmd.Stdin = os.Stdin
		updCmd.Stdout = a.Out
		updCmd.Stderr = a.Err
		if err := updCmd.Run(); err != nil {
			return fmt.Errorf("apt-get update failed: %w", err)
		}
		upgCmd := exec.CommandContext(ctx, "sudo", "apt-get", "install", "--only-upgrade", "-y", "rakos")
		upgCmd.Stdin = os.Stdin
		upgCmd.Stdout = a.Out
		upgCmd.Stderr = a.Err
		return upgCmd.Run()
	}

	if *fromRelease {
		return a.updateFromGitHubRelease(ctx)
	}

	// Default: if git is installed, clone the latest main into a clean temporary directory and run the official installer
	// so the binary, man page, Kali desktop entry, and shell integration are all updated together.
	if _, err := exec.LookPath("git"); err == nil {
		return a.updateFromGitSource(ctx, *repoURL)
	}

	// If git is unavailable (e.g., on a minimal system), fall back to downloading a prebuilt binary from GitHub Releases.
	fmt.Fprintln(a.Out, "[*] git not found — falling back to prebuilt binary download from GitHub Releases...")
	return a.updateFromGitHubRelease(ctx)
}

func (a *App) checkRemoteStatus(ctx context.Context) error {
	fmt.Fprintf(a.Out, "Local version : rakos v%s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)

	client := &http.Client{Timeout: 8 * time.Second}

	reqCommit, err := http.NewRequestWithContext(ctx, http.MethodGet, defaultRepoLatestCommit, nil)
	if err == nil {
		reqCommit.Header.Set("User-Agent", "rakos-cli/"+Version)
		if resp, err := client.Do(reqCommit); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var c ghCommit
				if json.NewDecoder(resp.Body).Decode(&c) == nil && len(c.SHA) >= 7 {
					firstLine := strings.Split(strings.TrimSpace(c.Commit.Message), "\n")[0]
					fmt.Fprintf(a.Out, "Latest main   : %s (%s)\n", c.SHA[:7], firstLine)
				}
			}
		}
	}

	reqRel, err := http.NewRequestWithContext(ctx, http.MethodGet, defaultRepoLatestRelease, nil)
	if err == nil {
		reqRel.Header.Set("User-Agent", "rakos-cli/"+Version)
		if resp, err := client.Do(reqRel); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var rel ghRelease
				if json.NewDecoder(resp.Body).Decode(&rel) == nil && rel.TagName != "" {
					fmt.Fprintf(a.Out, "Latest release: %s\n", rel.TagName)
				}
			}
		}
	}

	fmt.Fprintln(a.Out, "Run 'rakos update' to upgrade to the latest version.")
	return nil
}

func (a *App) updateFromGitSource(ctx context.Context, repoURL string) error {
	tmpDir, err := os.MkdirTemp("", "rakos-update-*")
	if err != nil {
		return fmt.Errorf("create temporary directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	fmt.Fprintf(a.Out, "[*] Fetching latest source from %s...\n", repoURL)
	cloneCmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", repoURL, tmpDir)
	cloneCmd.Stdout = a.Out
	cloneCmd.Stderr = a.Err
	if err := cloneCmd.Run(); err != nil {
		return fmt.Errorf("git clone failed: %w", err)
	}

	if runtime.GOOS == "windows" {
		psScript := filepath.Join(tmpDir, "scripts", "install.ps1")
		cmd := exec.CommandContext(ctx, "powershell", "-ExecutionPolicy", "Bypass", "-File", psScript)
		cmd.Dir = tmpDir
		cmd.Stdin = os.Stdin
		cmd.Stdout = a.Out
		cmd.Stderr = a.Err
		return cmd.Run()
	}

	shScript := filepath.Join(tmpDir, "scripts", "install.sh")
	cmd := exec.CommandContext(ctx, "bash", shScript)
	cmd.Dir = tmpDir
	cmd.Stdin = os.Stdin
	cmd.Stdout = a.Out
	cmd.Stderr = a.Err
	return cmd.Run()
}

func (a *App) updateFromGitHubRelease(ctx context.Context) error {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, defaultRepoLatestRelease, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "rakos-cli/"+Version)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("contact GitHub Releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return errors.New("no published GitHub Release tag found yet — run 'rakos update' without --release to upgrade directly from the main branch")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected GitHub API response: HTTP %d", resp.StatusCode)
	}

	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return fmt.Errorf("decode release JSON: %w", err)
	}

	wantAsset := fmt.Sprintf("rakos-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		wantAsset += ".exe"
	}

	var binURL, sumURL string
	for _, asset := range rel.Assets {
		if asset.Name == wantAsset {
			binURL = asset.BrowserDownloadURL
		}
		if asset.Name == "SHA256SUMS.txt" || asset.Name == "checksums.txt" {
			sumURL = asset.BrowserDownloadURL
		}
	}
	if binURL == "" {
		return fmt.Errorf("release %s does not contain prebuilt binary %s", rel.TagName, wantAsset)
	}

	tmpDir, err := os.MkdirTemp("", "rakos-rel-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	binPath := filepath.Join(tmpDir, wantAsset)
	fmt.Fprintf(a.Out, "[*] Downloading %s (%s)...\n", wantAsset, rel.TagName)
	if err := downloadToFile(ctx, client, binURL, binPath); err != nil {
		return err
	}

	if sumURL != "" {
		sumPath := filepath.Join(tmpDir, "checksums.txt")
		if err := downloadToFile(ctx, client, sumURL, sumPath); err == nil {
			if err := verifyFileChecksum(binPath, wantAsset, sumPath); err != nil {
				return err
			}
			fmt.Fprintln(a.Out, "[+] SHA-256 checksum verified successfully!")
		}
	}

	if err := os.Chmod(binPath, 0o755); err != nil && runtime.GOOS != "windows" {
		return err
	}

	exePath, err := os.Executable()
	if err != nil {
		exePath = "/usr/local/bin/rakos"
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	if runtime.GOOS != "windows" {
		if err := copyBinary(binPath, exePath); err != nil {
			// Αν απαιτείται sudo (π.χ. /usr/local/bin/rakos), κάνουμε atomic install + mv -f
			// αντί για σκέτο cp ώστε να αποφευχθεί το ETXTBSY ("Text file busy") σε ενεργή διεργασία.
			tmpTarget := exePath + ".new"
			instCmd := exec.CommandContext(ctx, "sudo", "install", "-m", "0755", binPath, tmpTarget)
			instCmd.Stdin = os.Stdin
			instCmd.Stdout = a.Out
			instCmd.Stderr = a.Err
			if sErr := instCmd.Run(); sErr != nil {
				return fmt.Errorf("stage %s: %w", tmpTarget, sErr)
			}
			mvCmd := exec.CommandContext(ctx, "sudo", "mv", "-f", tmpTarget, exePath)
			mvCmd.Stdin = os.Stdin
			mvCmd.Stdout = a.Out
			mvCmd.Stderr = a.Err
			if mErr := mvCmd.Run(); mErr != nil {
				return fmt.Errorf("replace %s: %w", exePath, mErr)
			}
		}
	} else {
		oldPath := exePath + ".old"
		_ = os.Remove(oldPath)
		_ = os.Rename(exePath, oldPath)
		if err := copyBinary(binPath, exePath); err != nil {
			return err
		}
	}

	fmt.Fprintf(a.Out, "[+] Rakos successfully upgraded to %s!\n", rel.TagName)
	return nil
}

func downloadToFile(ctx context.Context, client *http.Client, url, dst string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "rakos-cli/"+Version)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}

func verifyFileChecksum(binPath, assetName, checksumsPath string) error {
	rawSums, err := os.ReadFile(checksumsPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(binPath)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	actualHex := hex.EncodeToString(sum[:])

	for _, line := range strings.Split(string(rawSums), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && filepath.Base(strings.TrimPrefix(fields[1], "*")) == assetName {
			if !strings.EqualFold(fields[0], actualHex) {
				return fmt.Errorf("SHA-256 checksum mismatch for %s: expected %s, got %s", assetName, fields[0], actualHex)
			}
			return nil
		}
	}
	return nil
}

func copyBinary(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmpDst := dst + ".new"
	out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	return os.Rename(tmpDst, dst)
}

func isManagedByDpkg() bool {
	if _, err := exec.LookPath("dpkg"); err != nil {
		return false
	}
	exePath, err := os.Executable()
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	return exec.Command("dpkg", "-S", exePath).Run() == nil
}
