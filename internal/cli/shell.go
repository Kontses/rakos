package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

// Internal workspace subdirectories excluded during recursive target discovery inside ~/Targets.
var internalWorkspaceDirs = map[string]bool{
	"recon":        true,
	"exploits":     true,
	"loot":         true,
	"evidence":     true,
	".agents":      true,
	".git":         true,
	"node_modules": true,
}

// TargetWorkspaceInfo describes a discovered target workspace inside ~/Targets.
type TargetWorkspaceInfo struct {
	Name    string `json:"name"`
	RelPath string `json:"rel_path"`
	AbsPath string `json:"abs_path"`
	HasDB   bool   `json:"has_db"`
}

// TargetsRootDir returns the root directory for target workspaces ($RAKOS_TARGETS_DIR or ~/Targets by default).
func TargetsRootDir() string {
	if custom := strings.TrimSpace(os.Getenv("RAKOS_TARGETS_DIR")); custom != "" {
		return expandHomePath(custom)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Targets")
	}
	return "Targets"
}

// expandHomePath expands a leading ~ to the user's home directory ($HOME / %USERPROFILE%).
func expandHomePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, filepath.FromSlash(p[2:]))
		}
	}
	return filepath.FromSlash(p)
}

// GenerateNotesTemplate builds a structured notes.md template without relying on external shell/sed scripts.
func GenerateNotesTemplate(targetName, absDir string, now time.Time) string {
	name := strings.TrimSpace(targetName)
	if name == "" {
		name = "target"
	}
	return fmt.Sprintf(`# 🎯 Target: %s

- **Start Date:** %s
- **Workspace:** `+"`%s`"+`
- **Rakos Database:** `+"`engagement.db`"+`

---

## ⚡ Quick Commands (Rakos Auto-Ingest Compatible)

`+"```bash"+`
# Start passive workspace watcher (in a separate split/tab)
rakos watch .

# Initial Nmap scan (-oA so Rakos automatically ingests the .xml output)
nmap -sC -sV -oA recon/nmap_initial %s

# Web Directory / VHost Fuzzing (-of json for automatic ingestion)
ffuf -u http://%s/FUZZ -w /usr/share/wordlists/dirb/common.txt -of json -o recon/ffuf_root.json

# Vulnerability Scanning (-jsonl)
nuclei -u http://%s -jsonl -o recon/nuclei.jsonl

# SMB / Active Directory Enumeration (--log)
nxc smb %s -u '' -p '' --shares --log recon/nxc_smb.log

# Hash Cracking with automatic Rakos correlation (--potfile-path)
hashcat -m 1000 loot/hashes.txt /usr/share/wordlists/rockyou.txt --potfile-path loot/hashcat.potfile
`+"```"+`

---

## 1. Attack Surface & Open Ports (Ports / Services)

| Port | Service / Version | Notes |
| :--- | :--- | :--- |
|      |                   |       |

---

## 2. Reconnaissance & Enumeration

- 

---

## 3. Initial Foothold

- **Attack Vector:** 
- **Reproduction Steps:**

---

## 4. Privilege Escalation & Lateral Movement (Pivoting)

- 

---

## 5. Credentials & Loot (Secrets / Keys)

| Username | Secret / Hash | Service / Scope | Status |
| :--- | :--- | :--- | :--- |
|          |               |                 |        |

---

## 6. Flags & Evidence

- `+"`user.txt`"+`: 
- `+"`root.txt`"+`: 
`, name, now.Format("2006-01-02 15:04"), filepath.ToSlash(absDir), name, name, name, name)
}

// EnsureNotesFile creates notes.md inside the target directory ONLY if it does not already exist.
func EnsureNotesFile(targetDir, customName string) (bool, string, error) {
	absDir, err := filepath.Abs(targetDir)
	if err != nil {
		absDir = filepath.Clean(targetDir)
	}
	notesPath := filepath.Join(targetDir, "notes.md")
	if fileExists(notesPath) {
		return false, notesPath, nil
	}

	targetName := strings.TrimSpace(customName)
	if targetName == "" {
		targetName = filepath.Base(absDir)
	}
	content := GenerateNotesTemplate(targetName, absDir, time.Now())
	if err := os.WriteFile(notesPath, []byte(content), 0o644); err != nil {
		return false, notesPath, err
	}
	return true, notesPath, nil
}

// ResolveMkTargetPath implements dual-mode, path-aware target directory resolution for mktarget:
//   - Supports absolute paths (/home/user/Targets/HTB/Theory/Lab1), ~/..., ./..., ../...
//   - If the user is already inside a category directory under ~/Targets (e.g. cd ~/Targets/HTB/Theory)
//     that is NOT an initialized target workspace, `mktarget Lab1` creates `~/Targets/HTB/Theory/Lab1`.
//   - If the user is outside ~/Targets (or inside an active target workspace with engagement.db),
//     `mktarget HTB/Theory/Lab1` or `mktarget 10.10.10.5` creates the workspace under ~/Targets.
func ResolveMkTargetPath(arg, cwd, targetsRoot string) (string, string, error) {
	raw := strings.TrimSpace(arg)
	if raw == "" {
		return "", "", errors.New("target name or path is required")
	}

	if strings.TrimSpace(cwd) == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}
	if strings.TrimSpace(targetsRoot) == "" {
		targetsRoot = TargetsRootDir()
	}

	absRoot, err := filepath.Abs(targetsRoot)
	if err != nil {
		absRoot = filepath.Clean(targetsRoot)
	}
	absCwd := ""
	if cwd != "" {
		if c, err := filepath.Abs(cwd); err == nil {
			absCwd = c
		} else {
			absCwd = filepath.Clean(cwd)
		}
	}

	expanded := expandHomePath(raw)
	isExplicitRel := strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") ||
		strings.HasPrefix(raw, `.\`) || strings.HasPrefix(raw, `..\`) || raw == "."

	var resolved string
	switch {
	case filepath.IsAbs(expanded) || strings.HasPrefix(raw, "~"):
		resolved = expanded

	case isExplicitRel && absCwd != "":
		resolved = filepath.Join(absCwd, expanded)

	case absCwd != "" && isSubpathOrEqual(absCwd, absRoot) && !isInsideInitializedTarget(absCwd, absRoot):
		// Currently inside a category directory (e.g. ~/Targets/HTB/Theory).
		// Avoid duplicating the prefix if the user ran `mktarget HTB/Theory/Lab1` while already in Theory/.
		relCwd, relErr := filepath.Rel(absRoot, absCwd)
		cleanArg := filepath.Clean(expanded)
		if relErr == nil && relCwd != "." {
			prefix := relCwd + string(filepath.Separator)
			if strings.HasPrefix(strings.ToLower(cleanArg), strings.ToLower(prefix)) {
				resolved = filepath.Join(absRoot, cleanArg)
				break
			}
		}
		resolved = filepath.Join(absCwd, cleanArg)

	default:
		resolved = filepath.Join(absRoot, filepath.Clean(expanded))
	}

	absTarget, err := filepath.Abs(resolved)
	if err != nil {
		absTarget = filepath.Clean(resolved)
	}
	targetName := filepath.Base(absTarget)
	return absTarget, targetName, nil
}

// isSubpathOrEqual safely reports whether path is inside (or equal to) root.
func isSubpathOrEqual(path, root string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// isInsideInitializedTarget reports whether cwd is already inside an initialized target workspace (contains engagement.db).
func isInsideInitializedTarget(cwd, targetsRoot string) bool {
	cur := filepath.Clean(cwd)
	cleanRoot := filepath.Clean(targetsRoot)
	for {
		if strings.EqualFold(cur, cleanRoot) {
			return false
		}
		if fileExists(filepath.Join(cur, "engagement.db")) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

// DiscoverAllTargets recursively discovers all target workspaces inside ~/Targets (up to depth 6).
func DiscoverAllTargets(targetsRoot string) ([]TargetWorkspaceInfo, error) {
	if strings.TrimSpace(targetsRoot) == "" {
		targetsRoot = TargetsRootDir()
	}
	absRoot, err := filepath.Abs(targetsRoot)
	if err != nil {
		absRoot = filepath.Clean(targetsRoot)
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return nil, nil
	}

	var results []TargetWorkspaceInfo
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if strings.EqualFold(path, absRoot) {
			return nil
		}

		name := d.Name()
		if strings.HasPrefix(name, ".") || internalWorkspaceDirs[strings.ToLower(name)] {
			return filepath.SkipDir
		}

		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/") + 1
		if depth > 6 {
			return filepath.SkipDir
		}

		hasDB := fileExists(filepath.Join(path, "engagement.db"))
		hasNotes := fileExists(filepath.Join(path, "notes.md"))
		hasRecon := dirExists(filepath.Join(path, "recon"))

		if hasDB || hasNotes || hasRecon {
			results = append(results, TargetWorkspaceInfo{
				Name:    name,
				RelPath: filepath.ToSlash(rel),
				AbsPath: path,
				HasDB:   hasDB,
			})
			// A target workspace does not contain nested target workspaces — skip subdirectories for fast traversal.
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(results, func(i, j int) bool {
		return strings.ToLower(results[i].RelPath) < strings.ToLower(results[j].RelPath)
	})
	return results, nil
}

// ResolveExistingTargetPath locates an existing target directory (even when nested 2-5 levels deep under ~/Targets).
func ResolveExistingTargetPath(query, cwd, targetsRoot string) (string, string, error) {
	raw := strings.TrimSpace(query)
	if raw == "" {
		return "", "", errors.New("target name or path is required")
	}

	if strings.TrimSpace(cwd) == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}
	if strings.TrimSpace(targetsRoot) == "" {
		targetsRoot = TargetsRootDir()
	}

	expanded := expandHomePath(raw)

	// 1. Explicit path (absolute, ~/..., or ./...)
	if filepath.IsAbs(expanded) || strings.HasPrefix(raw, "~") ||
		strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") ||
		strings.HasPrefix(raw, `.\`) || strings.HasPrefix(raw, `..\`) {
		cand := expanded
		if !filepath.IsAbs(cand) && cwd != "" {
			cand = filepath.Join(cwd, cand)
		}
		if abs, err := filepath.Abs(cand); err == nil && dirExists(abs) {
			return abs, filepath.Base(abs), nil
		}
	}

	// 2. Direct match in current working directory (unless it is an internal workspace folder such as recon/)
	if cwd != "" && !internalWorkspaceDirs[strings.ToLower(raw)] {
		cand := filepath.Join(cwd, expanded)
		if abs, err := filepath.Abs(cand); err == nil && dirExists(abs) && isSubpathOrEqual(abs, targetsRoot) {
			return abs, filepath.Base(abs), nil
		}
	}

	// 3. Direct match under ~/Targets/<query>
	candRoot := filepath.Join(targetsRoot, expanded)
	if abs, err := filepath.Abs(candRoot); err == nil && dirExists(abs) {
		return abs, filepath.Base(abs), nil
	}

	// 4. Smart recursive lookup across the ~/Targets tree
	targets, err := DiscoverAllTargets(targetsRoot)
	if err != nil {
		return "", "", err
	}

	qLower := strings.ToLower(filepath.ToSlash(strings.TrimSuffix(strings.TrimSuffix(raw, "/"), `\`)))

	// 4a. Exact directory name match (e.g. `settarget SQLi-Lab` -> `HTB/Theory/SQLi-Lab`)
	var exactName []TargetWorkspaceInfo
	for _, t := range targets {
		if strings.ToLower(t.Name) == qLower {
			exactName = append(exactName, t)
		}
	}
	if len(exactName) == 1 {
		return exactName[0].AbsPath, exactName[0].Name, nil
	}
	if len(exactName) > 1 {
		return "", "", ambiguousTargetsError(raw, exactName)
	}

	// 4b. Relative path suffix match (e.g. `settarget Theory/SQLi-Lab`)
	var suffixMatches []TargetWorkspaceInfo
	for _, t := range targets {
		relLower := strings.ToLower(t.RelPath)
		if relLower == qLower || strings.HasSuffix(relLower, "/"+qLower) {
			suffixMatches = append(suffixMatches, t)
		}
	}
	if len(suffixMatches) == 1 {
		return suffixMatches[0].AbsPath, suffixMatches[0].Name, nil
	}
	if len(suffixMatches) > 1 {
		return "", "", ambiguousTargetsError(raw, suffixMatches)
	}

	// 4c. Unique substring match (e.g. `settarget 41.106` -> `10.129.41.106`)
	var partialMatches []TargetWorkspaceInfo
	for _, t := range targets {
		if strings.Contains(strings.ToLower(t.RelPath), qLower) {
			partialMatches = append(partialMatches, t)
		}
	}
	if len(partialMatches) == 1 {
		return partialMatches[0].AbsPath, partialMatches[0].Name, nil
	}
	if len(partialMatches) > 1 {
		return "", "", ambiguousTargetsError(raw, partialMatches)
	}

	return "", "", fmt.Errorf("target %q not found under %s", raw, targetsRoot)
}

func ambiguousTargetsError(query string, matches []TargetWorkspaceInfo) error {
	var opts []string
	for _, m := range matches {
		opts = append(opts, m.RelPath)
	}
	return fmt.Errorf("multiple targets match %q — please specify a more exact path: %s", query, strings.Join(opts, ", "))
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// cmdTarget implements `rakos target <mk|set|list|dirs>` powering the shell integration.
func (a *App) cmdTarget(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.cmdTargetList(nil)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	subArgs := args[1:]

	switch sub {
	case "mk", "create", "new":
		return a.cmdTargetMk(ctx, subArgs)
	case "set", "resolve", "find":
		return a.cmdTargetSet(subArgs)
	case "list", "ls":
		return a.cmdTargetList(subArgs)
	case "dirs", "categories":
		return a.cmdTargetDirs(subArgs)
	default:
		return fmt.Errorf("unknown subcommand 'rakos target %s' (available: mk, set, list, dirs)", sub)
	}
}

func (a *App) cmdTargetMk(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("target mk", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	shellEval := fs.Bool("shell-eval", false, "output 3 lines (dir, name, db) for shell hook consumption")
	noAgy := fs.Bool("no-agy", false, "skip generating the Antigravity skill")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: mktarget <IP | Name | Category/Target>")
	}

	absDir, targetName, err := ResolveMkTargetPath(fs.Arg(0), "", "")
	if err != nil {
		return err
	}

	// Initialize full workspace (recon/, exploits/, loot/, evidence/, notes.md, engagement.db & Agy skill)
	initArgs := []string{absDir}
	if !*noAgy {
		initArgs = append(initArgs, "--agy")
	}

	// In --shell-eval mode, send informational messages to stderr so stdout contains strictly the 3 machine-readable lines.
	infoApp := a
	if *shellEval {
		infoApp = &App{In: a.In, Out: a.Err, Err: a.Err}
	}
	if err := infoApp.cmdInit(ctx, "", initArgs); err != nil {
		return err
	}

	dbPath := filepath.Join(absDir, "engagement.db")
	if *shellEval {
		fmt.Fprintf(a.Out, "%s\n%s\n%s\n", absDir, targetName, dbPath)
	}
	return nil
}

func (a *App) cmdTargetSet(args []string) error {
	fs := flag.NewFlagSet("target set", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	shellEval := fs.Bool("shell-eval", false, "output 3 lines (dir, name, db) for shell hook consumption")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: settarget <Name | Category/Target | Partial_IP>")
	}

	absDir, targetName, err := ResolveExistingTargetPath(fs.Arg(0), "", "")
	if err != nil {
		return err
	}

	// If this was a legacy target folder without engagement.db, initialize the database non-destructively.
	dbPath := filepath.Join(absDir, "engagement.db")
	if !fileExists(dbPath) {
		st, _, openErr := openEngine(dbPath)
		if openErr == nil {
			_ = st.Close()
		}
	}

	if *shellEval {
		fmt.Fprintf(a.Err, "[🎯 %s] Active target -> %s\n", targetName, absDir)
		fmt.Fprintf(a.Out, "%s\n%s\n%s\n", absDir, targetName, dbPath)
		return nil
	}

	fmt.Fprintf(a.Out, "%s\n", absDir)
	return nil
}

func (a *App) cmdTargetList(args []string) error {
	fs := flag.NewFlagSet("target list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	plain := fs.Bool("plain", false, "plain list of target names/paths for shell tab-completion")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	root := TargetsRootDir()
	targets, err := DiscoverAllTargets(root)
	if err != nil {
		return err
	}

	if *plain {
		seen := make(map[string]bool)
		for _, t := range targets {
			if !seen[t.Name] {
				fmt.Fprintln(a.Out, t.Name)
				seen[t.Name] = true
			}
			if t.RelPath != t.Name {
				fmt.Fprintln(a.Out, t.RelPath)
			}
		}
		return nil
	}

	if len(targets) == 0 {
		fmt.Fprintf(a.Out, "No targets found under %s (create one with: mktarget <name>)\n", root)
		return nil
	}

	activeDB := strings.TrimSpace(os.Getenv("RAKOS_DB"))
	activeTarget := strings.TrimSpace(os.Getenv("TARGET"))

	tw := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ACTIVE\tTARGET\tPATH (~/Targets/)\tRAKOS DB")
	for _, t := range targets {
		marker := ""
		dbCandidate := filepath.Join(t.AbsPath, "engagement.db")
		if (activeDB != "" && strings.EqualFold(filepath.Clean(activeDB), filepath.Clean(dbCandidate))) ||
			(activeDB == "" && activeTarget != "" && strings.EqualFold(activeTarget, t.Name)) {
			marker = "🎯 *"
		}
		dbStatus := "yes"
		if !t.HasDB {
			dbStatus = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", marker, t.Name, t.RelPath, dbStatus)
	}
	return tw.Flush()
}

// DiscoverCategoryDirs returns all existing category/organization directories inside ~/Targets
// (e.g. Clients/, Labs/, TryHackMe/, IoT/, HTB/Theory/) so `mktarget <TAB>` can autocomplete prefixes.
func DiscoverCategoryDirs(targetsRoot string) ([]string, error) {
	if strings.TrimSpace(targetsRoot) == "" {
		targetsRoot = TargetsRootDir()
	}
	absRoot, err := filepath.Abs(targetsRoot)
	if err != nil {
		absRoot = filepath.Clean(targetsRoot)
	}
	info, err := os.Stat(absRoot)
	if err != nil || !info.IsDir() {
		return nil, nil
	}

	var dirs []string
	_ = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || !d.IsDir() {
			return nil
		}
		if strings.EqualFold(path, absRoot) {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") || internalWorkspaceDirs[strings.ToLower(name)] {
			return filepath.SkipDir
		}
		// Leaf target workspaces (containing engagement.db) are not suggested as category folders.
		if fileExists(filepath.Join(path, "engagement.db")) {
			return filepath.SkipDir
		}
		rel, relErr := filepath.Rel(absRoot, path)
		if relErr != nil {
			return nil
		}
		if strings.Count(filepath.ToSlash(rel), "/")+1 > 5 {
			return filepath.SkipDir
		}
		dirs = append(dirs, filepath.ToSlash(rel)+"/")
		return nil
	})

	sort.Strings(dirs)
	return dirs, nil
}

func (a *App) cmdTargetDirs(args []string) error {
	fs := flag.NewFlagSet("target dirs", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	_ = fs.Bool("plain", true, "plain list of category directories for tab-completion")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	dirs, err := DiscoverCategoryDirs(TargetsRootDir())
	if err != nil {
		return err
	}
	for _, d := range dirs {
		fmt.Fprintln(a.Out, d)
	}
	return nil
}

// cmdShell εκτυπώνει το shell integration script (π.χ. `eval "$(rakos shell zsh [--wrap])"`).
func (a *App) cmdShell(args []string) error {
	shellName := "zsh"
	wrapTools := false
	for _, arg := range args {
		t := strings.ToLower(strings.TrimSpace(arg))
		switch t {
		case "":
			continue
		case "--wrap", "-wrap", "--wrap-tools", "-wrap-tools":
			wrapTools = true
		default:
			shellName = t
		}
	}

	switch shellName {
	case "zsh":
		out := zshShellHook
		if wrapTools {
			out += posixToolWrappers
		} else {
			out += zshMissingFlagsHintHook
		}
		_, err := fmt.Fprint(a.Out, out)
		return err
	case "bash", "sh":
		out := bashShellHook
		if wrapTools {
			out += posixToolWrappers
		}
		_, err := fmt.Fprint(a.Out, out)
		return err
	case "powershell", "pwsh", "ps1":
		out := powershellHook
		if wrapTools {
			out += powershellToolWrappers
		}
		_, err := fmt.Fprint(a.Out, out)
		return err
	default:
		return fmt.Errorf("unsupported shell %q (supported: zsh, bash, powershell)", shellName)
	}
}

const posixTargetFunctions = `# Rakos Shell Integration — Path-Aware Workspace Functions (mktarget, settarget, lstargets, cltarget, rk)
unalias mktarget settarget lstargets cltarget rk 2>/dev/null || true

rk() {
    command rakos run -- "$@"
}

mktarget() {
    if [ $# -eq 0 ]; then
        echo "Usage: mktarget <IP | Name | Category/Target>" >&2
        return 1
    fi
    local _rakos_out _target_dir _target_name _target_db
    _rakos_out="$(command rakos target mk --shell-eval "$@")" || return $?
    {
        IFS= read -r _target_dir
        IFS= read -r _target_name
        IFS= read -r _target_db
    } <<EOF
$_rakos_out
EOF
    export TARGET="$_target_name"
    export RAKOS_DB="$_target_db"
    cd "$_target_dir" || return 1
}

settarget() {
    if [ $# -eq 0 ]; then
        echo "Usage: settarget <Name | Category/Target>" >&2
        return 1
    fi
    local _rakos_out _target_dir _target_name _target_db
    _rakos_out="$(command rakos target set --shell-eval "$@")" || return $?
    {
        IFS= read -r _target_dir
        IFS= read -r _target_name
        IFS= read -r _target_db
    } <<EOF
$_rakos_out
EOF
    export TARGET="$_target_name"
    export RAKOS_DB="$_target_db"
    cd "$_target_dir" || return 1
}

lstargets() {
    command rakos target list "$@"
}

cltarget() {
    unset TARGET
    unset RAKOS_DB
    echo "[*] Cleared active target (\$TARGET & \$RAKOS_DB)." >&2
}
`

const zshShellHook = posixTargetFunctions + `
# Zsh Tab-Completion for settarget (targets) & mktarget (category directories under ~/Targets/)
_rakos_settarget_completions() {
    local -a targets
    targets=("${(@f)$(command rakos target list --plain 2>/dev/null)}")
    _describe 'targets' targets
}
_rakos_mktarget_completions() {
    local -a cats
    cats=("${(@f)$(command rakos target dirs 2>/dev/null)}")
    compadd -S '' -- "${cats[@]}"
}
if command -v compdef >/dev/null 2>&1; then
    compdef _rakos_settarget_completions settarget
    compdef _rakos_mktarget_completions mktarget
fi
`

const bashShellHook = posixTargetFunctions + `
# Bash Tab-Completion for settarget & mktarget
_rakos_settarget_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local IFS=$'\n'
    COMPREPLY=($(compgen -W "$(command rakos target list --plain 2>/dev/null)" -- "$cur"))
}
_rakos_mktarget_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local IFS=$'\n'
    COMPREPLY=($(compgen -W "$(command rakos target dirs 2>/dev/null)" -- "$cur"))
    compopt -o nospace 2>/dev/null || true
}
complete -F _rakos_settarget_completions settarget 2>/dev/null || true
complete -F _rakos_mktarget_completions mktarget 2>/dev/null || true
`

const powershellHook = `# Rakos PowerShell Integration (mktarget, settarget, lstargets, cltarget, rk)
function global:rk {
    & rakos run -- @args
}

function global:mktarget {
    if ($args.Count -eq 0) {
        Write-Error "Usage: mktarget <IP | Name | Category/Target>"
        return
    }
    $out = & rakos target mk --shell-eval @args
    if ($LASTEXITCODE -ne 0) { return }
    $lines = $out -split "` + "`r?`n" + `" | Where-Object { $_ -ne "" }
    if ($lines.Count -ge 3) {
        $env:TARGET = $lines[1]
        $env:RAKOS_DB = $lines[2]
        Set-Location -LiteralPath $lines[0]
    }
}

function global:settarget {
    if ($args.Count -eq 0) {
        Write-Error "Usage: settarget <Name | Category/Target>"
        return
    }
    $out = & rakos target set --shell-eval @args
    if ($LASTEXITCODE -ne 0) { return }
    $lines = $out -split "` + "`r?`n" + `" | Where-Object { $_ -ne "" }
    if ($lines.Count -ge 3) {
        $env:TARGET = $lines[1]
        $env:RAKOS_DB = $lines[2]
        Set-Location -LiteralPath $lines[0]
    }
}

function global:lstargets {
    & rakos target list @args
}

function global:cltarget {
    Remove-Item Env:\TARGET -ErrorAction SilentlyContinue
    Remove-Item Env:\RAKOS_DB -ErrorAction SilentlyContinue
    Write-Host "[*] Cleared active target (` + "`$env:TARGET & `$env:RAKOS_DB" + `)."
}
`

const posixToolWrappers = `
# Opt-in Auto-Capture Wrappers (--wrap): route recon tools through 'rakos run' when a workspace is active
_rakos_has_active_workspace() {
    [ -n "${RAKOS_DB:-}" ] || [ -f "./engagement.db" ] || [ -f "../engagement.db" ]
}

nmap() {
    if _rakos_has_active_workspace; then command rakos run -- nmap "$@"; else command nmap "$@"; fi
}
ffuf() {
    if _rakos_has_active_workspace; then command rakos run -- ffuf "$@"; else command ffuf "$@"; fi
}
nuclei() {
    if _rakos_has_active_workspace; then command rakos run -- nuclei "$@"; else command nuclei "$@"; fi
}
nxc() {
    if _rakos_has_active_workspace; then command rakos run -- nxc "$@"; else command nxc "$@"; fi
}
netexec() {
    if _rakos_has_active_workspace; then command rakos run -- netexec "$@"; else command netexec "$@"; fi
}
gobuster() {
    if _rakos_has_active_workspace; then command rakos run -- gobuster "$@"; else command gobuster "$@"; fi
}
aws() {
    if _rakos_has_active_workspace; then
        case "${1:-}" in
            s3|s3api) command rakos run -- aws "$@" ;;
            *) command aws "$@" ;;
        esac
    else
        command aws "$@"
    fi
}
`

const zshMissingFlagsHintHook = `
# Non-intrusive Zsh preexec hint when running recon tools without output flags inside an active target
_rakos_preexec_hint() {
    [ -n "${RAKOS_NO_HINTS:-}" ] && return 0
    [ -z "${RAKOS_DB:-}" ] && [ ! -f "./engagement.db" ] && return 0
    local cmd="$1"
    case "$cmd" in
        rk\ *|rakos\ *) return 0 ;;
        *nmap\ *)
            case "$cmd" in *-oX*|*-oA*|*-h*|*--help*) ;; *)
                echo "[rakos hint] Missing -oX/-oA on nmap — prefix with 'rk' (or use 'rakos shell zsh --wrap') to auto-capture." >&2 ;;
            esac ;;
        *nxc\ *|*netexec\ *)
            case "$cmd" in *--log*|*-h*|*--help*) ;; *)
                echo "[rakos hint] Missing --log on nxc — prefix with 'rk' (or use 'rakos shell zsh --wrap') to auto-capture." >&2 ;;
            esac ;;
        *ffuf\ *)
            case "$cmd" in *-of\ json*|*-o\ *|*-h*|*--help*) ;; *)
                echo "[rakos hint] Missing -of json -o on ffuf — prefix with 'rk' (or use 'rakos shell zsh --wrap') to auto-capture." >&2 ;;
            esac ;;
        *nuclei\ *)
            case "$cmd" in *-jsonl*|*-o\ *|*-h*|*--help*) ;; *)
                echo "[rakos hint] Missing -jsonl -o on nuclei — prefix with 'rk' (or use 'rakos shell zsh --wrap') to auto-capture." >&2 ;;
            esac ;;
        *gobuster\ *)
            case "$cmd" in *-o\ *|*--output*|*-h*|*--help*) ;; *)
                echo "[rakos hint] Missing -o on gobuster — prefix with 'rk' (or use 'rakos shell zsh --wrap') to auto-capture." >&2 ;;
            esac ;;
        *aws\ s3\ *|*aws\ s3api\ *)
            echo "[rakos hint] Running AWS S3 without capture — prefix with 'rk' (or use 'rakos shell zsh --wrap') to auto-ingest buckets." >&2 ;;
    esac
}
if command -v add-zsh-hook >/dev/null 2>&1; then
    autoload -Uz add-zsh-hook
    add-zsh-hook preexec _rakos_preexec_hint
fi
`

const powershellToolWrappers = `
# Opt-in Auto-Capture Wrappers (--wrap) for PowerShell
function global:_RakosHasActiveWorkspace {
    return (-not [string]::IsNullOrEmpty($env:RAKOS_DB)) -or (Test-Path ".\engagement.db") -or (Test-Path "..\engagement.db")
}
function global:nmap   { if (_RakosHasActiveWorkspace) { & rakos run -- nmap @args }   else { & (Get-Command nmap -CommandType Application).Source @args } }
function global:ffuf   { if (_RakosHasActiveWorkspace) { & rakos run -- ffuf @args }   else { & (Get-Command ffuf -CommandType Application).Source @args } }
function global:nuclei { if (_RakosHasActiveWorkspace) { & rakos run -- nuclei @args } else { & (Get-Command nuclei -CommandType Application).Source @args } }
function global:nxc    { if (_RakosHasActiveWorkspace) { & rakos run -- nxc @args }    else { & (Get-Command nxc -CommandType Application).Source @args } }
function global:gobuster { if (_RakosHasActiveWorkspace) { & rakos run -- gobuster @args } else { & (Get-Command gobuster -CommandType Application).Source @args } }
function global:aws {
    if ((_RakosHasActiveWorkspace) -and ($args.Count -gt 0) -and ($args[0] -in @("s3", "s3api"))) {
        & rakos run -- aws @args
    } else {
        & (Get-Command aws -CommandType Application).Source @args
    }
}
`
