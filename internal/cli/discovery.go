package cli

import (
	"os"
	"path/filepath"
	"strings"
)

// DiscoverDBPath resolves the engagement.db path when --db is not explicitly provided:
// 1. $RAKOS_DB (if set)
// 2. ./engagement.db in the current working directory ($PWD)
// 3. Git-style walk-up through parent directories (e.g., when inside recon/ or exploits/)
// 4. ~/Targets/$TARGET/engagement.db (when $TARGET is set via the shell integration)
// 5. Fallback to "engagement.db" in the current directory.
func DiscoverDBPath(startDir string) string {
	if envDB := strings.TrimSpace(os.Getenv("RAKOS_DB")); envDB != "" {
		return envDB
	}

	cwd := startDir
	if strings.TrimSpace(cwd) == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}

	homeDir, _ := os.UserHomeDir()
	cleanHome := ""
	if homeDir != "" {
		cleanHome = filepath.Clean(homeDir)
	}

	// 1 & 2. Check the current directory and walk up parent directories (stopping at $HOME or filesystem root).
	if cwd != "" {
		cur := filepath.Clean(cwd)
		for {
			candidate := filepath.Join(cur, "engagement.db")
			if fileExists(candidate) {
				return candidate
			}
			// Do not walk above $HOME to avoid unnecessary lookups in /home or /.
			if cleanHome != "" && strings.EqualFold(cur, cleanHome) {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}

	// 3. Fallback to ~/Targets/$TARGET/engagement.db (or recursively inside subdirectories such as ~/Targets/HTB/Theory/$TARGET/engagement.db).
	if targetEnv := strings.TrimSpace(os.Getenv("TARGET")); targetEnv != "" && cleanHome != "" {
		targetsRoot := TargetsRootDir()
		candidate := filepath.Join(targetsRoot, targetEnv, "engagement.db")
		if fileExists(candidate) {
			return candidate
		}
		if resolvedDir, _, err := ResolveExistingTargetPath(targetEnv, "", targetsRoot); err == nil && resolvedDir != "" {
			nested := filepath.Join(resolvedDir, "engagement.db")
			if fileExists(nested) {
				return nested
			}
		}
	}

	return "engagement.db"
}

// TargetOrEnv returns the explicit target value if provided, otherwise falls back to the $TARGET environment variable.
func TargetOrEnv(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(os.Getenv("TARGET"))
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}
