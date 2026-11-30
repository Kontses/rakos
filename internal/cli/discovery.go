package cli

import (
	"os"
	"path/filepath"
	"strings"
)

// DiscoverDBPath επιλύει έξυπνα τη διαδρομή της engagement.db όταν δεν δόθηκε ρητά --db:
// 1. $SECMIND_DB (αν έχει οριστεί)
// 2. ./engagement.db στον τρέχοντα φάκελο ($PWD)
// 3. Git-style Walk-Up στους γονικούς φακέλους (π.χ. όταν βρίσκεσαι μέσα στο recon/ ή exploits/)
// 4. ~/Targets/$TARGET/engagement.db (αν υπάρχει ενεργό $TARGET στο Kali Zsh setup!)
// 5. Fallback σε "engagement.db" στον τρέχοντα φάκελο.
func DiscoverDBPath(startDir string) string {
	if envDB := strings.TrimSpace(os.Getenv("SECMIND_DB")); envDB != "" {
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

	// 1 & 2. Έλεγχος τρέχοντος φακέλου και Walk-Up στους γονικούς φακέλους (μέχρι το $HOME ή filesystem root).
	if cwd != "" {
		cur := filepath.Clean(cwd)
		for {
			candidate := filepath.Join(cur, "engagement.db")
			if fileExists(candidate) {
				return candidate
			}
			// Δεν ανεβαίνουμε πάνω από το $HOME για να μη ψάχνουμε άσκοπα στο /home ή /.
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

	// 3. Fallback στο ~/Targets/$TARGET/engagement.db αν υπάρχει ορισμένο $TARGET.
	if targetEnv := strings.TrimSpace(os.Getenv("TARGET")); targetEnv != "" && cleanHome != "" {
		targetsRoot := strings.TrimSpace(os.Getenv("SECMIND_TARGETS_DIR"))
		if targetsRoot == "" {
			targetsRoot = filepath.Join(cleanHome, "Targets")
		}
		candidate := filepath.Join(targetsRoot, targetEnv, "engagement.db")
		if fileExists(candidate) {
			return candidate
		}
	}

	return "engagement.db"
}

// TargetOrEnv επιστρέφει την explicit τιμή στόχου αν δόθηκε, αλλιώς κάνει fallback στη μεταβλητή $TARGET.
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
