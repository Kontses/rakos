package suggest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/model"
)

// Status αναπαριστά την κατάσταση μιας πρότασης στην ουρά αναθεώρησης (.rakos/suggestions.json).
type Status string

const (
	StatusPending  Status = "PENDING"
	StatusAccepted Status = "ACCEPTED"
	StatusRejected Status = "REJECTED"
)

// Item περιγράφει ένα high-confidence εύρημα (flag, SSH private key, NTLM hash, config secret, PrivEsc privilege, shell access)
// που εξήχθη αυτόματα χωρίς auto-commit, περιμένοντας έγκριση μέσω CLI ή Graph UI.
type Item struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // "flag", "ssh_key", "secret", "artifact", "access", "finding"
	Status      Status `json:"status"`
	SourceFile  string `json:"source_file"`
	TargetHint  string `json:"target_hint,omitempty"`
	Username    string `json:"username,omitempty"`
	Scope       string `json:"scope,omitempty"`
	AccessLevel string `json:"access_level,omitempty"`
	SecretType  string `json:"secret_type,omitempty"`
	Title       string `json:"title,omitempty"`
	Category    string `json:"category,omitempty"`
	Severity    string `json:"severity,omitempty"`
	RawValue    string `json:"raw_value,omitempty"`
	Preview     string `json:"preview"`
	CreatedAt   string `json:"created_at"`
}

// ScanOptions ρυθμίζει τη συμπεριφορά σάρωσης (π.χ. opt-in harvest σε raw tmux/shell logs).
type ScanOptions struct {
	// HarvestShellLogs ενεργοποιεί την εξαγωγή shell access, whoami /priv και NTLM dumps
	// ακόμα και σε εξωτερικά αρχεία log (π.χ. tmux logs) που δεν έχουν το `# rakos-cmd:` header.
	HarvestShellLogs bool
	// DefaultTarget υπερισχύει ως προεπιλεγμένο target hint αν δεν εντοπιστεί από το αρχείο.
	DefaultTarget string
}

const emptyNTHash = "31d6cfe0d16ae931b73c59d7e0c089c0"

var (
	// Αφαίρεση ANSI escape sequences (CSI, OSC και 2-byte ESC codes) από raw terminal/tmux logs.
	ansiCSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSCRegex = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiESCRegex = regexp.MustCompile(`\x1b[@-_]`)

	// Αναγνώριση CTF/HTB/THM/CPTS flags ή 32-hex flag μέσα σε user.txt / root.txt / proof.txt / flag.txt.
	ctfBraceFlagRegex = regexp.MustCompile(`\b((?:HTB|THM|FLAG|OSCP|PG|CPTS)\{[^\r\n{}]{4,80}\})`)
	hex32Standalone   = regexp.MustCompile(`(?m)^\s*([0-9a-fA-F]{32})\s*$`)

	// PEM / OpenSSH Private Key blocks.
	pemPrivateKeyRegex = regexp.MustCompile(`(?s)-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED)?\s*PRIVATE KEY-----.*?-----END (?:OPENSSH|RSA|EC|DSA|ENCRYPTED)?\s*PRIVATE KEY-----`)

	// High-confidence structured credentials σε .env / wp-config.php / net use.
	envSecretLineRegex = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|API_KEY|TOKEN))[ \t]*=[ \t]*['"]?([^\s'"#;]{4,120})['"]?\s*$`)
	wpConfigPassRegex  = regexp.MustCompile(`define\(\s*['"]DB_PASSWORD['"]\s*,\s*['"]([^'"]{3,120})['"]\s*\)`)
	wpConfigUserRegex  = regexp.MustCompile(`define\(\s*['"]DB_USER['"]\s*,\s*['"]([^'"]{1,80})['"]\s*\)`)
	netUseCredRegex    = regexp.MustCompile(`(?i)\bnet\s+use\s+\\\\(\d{1,3}(?:\.\d{1,3}){3}|\S+)\\\S+\s+(\S+)\s+/u(?:ser)?:([^\s/]+)`)

	// Ανίχνευση ενεργού shell (`id` σε Linux ή `whoami` -> NT AUTHORITY\SYSTEM σε Windows).
	unixIDLineRegex    = regexp.MustCompile(`(?m)^uid=(\d+)\(([^)\r\n]{1,64})\)\s+gid=\d+\([^)\r\n]{1,64}\)`)
	winSystemLineRegex = regexp.MustCompile(`(?im)^\s*nt authority\\system\s*$`)
	transcriptHostURL  = regexp.MustCompile(`https?://([a-zA-Z0-9._-]+)(?::\d+)?`)
	ipv4FinderRegex    = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)

	// Αυστηρή ανίχνευση γραμμών πίνακα `whoami /priv` (απαιτείται κατάληξη Enabled/Disabled ώστε να μην χτυπάει σε source code exploits).
	winPrivTableRegex = regexp.MustCompile(`(?im)^\s*(Se(?:Impersonate|AssignPrimaryToken|Backup|Restore|Debug|TakeOwnership|LoadDriver)Privilege)\s+[^\r\n]+?\b(Enabled|Disabled)\s*$`)

	// Ανίχνευση SAM / NTDS hashdump γραμμών (`Administrator:500:aad3b435b51404eeaad3b435b51404ee:<nt_hash>:::`).
	samHashLineRegex = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9._$-]{1,64}):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::\s*$`)

	// Ανίχνευση Mimikatz / Pypykatz console output (`* Username : ...`, `* Domain : ...`, `* NTLM : ...`).
	mimikatzUserRegex = regexp.MustCompile(`(?i)^\s*\*\s*Username\s*:\s*(\S+)\s*$`)
	mimikatzDomRegex  = regexp.MustCompile(`(?i)^\s*\*\s*Domain\s*:\s*(\S+)\s*$`)
	mimikatzNTLMRegex = regexp.MustCompile(`(?i)^\s*\*\s*NTLM\s*:\s*([0-9a-fA-F]{32})\s*$`)
	mimikatzPassRegex = regexp.MustCompile(`(?i)^\s*\*\s*Password\s*:\s*(.+?)\s*$`)
)

// StateDir επιστρέφει τον φάκελο `.rakos` δίπλα στο engagement.db.
func StateDir(dbPath string) string {
	wsDir := "."
	if strings.TrimSpace(dbPath) != "" {
		wsDir = filepath.Dir(dbPath)
	}
	return filepath.Join(wsDir, ".rakos")
}

// QueueFilePath επιστρέφει τη διαδρομή του `.rakos/suggestions.json`.
func QueueFilePath(dbPath string) string {
	return filepath.Join(StateDir(dbPath), "suggestions.json")
}

// LoadQueue φορτώνει την ουρά προτάσεων από το `.rakos/suggestions.json`.
func LoadQueue(dbPath string) ([]Item, error) {
	p := QueueFilePath(dbPath)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var list []Item
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// SaveQueue αποθηκεύει με ασφάλεια (0600) την ουρά προτάσεων στο `.rakos/suggestions.json`.
func SaveQueue(dbPath string, list []Item) error {
	stateDir := StateDir(dbPath)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(QueueFilePath(dbPath), raw, 0o600)
}

// CountPending επιστρέφει γρήγορα το πλήθος των PENDING προτάσεων χωρίς σάρωση δίσκου.
func CountPending(dbPath string) int {
	list, err := LoadQueue(dbPath)
	if err != nil {
		return 0
	}
	cnt := 0
	for _, s := range list {
		if s.Status == StatusPending {
			cnt++
		}
	}
	return cnt
}

// StripANSIAndControl καθαρίζει ANSI escape codes, terminal progress overwrites (`\r`)
// και backspaces (`\x08`) από raw transcripts και tmux logs.
func StripANSIAndControl(raw string) string {
	if raw == "" {
		return ""
	}
	s := ansiOSCRegex.ReplaceAllString(raw, "")
	s = ansiCSIRegex.ReplaceAllString(s, "")
	s = ansiESCRegex.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")

	lines := strings.Split(s, "\n")
	cleanedLines := make([]string, 0, len(lines))
	for _, line := range lines {
		// Αν η γραμμή περιέχει '\r' (π.χ. spinner / progress bar), κρατάμε το τελευταίο μη-κενό τμήμα.
		if strings.ContainsRune(line, '\r') {
			parts := strings.Split(line, "\r")
			last := ""
			for i := len(parts) - 1; i >= 0; i-- {
				if strings.TrimSpace(parts[i]) != "" {
					last = parts[i]
					break
				}
			}
			line = last
		}
		// Επίλυση χαρακτήρων backspace (\x08).
		if strings.ContainsRune(line, '\x08') {
			var runes []rune
			for _, r := range line {
				if r == '\x08' {
					if len(runes) > 0 {
						runes = runes[:len(runes)-1]
					}
				} else {
					runes = append(runes, r)
				}
			}
			line = string(runes)
		}
		cleanedLines = append(cleanedLines, line)
	}
	return strings.Join(cleanedLines, "\n")
}

// MaskSecretValue αποκρύπτει τα μυστικά by default, δείχνοντας μέγεθος και SHA-256 fingerprint.
func MaskSecretValue(secretType, val string) string {
	if strings.TrimSpace(val) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(val))
	fp := hex.EncodeToString(sum[:4])

	if strings.Contains(val, "\n") || strings.Contains(val, "PRIVATE KEY") {
		label := strings.TrimSpace(secretType)
		if label == "" {
			label = "multiline_key"
		}
		return fmt.Sprintf("[REDACTED:%s %dB sha256:%s]", label, len(val), fp)
	}
	return fmt.Sprintf("[REDACTED:len=%d sha256:%s]", len(val), fp)
}

// ScanAndEnqueue σκανάρει τους φακέλους του workspace (loot/, evidence/, recon/) και τυχόν extraPaths.
func ScanAndEnqueue(dbPath string, opts ScanOptions, extraPaths ...string) (int, []Item, error) {
	existing, err := LoadQueue(dbPath)
	if err != nil {
		return 0, nil, err
	}
	byID := make(map[string]int, len(existing))
	for i, s := range existing {
		byID[s.ID] = i
	}

	wsDir := "."
	if strings.TrimSpace(dbPath) != "" {
		wsDir = filepath.Dir(dbPath)
	}
	defaultTarget := strings.TrimSpace(opts.DefaultTarget)
	if defaultTarget == "" {
		defaultTarget = strings.TrimSpace(os.Getenv("TARGET"))
	}

	var filesToScan []string
	seenFiles := make(map[string]bool)
	extraSet := make(map[string]bool)

	enqueueFile := func(p string, isExtra bool) {
		clean := filepath.Clean(p)
		if isExtra {
			extraSet[clean] = true
		}
		if !seenFiles[clean] {
			seenFiles[clean] = true
			filesToScan = append(filesToScan, clean)
		}
	}

	// Αν δεν είμαστε σε στοχευμένο harvest εξωτερικού log, σκανάρουμε και το workspace.
	if !opts.HarvestShellLogs || len(extraPaths) == 0 {
		for _, sub := range []string{"loot", "evidence", "recon"} {
			d := filepath.Join(wsDir, sub)
			info, sErr := os.Stat(d)
			if sErr != nil || !info.IsDir() {
				continue
			}
			_ = filepath.WalkDir(d, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil || entry.IsDir() {
					return nil
				}
				nameLower := strings.ToLower(entry.Name())
				if strings.HasPrefix(nameLower, ".") && nameLower != ".env" {
					return nil
				}
				if strings.EqualFold(filepath.Base(d), "recon") {
					ext := strings.ToLower(filepath.Ext(nameLower))
					if ext == ".xml" || ext == ".json" || ext == ".jsonl" || ext == ".nmap" || ext == ".gnmap" || ext == ".zip" {
						return nil
					}
				}
				enqueueFile(path, false)
				return nil
			})
		}
	}

	for _, ep := range extraPaths {
		trimmed := strings.TrimSpace(ep)
		if trimmed == "" {
			continue
		}
		info, sErr := os.Stat(trimmed)
		if sErr != nil {
			continue
		}
		if info.IsDir() {
			_ = filepath.WalkDir(trimmed, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr == nil && !entry.IsDir() {
					enqueueFile(path, true)
				}
				return nil
			})
		} else {
			enqueueFile(trimmed, true)
		}
	}

	added := 0
	nowStr := time.Now().UTC().Format(time.RFC3339)

	addSuggestion := func(s Item) {
		if _, exists := byID[s.ID]; exists {
			return
		}
		s.Status = StatusPending
		s.CreatedAt = nowStr
		byID[s.ID] = len(existing)
		existing = append(existing, s)
		added++
	}

	for _, fPath := range filesToScan {
		info, sErr := os.Stat(fPath)
		if sErr != nil || info.IsDir() || info.Size() == 0 || info.Size() > 8*1024*1024 {
			continue
		}
		slashPath := filepath.ToSlash(fPath)
		baseLower := strings.ToLower(filepath.Base(fPath))
		extLower := strings.ToLower(filepath.Ext(baseLower))

		// 1. Binary credential vaults / certificates (.kdbx, .pfx, .p12, .ccache, .kirbi)
		switch extLower {
		case ".kdbx", ".pfx", ".p12", ".ccache", ".kirbi":
			rawBin, rErr := os.ReadFile(fPath)
			if rErr != nil {
				continue
			}
			sum := sha256.Sum256(rawBin)
			hashHex := hex.EncodeToString(sum[:8])
			id := canon.DeterministicID("sug", "art:"+hashHex)
			kindLabel := strings.TrimPrefix(extLower, ".")
			if extLower == ".kdbx" {
				kindLabel = "keepass"
			}
			addSuggestion(Item{
				ID:         id,
				Kind:       "artifact",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				SecretType: kindLabel,
				Preview:    fmt.Sprintf("Binary loot container %s (%dB, sha256:%s)", filepath.Base(fPath), len(rawBin), hashHex),
			})
			continue
		}

		// Αγνόηση εικόνων, PDF, εκτελέσιμων, archives και SQLite DBs.
		switch extLower {
		case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".pdf", ".exe", ".dll", ".db", ".zip":
			continue
		}

		rawBytes, rErr := os.ReadFile(fPath)
		if rErr != nil {
			continue
		}
		cmdLine, bodyBytes := ingest.StripTranscriptHeader(rawBytes)
		text := StripANSIAndControl(string(bodyBytes))
		lowerCmd := strings.ToLower(cmdLine)
		lowerText := strings.ToLower(text)
		isTranscript := strings.HasPrefix(baseLower, "cmd_") || cmdLine != ""
		isShellHarvest := isTranscript || (opts.HarvestShellLogs && extraSet[fPath])

		effectiveFileTarget := defaultTarget
		if cmdLine != "" {
			if um := transcriptHostURL.FindStringSubmatch(cmdLine); um != nil && strings.TrimSpace(um[1]) != "" {
				effectiveFileTarget = strings.TrimSpace(um[1])
			} else if ipm := ipv4FinderRegex.FindStringSubmatch(cmdLine); ipm != nil && ipm[1] != "127.0.0.1" && ipm[1] != "0.0.0.0" {
				effectiveFileTarget = ipm[1]
			}
		}
		if effectiveFileTarget == "" && opts.HarvestShellLogs && extraSet[fPath] {
			if ipm := ipv4FinderRegex.FindStringSubmatch(filepath.Base(fPath)); ipm != nil {
				effectiveFileTarget = ipm[1]
			}
		}

		// 2. Flags: HTB{...} / THM{...} / CPTS{...} ή 32-hex σε user.txt / root.txt / flag.txt / transcripts
		for _, m := range ctfBraceFlagRegex.FindAllStringSubmatch(text, 8) {
			flagVal := strings.TrimSpace(m[1])
			id := canon.DeterministicID("sug", "flag:"+flagVal)
			addSuggestion(Item{
				ID:         id,
				Kind:       "flag",
				SourceFile: slashPath,
				TargetHint: effectiveFileTarget,
				RawValue:   flagVal,
				Preview:    fmt.Sprintf("Flag token in %s (%s)", filepath.Base(fPath), MaskFlagPreview(flagVal)),
			})
		}

		isFlagFilename := baseLower == "user.txt" || baseLower == "root.txt" || baseLower == "flag.txt" ||
			baseLower == "proof.txt" || baseLower == "local.txt" || strings.Contains(baseLower, "flag")
		hasFlagContext := isFlagFilename ||
			strings.Contains(lowerText, "flag.txt") || strings.Contains(lowerText, "user.txt") || strings.Contains(lowerText, "root.txt") ||
			strings.Contains(lowerText, "proof.txt") || strings.Contains(lowerText, "local.txt") ||
			strings.Contains(lowerCmd, "flag") || strings.Contains(lowerCmd, "user.txt") || strings.Contains(lowerCmd, "root.txt") ||
			strings.Contains(lowerCmd, "proof.txt") || strings.Contains(lowerCmd, "local.txt") ||
			(isTranscript && countNonEmptyLines(text) <= 4)

		if hasFlagContext {
			for _, m := range hex32Standalone.FindAllStringSubmatch(text, 6) {
				hexFlag := strings.ToLower(strings.TrimSpace(m[1]))
				// Εξαίρεση κενών NTLM/LM hashes και κενού MD5 ώστε να μη μπερδεύονται ποτέ με flag.
				if hexFlag == emptyNTHash ||
					hexFlag == "aad3b435b51404eeaad3b435b51404ee" ||
					hexFlag == "d41d8cd98f00b204e9800998ecf8427e" {
					continue
				}
				id := canon.DeterministicID("sug", "flag32:"+hexFlag)
				addSuggestion(Item{
					ID:         id,
					Kind:       "flag",
					SourceFile: slashPath,
					TargetHint: effectiveFileTarget,
					RawValue:   hexFlag,
					Preview:    fmt.Sprintf("32-hex Flag (%s) in %s", MaskFlagPreview(hexFlag), filepath.Base(fPath)),
				})
			}
		}

		// 3. Ενεργό shell (`uid=...` / `NT AUTHORITY\SYSTEM`), `whoami /priv` & raw NTLM dumps σε transcripts ή harvested shell logs.
		if isShellHarvest && !isLocalHostIdentityCmd(cmdLine) {
			if im := unixIDLineRegex.FindStringSubmatch(text); im != nil {
				uidStr, uname := im[1], strings.TrimSpace(im[2])
				lvl := "USER_SHELL"
				if uidStr == "0" {
					lvl = "SYSTEM_ROOT"
				}
				id := canon.DeterministicID("sug", fmt.Sprintf("access:%s:%s:%s", effectiveFileTarget, lvl, uname))
				addSuggestion(Item{
					ID:          id,
					Kind:        "access",
					SourceFile:  slashPath,
					TargetHint:  effectiveFileTarget,
					Scope:       "local",
					Username:    uname,
					AccessLevel: lvl,
					Preview:     fmt.Sprintf("Shell access detected: %s as %s (uid=%s) in %s", lvl, uname, uidStr, filepath.Base(fPath)),
				})
			} else if winSystemLineRegex.MatchString(text) {
				id := canon.DeterministicID("sug", fmt.Sprintf("access:%s:SYSTEM_ROOT:system", effectiveFileTarget))
				addSuggestion(Item{
					ID:          id,
					Kind:        "access",
					SourceFile:  slashPath,
					TargetHint:  effectiveFileTarget,
					Scope:       "NT AUTHORITY",
					Username:    "SYSTEM",
					AccessLevel: "SYSTEM_ROOT",
					Preview:     fmt.Sprintf("Shell access detected: SYSTEM_ROOT (NT AUTHORITY\\SYSTEM) in %s", filepath.Base(fPath)),
				})
			}

			// 3b. Dangerous Windows Token Privileges (`whoami /priv`) -> PRIVESC finding suggestion.
			seenPrivs := make(map[string]bool)
			for _, pm := range winPrivTableRegex.FindAllStringSubmatch(text, 10) {
				privName := strings.TrimSpace(pm[1])
				privState := strings.TrimSpace(pm[2])
				keyLower := strings.ToLower(privName)
				if seenPrivs[keyLower] {
					continue
				}
				seenPrivs[keyLower] = true
				sev := "high"
				if strings.EqualFold(privState, "Disabled") {
					sev = "medium"
				}
				title := fmt.Sprintf("Abusable Windows Token Privilege: %s (%s)", privName, privState)
				id := canon.DeterministicID("sug", fmt.Sprintf("priv:%s:%s", effectiveFileTarget, keyLower))
				addSuggestion(Item{
					ID:         id,
					Kind:       "finding",
					SourceFile: slashPath,
					TargetHint: effectiveFileTarget,
					Title:      title,
					Category:   string(model.CategoryPrivEsc),
					Severity:   sev,
					RawValue:   privName + ":" + privState,
					Preview:    fmt.Sprintf("Windows PrivEsc token %s [%s] in %s", privName, privState, filepath.Base(fPath)),
				})
			}

			// 3c. SAM / NTDS NTLM hash lines μέσα από raw reverse shells (π.χ. meterpreter hashdump / reg save / evil-winrm).
			for _, hm := range samHashLineRegex.FindAllStringSubmatch(text, 25) {
				user := strings.TrimSpace(hm[1])
				ntHash := strings.ToLower(strings.TrimSpace(hm[4]))
				if user == "" || ntHash == emptyNTHash {
					continue
				}
				scope := "local"
				if idx := strings.IndexAny(user, `\/`); idx > 0 {
					scope = user[:idx]
					user = user[idx+1:]
				}
				id := canon.DeterministicID("sug", fmt.Sprintf("sam:%s:%s:%s", scope, strings.ToLower(user), ntHash))
				addSuggestion(Item{
					ID:         id,
					Kind:       "secret",
					SourceFile: slashPath,
					TargetHint: effectiveFileTarget,
					Scope:      scope,
					Username:   user,
					SecretType: "ntlm_hash",
					RawValue:   ntHash,
					Preview:    fmt.Sprintf("NTLM hash for %s\\%s in %s %s", scope, user, filepath.Base(fPath), MaskSecretValue("ntlm_hash", ntHash)),
				})
			}

			// 3d. Mimikatz / Pypykatz console output blocks (`* Username : ...`, `* Domain : ...`, `* NTLM : ...`).
			extractMimikatzBlocks(text, slashPath, filepath.Base(fPath), effectiveFileTarget, addSuggestion)
		}

		// 4. PEM / OpenSSH Private Keys
		for _, keyBlock := range pemPrivateKeyRegex.FindAllString(text, 5) {
			trimmedKey := strings.TrimSpace(keyBlock)
			id := canon.DeterministicID("sug", "sshkey:"+trimmedKey)
			addSuggestion(Item{
				ID:         id,
				Kind:       "ssh_key",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				SecretType: "ssh_key",
				RawValue:   trimmedKey,
				Preview:    fmt.Sprintf("Private key in %s %s", filepath.Base(fPath), MaskSecretValue("ssh_key", trimmedKey)),
			})
		}

		// 5. `net use \\IP\share PASS /user:DOMAIN\user`
		for _, nm := range netUseCredRegex.FindAllStringSubmatch(text, 10) {
			hostHint, pwd, principal := nm[1], nm[2], nm[3]
			if pwd == "*" || strings.HasPrefix(pwd, "/") {
				continue
			}
			scope := "local"
			user := principal
			if idx := strings.IndexAny(principal, `\/`); idx > 0 {
				scope = principal[:idx]
				user = principal[idx+1:]
			}
			id := canon.DeterministicID("sug", fmt.Sprintf("netuse:%s:%s:%s:%s", hostHint, scope, user, pwd))
			addSuggestion(Item{
				ID:         id,
				Kind:       "secret",
				SourceFile: slashPath,
				TargetHint: hostHint,
				Scope:      scope,
				Username:   user,
				SecretType: "password",
				RawValue:   pwd,
				Preview:    fmt.Sprintf("net use credential %s\\%s -> %s %s", scope, user, hostHint, MaskSecretValue("password", pwd)),
			})
		}

		// 6. wp-config.php & .env high-confidence credentials
		if wm := wpConfigPassRegex.FindStringSubmatch(text); wm != nil {
			pwd := wm[1]
			dbUser := ""
			if um := wpConfigUserRegex.FindStringSubmatch(text); um != nil {
				dbUser = um[1]
			}
			id := canon.DeterministicID("sug", fmt.Sprintf("wp:%s:%s", dbUser, pwd))
			dispUser := dbUser
			if strings.TrimSpace(dispUser) == "" {
				dispUser = "-"
			}
			addSuggestion(Item{
				ID:         id,
				Kind:       "secret",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				Scope:      "local",
				Username:   dbUser,
				SecretType: "password",
				RawValue:   pwd,
				Preview:    fmt.Sprintf("wp-config DB credential (%s) in %s %s", dispUser, filepath.Base(fPath), MaskSecretValue("password", pwd)),
			})
		}

		for _, em := range envSecretLineRegex.FindAllStringSubmatch(text, 15) {
			varName, val := em[1], em[2]
			secType := "password"
			if strings.Contains(varName, "KEY") || strings.Contains(varName, "TOKEN") {
				secType = "api_key"
			}
			id := canon.DeterministicID("sug", fmt.Sprintf("env:%s:%s", varName, val))
			addSuggestion(Item{
				ID:         id,
				Kind:       "secret",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				Scope:      "local",
				SecretType: secType,
				RawValue:   val,
				Preview:    fmt.Sprintf("%s in %s %s", varName, filepath.Base(fPath), MaskSecretValue(secType, val)),
			})
		}
	}

	if added > 0 {
		_ = SaveQueue(dbPath, existing)
	}
	return added, existing, nil
}

func extractMimikatzBlocks(text, slashPath, baseName, targetHint string, emit func(Item)) {
	var curUser, curDom string
	for _, line := range strings.Split(text, "\n") {
		if m := mimikatzUserRegex.FindStringSubmatch(line); m != nil {
			u := strings.TrimSpace(m[1])
			if strings.EqualFold(u, "(null)") {
				curUser = ""
			} else {
				curUser = u
			}
			curDom = ""
			continue
		}
		if m := mimikatzDomRegex.FindStringSubmatch(line); m != nil {
			d := strings.TrimSpace(m[1])
			if !strings.EqualFold(d, "(null)") {
				curDom = d
			}
			continue
		}
		if curUser == "" {
			continue
		}
		if m := mimikatzNTLMRegex.FindStringSubmatch(line); m != nil {
			ntHash := strings.ToLower(strings.TrimSpace(m[1]))
			if ntHash != emptyNTHash {
				scope := defaultScope(curDom)
				id := canon.DeterministicID("sug", fmt.Sprintf("mimi_ntlm:%s:%s:%s", scope, strings.ToLower(curUser), ntHash))
				emit(Item{
					ID:         id,
					Kind:       "secret",
					SourceFile: slashPath,
					TargetHint: targetHint,
					Scope:      scope,
					Username:   curUser,
					SecretType: "ntlm_hash",
					RawValue:   ntHash,
					Preview:    fmt.Sprintf("Mimikatz NTLM %s\\%s in %s %s", scope, curUser, baseName, MaskSecretValue("ntlm_hash", ntHash)),
				})
			}
			continue
		}
		if m := mimikatzPassRegex.FindStringSubmatch(line); m != nil {
			pwd := strings.TrimSpace(m[1])
			if pwd != "" && !strings.EqualFold(pwd, "(null)") && !strings.HasPrefix(pwd, "00 ") {
				scope := defaultScope(curDom)
				id := canon.DeterministicID("sug", fmt.Sprintf("mimi_pass:%s:%s:%s", scope, strings.ToLower(curUser), pwd))
				emit(Item{
					ID:         id,
					Kind:       "secret",
					SourceFile: slashPath,
					TargetHint: targetHint,
					Scope:      scope,
					Username:   curUser,
					SecretType: "password",
					RawValue:   pwd,
					Preview:    fmt.Sprintf("Mimikatz password %s\\%s in %s %s", scope, curUser, baseName, MaskSecretValue("password", pwd)),
				})
			}
		}
	}
}

// CommitAccepted εγγράφει μια εγκεκριμένη πρόταση στον γράφο του engagement.db.
func CommitAccepted(ctx context.Context, eng *engine.Engine, s Item, effTarget string) error {
	localFile := filepath.FromSlash(s.SourceFile)

	switch s.Kind {
	case "artifact":
		if effTarget == "" {
			return errors.New("target is required to attach artifact (pass --target <ip> or set $TARGET)")
		}
		_, _, err := eng.AttachArtifact(ctx, engine.AttachSpec{
			FilePath:  localFile,
			TargetRef: effTarget,
			Kind:      s.SecretType,
			Notes:     "Accepted from suggestion queue (" + s.ID + ")",
		})
		return err

	case "ssh_key", "secret":
		authTarget := ""
		if s.Username != "" && effTarget != "" && canon.IsIPAddress(effTarget) {
			authTarget = effTarget
		}
		_, _, err := eng.AddSecret(ctx, engine.SecretSpec{
			SecretType: s.SecretType,
			Value:      s.RawValue,
			Scope:      s.Scope,
			Username:   s.Username,
			LeakedFrom: s.SourceFile,
			AuthTo:     authTarget,
			Notes:      "Accepted from suggestion queue (" + s.ID + ")",
		})
		return err

	case "access":
		if effTarget == "" {
			return errors.New("target is required to record shell access (pass --target <ip> or set $TARGET)")
		}
		lvl := s.AccessLevel
		if lvl == "" {
			lvl = "USER_SHELL"
		}
		return eng.AddAccess(ctx, engine.AccessSpec{
			HostRef:  effTarget,
			Level:    lvl,
			Via:      "shell",
			Scope:    defaultScope(s.Scope),
			Username: s.Username,
			Notes:    "Accepted from suggestion queue (" + s.ID + " — " + s.SourceFile + ")",
		})

	case "finding":
		if effTarget == "" {
			return errors.New("target is required to record finding (pass --target <ip> or set $TARGET)")
		}
		title := strings.TrimSpace(s.Title)
		if title == "" {
			title = s.Preview
		}
		cat := s.Category
		if cat == "" {
			cat = string(model.CategoryPrivEsc)
		}
		sev := s.Severity
		if sev == "" {
			sev = "high"
		}
		_, _, err := eng.AddFinding(ctx, engine.FindingSpec{
			TargetRef: effTarget,
			Title:     title,
			Category:  cat,
			Severity:  sev,
			Details:   fmt.Sprintf("Harvested from %s (%s)", s.SourceFile, s.ID),
		})
		return err

	case "flag":
		if effTarget == "" {
			return errors.New("target is required to record a captured flag (pass --target <ip> or set $TARGET)")
		}
		var artID string
		if info, err := os.Stat(localFile); err == nil && !info.IsDir() {
			artID, _, _ = eng.AttachArtifact(ctx, engine.AttachSpec{
				FilePath:  localFile,
				TargetRef: effTarget,
				Kind:      "flag",
				Notes:     "Captured Flag (" + MaskFlagPreview(s.RawValue) + ")",
			})
		}
		title := fmt.Sprintf("Captured Flag (%s)", filepath.Base(localFile))
		if artID != "" {
			_, err := eng.PromoteArtifactToFinding(ctx, engine.PromoteSpec{
				ArtifactRef: artID,
				TargetRef:   effTarget,
				Title:       title,
				Category:    string(model.CategoryPrivEsc),
				Severity:    "info",
				Details:     fmt.Sprintf("Flag proof %s captured from %s", MaskFlagPreview(s.RawValue), s.SourceFile),
			})
			return err
		}
		_, _, err := eng.AddFinding(ctx, engine.FindingSpec{
			TargetRef: effTarget,
			Title:     title,
			Category:  string(model.CategoryPrivEsc),
			Severity:  "info",
			Details:   fmt.Sprintf("Flag proof %s captured from %s", MaskFlagPreview(s.RawValue), s.SourceFile),
		})
		return err
	}
	return fmt.Errorf("unknown suggestion kind %q", s.Kind)
}

// MaskFlagPreview αποκρύπτει το μεσαίο τμήμα ενός flag token για ασφαλή προεπισκόπηση.
func MaskFlagPreview(f string) string {
	if len(f) <= 10 {
		return "[REDACTED]"
	}
	return f[:6] + "..." + f[len(f)-4:]
}

func countNonEmptyLines(s string) int {
	cnt := 0
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			cnt++
		}
	}
	return cnt
}

// isLocalHostIdentityCmd αποτρέπει την καταγραφή του τοπικού χρήστη του Kali αν κάποιος έτρεξε `rk id` τοπικά.
func isLocalHostIdentityCmd(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	return trimmed == "id" || trimmed == "whoami" || trimmed == "whoami /priv" || trimmed == "whoami /all"
}

func defaultScope(s string) string {
	if strings.TrimSpace(s) == "" {
		return "local"
	}
	return s
}
