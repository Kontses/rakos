package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/model"
)

// SuggestionStatus αναπαριστά την κατάσταση μιας πρότασης στην ουρά αναθεώρησης (.rakos/suggestions.json).
type SuggestionStatus string

const (
	SuggestionPending  SuggestionStatus = "PENDING"
	SuggestionAccepted SuggestionStatus = "ACCEPTED"
	SuggestionRejected SuggestionStatus = "REJECTED"
)

// LootSuggestion περιγράφει ένα high-confidence εύρημα (flag, SSH private key, config password, .kdbx, shell access)
// που εξήχθη αυτόματα χωρίς auto-commit, περιμένοντας `rakos accept` ή `rakos reject`.
type LootSuggestion struct {
	ID          string           `json:"id"`
	Kind        string           `json:"kind"` // "flag", "ssh_key", "secret", "artifact", "access"
	Status      SuggestionStatus `json:"status"`
	SourceFile  string           `json:"source_file"`
	TargetHint  string           `json:"target_hint,omitempty"`
	Username    string           `json:"username,omitempty"`
	Scope       string           `json:"scope,omitempty"`
	AccessLevel string           `json:"access_level,omitempty"`
	SecretType  string           `json:"secret_type,omitempty"`
	RawValue    string           `json:"raw_value,omitempty"`
	Preview     string           `json:"preview"`
	CreatedAt   string           `json:"created_at"`
}

var (
	// Αναγνώριση CTF/HTB/THM flags ή 32-hex flag μέσα σε user.txt / root.txt / proof.txt / flag.txt
	ctfBraceFlagRegex = regexp.MustCompile(`\b((?:HTB|THM|FLAG|OSCP|PG)\{[^\r\n{}]{4,80}\})`)
	hex32Standalone   = regexp.MustCompile(`(?m)^\s*([0-9a-fA-F]{32})\s*$`)

	// PEM / OpenSSH Private Key blocks
	pemPrivateKeyRegex = regexp.MustCompile(`(?s)-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED)?\s*PRIVATE KEY-----.*?-----END (?:OPENSSH|RSA|EC|DSA|ENCRYPTED)?\s*PRIVATE KEY-----`)

	// High-confidence structured credentials σε .env / wp-config.php / net use / connection strings
	envSecretLineRegex = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASS(?:WORD)?|SECRET|API_KEY|TOKEN))[ \t]*=[ \t]*['"]?([^\s'"#;]{4,120})['"]?\s*$`)
	wpConfigPassRegex  = regexp.MustCompile(`define\(\s*['"]DB_PASSWORD['"]\s*,\s*['"]([^'"]{3,120})['"]\s*\)`)
	wpConfigUserRegex  = regexp.MustCompile(`define\(\s*['"]DB_USER['"]\s*,\s*['"]([^'"]{1,80})['"]\s*\)`)
	netUseCredRegex    = regexp.MustCompile(`(?i)\bnet\s+use\s+\\\\(\d{1,3}(?:\.\d{1,3}){3}|\S+)\\\S+\s+(\S+)\s+/u(?:ser)?:([^\s/]+)`)

	// Ανίχνευση ενεργού shell (`id` σε Linux ή `whoami` -> NT AUTHORITY\SYSTEM σε Windows) μέσα σε command transcripts
	unixIDLineRegex    = regexp.MustCompile(`(?m)^uid=(\d+)\(([^)\r\n]{1,64})\)\s+gid=\d+\([^)\r\n]{1,64}\)`)
	winSystemLineRegex = regexp.MustCompile(`(?im)^\s*nt authority\\system\s*$`)
	transcriptHostURL  = regexp.MustCompile(`https?://([a-zA-Z0-9._-]+)(?::\d+)?`)
)

func suggestionsFilePath(dbPath string) string {
	return filepath.Join(rakosStateDir(dbPath), "suggestions.json")
}

func loadSuggestionsQueue(dbPath string) ([]LootSuggestion, error) {
	p := suggestionsFilePath(dbPath)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var list []LootSuggestion
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func saveSuggestionsQueue(dbPath string, list []LootSuggestion) error {
	stateDir := rakosStateDir(dbPath)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(suggestionsFilePath(dbPath), raw, 0o600)
}

// ScanAndEnqueueWorkspaceSuggestions σκανάρει τα loot/, evidence/ και recon/ transcripts
// για high-confidence flags, SSH keys, .kdbx/.pfx/.ccache και config secrets χωρίς να κάνει auto-commit.
func ScanAndEnqueueWorkspaceSuggestions(dbPath string, extraPaths ...string) (int, []LootSuggestion, error) {
	existing, err := loadSuggestionsQueue(dbPath)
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
	defaultTarget := TargetOrEnv("")

	var scanDirs []string
	for _, sub := range []string{"loot", "evidence", "recon"} {
		d := filepath.Join(wsDir, sub)
		if info, sErr := os.Stat(d); sErr == nil && info.IsDir() {
			scanDirs = append(scanDirs, d)
		}
	}

	var filesToScan []string
	seenFiles := make(map[string]bool)
	enqueueFile := func(p string) {
		clean := filepath.Clean(p)
		if !seenFiles[clean] {
			seenFiles[clean] = true
			filesToScan = append(filesToScan, clean)
		}
	}

	for _, dir := range scanDirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			nameLower := strings.ToLower(d.Name())
			if strings.HasPrefix(nameLower, ".") && nameLower != ".env" {
				return nil
			}
			// Στο recon/ σκανάρουμε μόνο τα command transcripts / text outputs, όχι μεγάλα XML/JSON scans
			if strings.EqualFold(filepath.Base(dir), "recon") {
				ext := strings.ToLower(filepath.Ext(nameLower))
				if ext == ".xml" || ext == ".json" || ext == ".jsonl" || ext == ".nmap" || ext == ".gnmap" {
					return nil
				}
			}
			enqueueFile(path)
			return nil
		})
	}
	for _, ep := range extraPaths {
		if strings.TrimSpace(ep) != "" && fileExists(ep) {
			enqueueFile(ep)
		}
	}

	added := 0
	nowStr := time.Now().UTC().Format(time.RFC3339)

	addSuggestion := func(s LootSuggestion) {
		if _, exists := byID[s.ID]; exists {
			return
		}
		s.Status = SuggestionPending
		s.CreatedAt = nowStr
		byID[s.ID] = len(existing)
		existing = append(existing, s)
		added++
	}

	for _, fPath := range filesToScan {
		info, sErr := os.Stat(fPath)
		if sErr != nil || info.IsDir() || info.Size() == 0 || info.Size() > 4*1024*1024 {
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
			addSuggestion(LootSuggestion{
				ID:         id,
				Kind:       "artifact",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				SecretType: kindLabel,
				Preview:    fmt.Sprintf("Binary loot container %s (%dB, sha256:%s)", filepath.Base(fPath), len(rawBin), hashHex),
			})
			continue
		}

		// Αγνόηση εικόνων/PDF
		switch extLower {
		case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".pdf", ".exe", ".dll", ".db":
			continue
		}

		rawBytes, rErr := os.ReadFile(fPath)
		if rErr != nil {
			continue
		}
		cmdLine, bodyBytes := ingest.StripTranscriptHeader(rawBytes)
		text := string(bodyBytes)
		lowerCmd := strings.ToLower(cmdLine)
		lowerText := strings.ToLower(text)
		isTranscript := strings.HasPrefix(baseLower, "cmd_") || cmdLine != ""

		effectiveFileTarget := defaultTarget
		if isTranscript && cmdLine != "" {
			if um := transcriptHostURL.FindStringSubmatch(cmdLine); um != nil && strings.TrimSpace(um[1]) != "" {
				effectiveFileTarget = strings.TrimSpace(um[1])
			}
		}

		// 2. Flags: HTB{...} / THM{...} ή 32-hex σε αρχεία user.txt / root.txt / flag.txt ή σε command transcripts
		for _, m := range ctfBraceFlagRegex.FindAllStringSubmatch(text, 5) {
			flagVal := strings.TrimSpace(m[1])
			id := canon.DeterministicID("sug", "flag:"+flagVal)
			addSuggestion(LootSuggestion{
				ID:         id,
				Kind:       "flag",
				SourceFile: slashPath,
				TargetHint: effectiveFileTarget,
				RawValue:   flagVal,
				Preview:    fmt.Sprintf("Flag token in %s (%s)", filepath.Base(fPath), maskFlagPreview(flagVal)),
			})
		}

		isFlagFilename := baseLower == "user.txt" || baseLower == "root.txt" || baseLower == "flag.txt" ||
			baseLower == "proof.txt" || baseLower == "local.txt" || strings.Contains(baseLower, "flag")
		hasFlagContext := isFlagFilename ||
			strings.Contains(lowerText, "flag.txt") || strings.Contains(lowerText, "user.txt") || strings.Contains(lowerText, "root.txt") ||
			strings.Contains(lowerCmd, "flag") || strings.Contains(lowerCmd, "user.txt") || strings.Contains(lowerCmd, "root.txt") ||
			strings.Contains(lowerCmd, "proof.txt") || strings.Contains(lowerCmd, "local.txt") ||
			(isTranscript && countNonEmptyLines(text) <= 4)

		if hasFlagContext {
			for _, m := range hex32Standalone.FindAllStringSubmatch(text, 4) {
				hexFlag := strings.ToLower(strings.TrimSpace(m[1]))
				// Εξαίρεση κενών NTLM/LM hashes και κενού MD5 ώστε να μη μπερδεύονται ποτέ με flag
				if hexFlag == "31d6cfe0d16ae931b73c59d7e0c089c0" ||
					hexFlag == "aad3b435b51404eeaad3b435b51404ee" ||
					hexFlag == "d41d8cd98f00b204e9800998ecf8427e" {
					continue
				}
				id := canon.DeterministicID("sug", "flag32:"+hexFlag)
				addSuggestion(LootSuggestion{
					ID:         id,
					Kind:       "flag",
					SourceFile: slashPath,
					TargetHint: effectiveFileTarget,
					RawValue:   hexFlag,
					Preview:    fmt.Sprintf("32-hex Flag (%s) in %s", maskFlagPreview(hexFlag), filepath.Base(fPath)),
				})
			}
		}

		// 2b. Ανίχνευση ενεργού shell / RCE (`uid=33(www-data)` ή `NT AUTHORITY\SYSTEM`) αποκλειστικά σε command transcripts
		// ώστε να μην υπάρχουν false positives από κατεβασμένα exploit scripts.
		if isTranscript && !isLocalHostIdentityCmd(cmdLine) {
			if im := unixIDLineRegex.FindStringSubmatch(text); im != nil {
				uidStr, uname := im[1], strings.TrimSpace(im[2])
				lvl := "USER_SHELL"
				if uidStr == "0" {
					lvl = "SYSTEM_ROOT"
				}
				id := canon.DeterministicID("sug", fmt.Sprintf("access:%s:%s:%s", effectiveFileTarget, lvl, uname))
				addSuggestion(LootSuggestion{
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
				addSuggestion(LootSuggestion{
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
		}

		// 3. PEM / OpenSSH Private Keys
		for _, keyBlock := range pemPrivateKeyRegex.FindAllString(text, 5) {
			trimmedKey := strings.TrimSpace(keyBlock)
			id := canon.DeterministicID("sug", "sshkey:"+trimmedKey)
			addSuggestion(LootSuggestion{
				ID:         id,
				Kind:       "ssh_key",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				SecretType: "ssh_key",
				RawValue:   trimmedKey,
				Preview:    fmt.Sprintf("Private key in %s %s", filepath.Base(fPath), MaskSecretValue("ssh_key", trimmedKey)),
			})
		}

		// 4. `net use \\IP\share PASS /user:DOMAIN\user` σε transcripts ή history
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
			addSuggestion(LootSuggestion{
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

		// 5. wp-config.php & .env high-confidence credentials
		if wm := wpConfigPassRegex.FindStringSubmatch(text); wm != nil {
			pwd := wm[1]
			dbUser := ""
			if um := wpConfigUserRegex.FindStringSubmatch(text); um != nil {
				dbUser = um[1]
			}
			id := canon.DeterministicID("sug", fmt.Sprintf("wp:%s:%s", dbUser, pwd))
			addSuggestion(LootSuggestion{
				ID:         id,
				Kind:       "secret",
				SourceFile: slashPath,
				TargetHint: defaultTarget,
				Scope:      "local",
				Username:   dbUser,
				SecretType: "password",
				RawValue:   pwd,
				Preview:    fmt.Sprintf("wp-config DB credential (%s) in %s %s", dashIfEmpty(dbUser), filepath.Base(fPath), MaskSecretValue("password", pwd)),
			})
		}

		for _, em := range envSecretLineRegex.FindAllStringSubmatch(text, 15) {
			varName, val := em[1], em[2]
			secType := "password"
			if strings.Contains(varName, "KEY") || strings.Contains(varName, "TOKEN") {
				secType = "api_key"
			}
			id := canon.DeterministicID("sug", fmt.Sprintf("env:%s:%s", varName, val))
			addSuggestion(LootSuggestion{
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
		_ = saveSuggestionsQueue(dbPath, existing)
	}
	return added, existing, nil
}

func maskFlagPreview(f string) string {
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

// isLocalHostIdentityCmd αποτρέπει την καταγραφή του τοπικού χρήστη του Kali αν κάποιος έτρεξε κατά λάθος `rk id` τοπικά.
func isLocalHostIdentityCmd(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	return trimmed == "id" || trimmed == "whoami"
}

func (a *App) cmdSuggest(dbPath string, args []string) error {
	fsFlags := flag.NewFlagSet("suggest", flag.ContinueOnError)
	fsFlags.SetOutput(a.Err)
	showAll := fsFlags.Bool("all", false, "include ACCEPTED and REJECTED suggestions")
	asJSON := fsFlags.Bool("json", false, "output suggestions in JSON format")
	if err := fsFlags.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	_, list, err := ScanAndEnqueueWorkspaceSuggestions(dbPath)
	if err != nil {
		return err
	}

	var filtered []LootSuggestion
	for _, s := range list {
		if *showAll || s.Status == SuggestionPending {
			// Αφαίρεση RawValue από το JSON output του suggest για OpSec
			maskedCopy := s
			maskedCopy.RawValue = ""
			filtered = append(filtered, maskedCopy)
		}
	}

	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].ID < filtered[j].ID
	})

	if *asJSON {
		return writeJSON(a.Out, filtered)
	}
	if len(filtered) == 0 {
		fmt.Fprintln(a.Out, "No pending loot/flag suggestions in queue.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SUGGESTION_ID\tSTATUS\tKIND\tTARGET\tPREVIEW\tSOURCE")
	for _, s := range filtered {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			s.ID, s.Status, s.Kind, dashIfEmpty(s.TargetHint), s.Preview, s.SourceFile)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(a.Out, "\nReview actions: 'rakos accept <id | --all> [--target IP]' or 'rakos reject <id | --all>'")
	return nil
}

func (a *App) cmdAcceptSuggestion(ctx context.Context, dbPath string, args []string) error {
	fsFlags := flag.NewFlagSet("accept", flag.ContinueOnError)
	fsFlags.SetOutput(a.Err)
	acceptAll := fsFlags.Bool("all", false, "accept all PENDING suggestions")
	targetOverride := fsFlags.String("target", "", "override target IP/VHost when committing to graph")
	if err := fsFlags.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if !*acceptAll && fsFlags.NArg() == 0 {
		return errors.New("usage: rakos accept <suggestion_id | --all> [--target <ip_or_$TARGET>]")
	}
	wantID := ""
	if fsFlags.NArg() > 0 {
		wantID = strings.TrimSpace(fsFlags.Arg(0))
	}

	_, list, err := ScanAndEnqueueWorkspaceSuggestions(dbPath)
	if err != nil {
		return err
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	acceptedCnt := 0
	for i := range list {
		s := &list[i]
		if s.Status != SuggestionPending {
			continue
		}
		if !*acceptAll && s.ID != wantID {
			continue
		}

		effTarget := strings.TrimSpace(*targetOverride)
		if effTarget == "" {
			effTarget = s.TargetHint
		}
		if effTarget == "" {
			effTarget = TargetOrEnv("")
		}

		if err := commitAcceptedSuggestion(ctx, eng, *s, effTarget); err != nil {
			return fmt.Errorf("commit suggestion %s: %w", s.ID, err)
		}
		s.Status = SuggestionAccepted
		acceptedCnt++
		fmt.Fprintf(a.Out, "Accepted %s [%s] -> committed to engagement.db\n", s.ID, s.Kind)
	}

	if acceptedCnt == 0 {
		return fmt.Errorf("no PENDING suggestion matched %q", strOrAll(wantID, *acceptAll))
	}
	return saveSuggestionsQueue(dbPath, list)
}

func (a *App) cmdRejectSuggestion(dbPath string, args []string) error {
	fsFlags := flag.NewFlagSet("reject", flag.ContinueOnError)
	fsFlags.SetOutput(a.Err)
	rejectAll := fsFlags.Bool("all", false, "reject all PENDING suggestions")
	if err := fsFlags.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if !*rejectAll && fsFlags.NArg() == 0 {
		return errors.New("usage: rakos reject <suggestion_id | --all>")
	}
	wantID := ""
	if fsFlags.NArg() > 0 {
		wantID = strings.TrimSpace(fsFlags.Arg(0))
	}

	list, err := loadSuggestionsQueue(dbPath)
	if err != nil {
		return err
	}

	rejectedCnt := 0
	for i := range list {
		if list[i].Status != SuggestionPending {
			continue
		}
		if !*rejectAll && list[i].ID != wantID {
			continue
		}
		list[i].Status = SuggestionRejected
		rejectedCnt++
		fmt.Fprintf(a.Out, "Rejected suggestion %s\n", list[i].ID)
	}
	if rejectedCnt == 0 {
		return fmt.Errorf("no PENDING suggestion matched %q", strOrAll(wantID, *rejectAll))
	}
	return saveSuggestionsQueue(dbPath, list)
}

func strOrAll(id string, all bool) string {
	if all {
		return "--all"
	}
	return id
}

func commitAcceptedSuggestion(
	ctx context.Context,
	eng *engine.Engine,
	s LootSuggestion,
	effTarget string,
) error {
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

	case "flag":
		if effTarget == "" {
			return errors.New("target is required to record a captured flag (pass --target <ip> or set $TARGET)")
		}
		var artID string
		if fileExists(localFile) {
			artID, _, _ = eng.AttachArtifact(ctx, engine.AttachSpec{
				FilePath:  localFile,
				TargetRef: effTarget,
				Kind:      "flag",
				Notes:     "Captured Flag (" + maskFlagPreview(s.RawValue) + ")",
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
				Details:     fmt.Sprintf("Flag proof %s captured from %s", maskFlagPreview(s.RawValue), s.SourceFile),
			})
			return err
		}
		_, _, err := eng.AddFinding(ctx, engine.FindingSpec{
			TargetRef: effTarget,
			Title:     title,
			Category:  string(model.CategoryPrivEsc),
			Severity:  "info",
			Details:   fmt.Sprintf("Flag proof %s captured from %s", maskFlagPreview(s.RawValue), s.SourceFile),
		})
		return err
	}
	return fmt.Errorf("unknown suggestion kind %q", s.Kind)
}

func defaultScope(s string) string {
	if strings.TrimSpace(s) == "" {
		return "local"
	}
	return s
}
