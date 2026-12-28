package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/suggest"
)

// RunPlan περιγράφει το σχέδιο εκτέλεσης και auto-ingestion μιας εξωτερικής εντολής μέσω `rakos run`.
type RunPlan struct {
	OriginalArgv  []string
	FinalArgv     []string
	PrimaryTool   string
	InjectedArgs  []string
	ExpectedFiles []string
	OutDir        string
	DryRun        bool
	NoInject      bool
	CertipyPrefix string
}

// CommandEvent καταγράφεται σε μορφή JSONL στο recon/commands.jsonl για πλήρες ιστορικό συνεδρίας.
type CommandEvent struct {
	Timestamp      string   `json:"timestamp"`
	PrimaryTool    string   `json:"primary_tool"`
	Argv           []string `json:"argv"`
	InjectedArgs   []string `json:"injected_args,omitempty"`
	Cwd            string   `json:"cwd,omitempty"`
	TargetEnv      string   `json:"target_env,omitempty"`
	ExitCode       int      `json:"exit_code"`
	DurationMs     int64    `json:"duration_ms"`
	TranscriptFile string   `json:"transcript_file,omitempty"`
	IngestedFiles  []string `json:"ingested_files,omitempty"`
	NodesTouched   int      `json:"nodes_touched"`
	EdgesTouched   int      `json:"edges_touched"`
}

var envAssignRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// ParseRunArgs διαχωρίζει τα flags του ίδιου του `rakos run` από την εντολή που θα εκτελεστεί.
// Υποστηρίζει τόσο `rakos run [flags] -- <cmd> ...` όσο και `rakos run [flags] <cmd> ...`.
func ParseRunArgs(args []string) (dryRun bool, noInject bool, outDir string, cmdArgv []string, err error) {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			cmdArgv = append(cmdArgv, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") {
			cmdArgv = append(cmdArgv, args[i:]...)
			break
		}

		switch {
		case tok == "--dry-run" || tok == "-dry-run":
			dryRun = true
		case tok == "--no-inject" || tok == "-no-inject":
			noInject = true
		case tok == "--out-dir" || tok == "-out-dir":
			if i+1 >= len(args) {
				return false, false, "", nil, errors.New("--out-dir requires a directory argument")
			}
			outDir = args[i+1]
			i++
		case strings.HasPrefix(tok, "--out-dir="):
			outDir = strings.TrimPrefix(tok, "--out-dir=")
		default:
			return false, false, "", nil, fmt.Errorf("unknown rakos run flag %q (use '--' before command if needed)", tok)
		}
	}

	if len(cmdArgv) == 0 {
		return false, false, "", nil, errors.New("usage: rakos run [--dry-run] [--no-inject] [--out-dir <dir>] [--] <command> [args...]")
	}
	return dryRun, noInject, outDir, cmdArgv, nil
}

// BuildRunPlan αναλύει το argv (ακόμα και πίσω από sudo / proxychains / env) και εμπλουτίζει
// γνωστά εργαλεία (nmap, ffuf, nuclei, nxc, certipy) με structured output flags αν λείπουν.
func BuildRunPlan(cmdArgv []string, outDir string, noInject, dryRun bool, now time.Time) RunPlan {
	plan := RunPlan{
		OriginalArgv: append([]string(nil), cmdArgv...),
		FinalArgv:    append([]string(nil), cmdArgv...),
		OutDir:       outDir,
		DryRun:       dryRun,
		NoInject:     noInject,
	}

	toolIdx, toolName := locatePrimaryTool(cmdArgv)
	plan.PrimaryTool = toolName
	if toolIdx < 0 || toolName == "" {
		return plan
	}

	toolArgs := cmdArgv[toolIdx+1:]
	// Δεν προσθέτουμε output flags αν ο χρήστης απλώς ζήτησε help ή version του εργαλείου
	if hasToolHelpOrVersion(toolArgs) {
		return plan
	}

	ts := now.Format("20060102_150405")

	switch toolName {
	case "nmap":
		existing := findNmapOutputFiles(toolArgs)
		if len(existing) > 0 {
			plan.ExpectedFiles = append(plan.ExpectedFiles, existing...)
			return plan
		}
		if !noInject {
			xmlOut := filepath.Join(outDir, fmt.Sprintf("nmap_%s.xml", ts))
			inj := []string{"-oX", xmlOut}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.ExpectedFiles = append(plan.ExpectedFiles, xmlOut)
		}

	case "ffuf":
		outFile, hasOut, hasFormat := inspectFfufFlags(toolArgs)
		if hasOut && outFile != "" {
			plan.ExpectedFiles = append(plan.ExpectedFiles, outFile)
			return plan
		}
		if !noInject && !hasOut && !hasFormat {
			jsonOut := filepath.Join(outDir, fmt.Sprintf("ffuf_%s.json", ts))
			inj := []string{"-of", "json", "-o", jsonOut}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.ExpectedFiles = append(plan.ExpectedFiles, jsonOut)
		}

	case "nuclei":
		outFile, hasOut, hasJSONL := inspectNucleiFlags(toolArgs)
		if hasOut && outFile != "" {
			plan.ExpectedFiles = append(plan.ExpectedFiles, outFile)
			return plan
		}
		if !noInject && !hasOut {
			jsonlOut := filepath.Join(outDir, fmt.Sprintf("nuclei_%s.jsonl", ts))
			var inj []string
			if !hasJSONL {
				inj = []string{"-jsonl", "-o", jsonlOut}
			} else {
				inj = []string{"-o", jsonlOut}
			}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.ExpectedFiles = append(plan.ExpectedFiles, jsonlOut)
		}

	case "nxc", "netexec", "crackmapexec", "cme":
		logFile, hasLog := inspectNetExecFlags(toolArgs)
		if hasLog && logFile != "" {
			plan.ExpectedFiles = append(plan.ExpectedFiles, logFile)
			return plan
		}
		if !noInject && !hasLog {
			nxcOut := filepath.Join(outDir, fmt.Sprintf("nxc_%s.log", ts))
			inj := []string{"--log", nxcOut}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.ExpectedFiles = append(plan.ExpectedFiles, nxcOut)
		}

	case "certipy", "certipy-ad":
		if isCertipyFind(toolArgs) && !hasCertipyOutputFlag(toolArgs) && !noInject {
			prefix := filepath.Join(outDir, fmt.Sprintf("certipy_%s", ts))
			inj := []string{"-json", "-output", prefix}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.CertipyPrefix = prefix
		}

	case "gobuster":
		if outFile, hasOut := inspectGobusterFlags(toolArgs); hasOut && outFile != "" {
			plan.ExpectedFiles = append(plan.ExpectedFiles, outFile)
			return plan
		} else if !noInject && !hasOut && isGobusterSubcommand(toolArgs) {
			gbOut := filepath.Join(outDir, fmt.Sprintf("gobuster_%s.txt", ts))
			inj := []string{"-o", gbOut}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.ExpectedFiles = append(plan.ExpectedFiles, gbOut)
		}

	case "kerbrute":
		if outFile, hasOut := inspectGobusterFlags(toolArgs); hasOut && outFile != "" {
			plan.ExpectedFiles = append(plan.ExpectedFiles, outFile)
			return plan
		} else if !noInject && !hasOut && isKerbruteSubcommand(toolArgs) {
			kbOut := filepath.Join(outDir, fmt.Sprintf("kerbrute_%s.log", ts))
			inj := []string{"-o", kbOut}
			plan.InjectedArgs = inj
			plan.FinalArgv = append(plan.FinalArgv, inj...)
			plan.ExpectedFiles = append(plan.ExpectedFiles, kbOut)
		}
	}

	return plan
}

// locatePrimaryTool προσπερνάει wrappers όπως sudo, proxychains, env, time, stdbuf
// ώστε να βρει το πραγματικό εκτελέσιμο εργαλείο και τη θέση του στο argv.
func locatePrimaryTool(argv []string) (int, string) {
	i := 0
	for i < len(argv) {
		tok := argv[i]
		if envAssignRegex.MatchString(tok) {
			i++
			continue
		}
		base := normalizeBinaryName(tok)
		switch base {
		case "env":
			i++
			for i < len(argv) && (strings.HasPrefix(argv[i], "-") || envAssignRegex.MatchString(argv[i])) {
				if argv[i] == "-u" && i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
		case "time":
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				i++
			}
		case "sudo":
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				f := argv[i]
				if f == "--" {
					i++
					break
				}
				// Flags του sudo που παίρνουν επιπλέον όρισμα
				if (f == "-u" || f == "-g" || f == "-C" || f == "-D" || f == "-R" || f == "-T" || f == "-h" || f == "-p" || f == "-r" || f == "-t") && i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
		case "proxychains", "proxychains4":
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				f := argv[i]
				if f == "-f" && i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
		case "stdbuf":
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				f := argv[i]
				if (f == "-i" || f == "-o" || f == "-e") && i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
		default:
			return i, base
		}
	}
	return -1, ""
}

func normalizeBinaryName(raw string) string {
	base := strings.ToLower(filepath.Base(raw))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".py")
	return base
}

func hasToolHelpOrVersion(args []string) bool {
	for _, a := range args {
		switch a {
		case "-h", "--help", "-help", "--version":
			return true
		}
	}
	return false
}

func findNmapOutputFiles(args []string) []string {
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-oX" || a == "-oN" || a == "-oG") && i+1 < len(args):
			if args[i+1] != "-" {
				files = append(files, args[i+1])
			} else {
				// Output στο stdout ("-oX -"), θεωρείται ότι ο χρήστης όρισε ρητά output flag
				files = append(files, "-")
			}
			i++
		case a == "-oA" && i+1 < len(args):
			files = append(files, args[i+1]+".xml")
			i++
		case strings.HasPrefix(a, "-oX") && len(a) > 3:
			files = append(files, a[3:])
		case strings.HasPrefix(a, "-oA") && len(a) > 3:
			files = append(files, a[3:]+".xml")
		case strings.HasPrefix(a, "-oN") && len(a) > 3:
			files = append(files, a[3:])
		case strings.HasPrefix(a, "-oG") && len(a) > 3:
			files = append(files, a[3:])
		}
	}
	return files
}

func inspectFfufFlags(args []string) (outFile string, hasOut bool, hasFormat bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "--o") && i+1 < len(args):
			hasOut = true
			outFile = args[i+1]
			i++
		case strings.HasPrefix(a, "-o="):
			hasOut = true
			outFile = strings.TrimPrefix(a, "-o=")
		case (a == "-of" || a == "--of") && i+1 < len(args):
			hasFormat = true
			i++
		case strings.HasPrefix(a, "-of="):
			hasFormat = true
		}
	}
	return outFile, hasOut, hasFormat
}

func inspectNucleiFlags(args []string) (outFile string, hasOut bool, hasJSONL bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "-output" || a == "--output" || a == "-je" || a == "-jle" || a == "-jsonl-export") && i+1 < len(args):
			hasOut = true
			outFile = args[i+1]
			i++
		case strings.HasPrefix(a, "-o=") || strings.HasPrefix(a, "-output="):
			hasOut = true
			parts := strings.SplitN(a, "=", 2)
			outFile = parts[1]
		case a == "-jsonl" || a == "--jsonl" || a == "-j" || a == "-json":
			hasJSONL = true
		}
	}
	return outFile, hasOut, hasJSONL
}

func inspectNetExecFlags(args []string) (logFile string, hasLog bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--log" && i+1 < len(args):
			return args[i+1], true
		case strings.HasPrefix(a, "--log="):
			return strings.TrimPrefix(a, "--log="), true
		}
	}
	return "", false
}

func isCertipyFind(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		return strings.EqualFold(a, "find")
	}
	return false
}

func hasCertipyOutputFlag(args []string) bool {
	for _, a := range args {
		switch a {
		case "-json", "--json", "-output", "--output", "-stdout", "--stdout":
			return true
		}
	}
	return false
}

func isGobusterSubcommand(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		switch strings.ToLower(a) {
		case "dir", "vhost", "dns":
			return true
		default:
			return false
		}
	}
	return false
}

func isKerbruteSubcommand(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		switch strings.ToLower(a) {
		case "userenum", "passwordspray", "bruteuser", "bruteforce":
			return true
		default:
			return false
		}
	}
	return false
}

func inspectGobusterFlags(args []string) (outFile string, hasOut bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "-o" || a == "--output") && i+1 < len(args):
			return args[i+1], true
		case strings.HasPrefix(a, "-o="):
			return strings.TrimPrefix(a, "-o="), true
		case strings.HasPrefix(a, "--output="):
			return strings.TrimPrefix(a, "--output="), true
		}
	}
	return "", false
}

// resolveReconOutDir εντοπίζει τον φάκελο recon/ δίπλα στο engagement.db (ή τον δημιουργεί).
func resolveReconOutDir(dbPath, explicitOutDir string) string {
	if strings.TrimSpace(explicitOutDir) != "" {
		return filepath.Clean(explicitOutDir)
	}
	if strings.TrimSpace(dbPath) != "" {
		wsDir := filepath.Dir(dbPath)
		return filepath.Join(wsDir, "recon")
	}
	return "recon"
}

func (a *App) cmdRun(ctx context.Context, dbPath string, args []string) error {
	dryRun, noInject, explicitOut, cmdArgv, err := ParseRunArgs(args)
	if err != nil {
		return err
	}

	outDir := resolveReconOutDir(dbPath, explicitOut)
	now := time.Now()
	plan := BuildRunPlan(cmdArgv, outDir, noInject, dryRun, now)

	if plan.DryRun {
		fmt.Fprintln(a.Out, formatShellCommand(plan.FinalArgv))
		return nil
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create recon output directory %s: %w", outDir, err)
	}

	if len(plan.InjectedArgs) > 0 {
		fmt.Fprintf(a.Err, "[rakos] auto-capturing [%s] -> %s\n", plan.PrimaryTool, strings.Join(plan.InjectedArgs, " "))
	}

	// Δημιουργία transcript αρχείου για stdout/stderr tee ώστε τίποτα να μη χάνεται μόνο στο τερματικό.
	// Στην 1η γραμμή αποθηκεύεται το `# rakos-cmd:` header (μόνο στο αρχείο, όχι στην οθόνη) ώστε οι parsers
	// (π.χ. S3/AWS, gobuster, suggest) να γνωρίζουν το ακριβές command-line context.
	safeTool := sanitizeFilenameToken(plan.PrimaryTool)
	if safeTool == "" {
		safeTool = "cmd"
	}
	fullCmdStr := formatShellCommand(plan.FinalArgv)
	headerBytes := []byte(ingest.TranscriptCmdHeaderPrefix + fullCmdStr + "\n")
	transcriptPath := filepath.Join(outDir, fmt.Sprintf("cmd_%s_%s.log", safeTool, now.Format("20060102_150405")))
	transcriptFile, tErr := os.OpenFile(transcriptPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if tErr == nil {
		_, _ = transcriptFile.Write(headerBytes)
	}

	cmd := exec.CommandContext(ctx, plan.FinalArgv[0], plan.FinalArgv[1:]...)
	if a.In != nil {
		cmd.Stdin = a.In
	} else {
		cmd.Stdin = os.Stdin
	}

	if tErr == nil {
		cmd.Stdout = io.MultiWriter(a.Out, transcriptFile)
		cmd.Stderr = io.MultiWriter(a.Err, transcriptFile)
	} else {
		cmd.Stdout = a.Out
		cmd.Stderr = a.Err
	}

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)

	if tErr == nil {
		_ = transcriptFile.Close()
		// Αν το transcript δεν κατέγραψε καθόλου έξοδο πέρα από το header, το αφαιρούμε για να μη γεμίζει το recon/
		if st, sErr := os.Stat(transcriptPath); sErr == nil && st.Size() <= int64(len(headerBytes)) {
			_ = os.Remove(transcriptPath)
			transcriptPath = ""
		}
	} else {
		transcriptPath = ""
	}

	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	// Συλλογή υποψήφιων αρχείων προς ingestion (πρώτα τα structured outputs, έπειτα το transcript)
	var candidates []string
	seenCand := make(map[string]bool)
	addCandidate := func(p string) {
		if p == "" || p == "-" {
			return
		}
		clean := filepath.Clean(p)
		if !seenCand[clean] && fileExists(clean) {
			seenCand[clean] = true
			candidates = append(candidates, clean)
		}
	}

	for _, exp := range plan.ExpectedFiles {
		addCandidate(exp)
	}
	if plan.CertipyPrefix != "" {
		matches, _ := filepath.Glob(plan.CertipyPrefix + "*.json")
		for _, m := range matches {
			addCandidate(m)
		}
	}
	var ingestedPaths []string
	totalNodes := 0
	totalEdges := 0

	tryIngestCandidates := func(files []string) {
		if len(files) == 0 {
			return
		}
		st, eng, openErr := openEngine(dbPath)
		if openErr != nil {
			return
		}
		defer st.Close()
		router := ingest.NewRouter(eng)
		for _, cand := range files {
			rep, ingErr := router.IngestFileWithCommand(ctx, cand, fullCmdStr)
			if ingErr == nil {
				if rep.Result.EmptyScanWarning != "" {
					fmt.Fprintf(a.Err, "[rakos] ! warning [%s] %s: %s\n", rep.Format, rep.FilePath, rep.Result.EmptyScanWarning)
					continue
				}
				ingestedPaths = append(ingestedPaths, rep.FilePath)
				totalNodes += rep.Result.NodesTouched
				totalEdges += rep.Result.EdgesTouched
				if !rep.Result.SkippedDuplicate {
					fmt.Fprintf(a.Err, "[rakos] + ingested [%s] %s -> nodes: %d, edges: %d (%s)\n",
						rep.Format, rep.FilePath, rep.Result.NodesTouched, rep.Result.EdgesTouched, rep.Result.EvidenceID)
				}
			}
		}
	}

	tryIngestCandidates(candidates)
	// Fallback στο raw stdout/stderr transcript αν δεν παρήχθη ή δεν αναγνωρίστηκε structured αρχείο
	if len(ingestedPaths) == 0 && transcriptPath != "" && !seenCand[filepath.Clean(transcriptPath)] && fileExists(transcriptPath) {
		tryIngestCandidates([]string{filepath.Clean(transcriptPath)})
	}

	// Σάρωση του transcript για high-confidence flags, SSH private keys ή net use credentials (Review Queue)
	if transcriptPath != "" && fileExists(transcriptPath) {
		if queuedCnt, _, qErr := ScanAndEnqueueWorkspaceSuggestions(dbPath, transcriptPath); qErr == nil && queuedCnt > 0 {
			fmt.Fprintf(a.Err, "[rakos] * %d new loot/flag suggestion(s) queued -> run 'rakos suggest' to review\n", queuedCnt)
		}
	}

	// Καταγραφή του CommandEvent στο recon/commands.jsonl
	cwd, _ := os.Getwd()
	appendCommandEvent(filepath.Join(outDir, "commands.jsonl"), CommandEvent{
		Timestamp:      now.UTC().Format(time.RFC3339),
		PrimaryTool:    plan.PrimaryTool,
		Argv:           plan.FinalArgv,
		InjectedArgs:   plan.InjectedArgs,
		Cwd:            cwd,
		TargetEnv:      os.Getenv("TARGET"),
		ExitCode:       exitCode,
		DurationMs:     duration.Milliseconds(),
		TranscriptFile: filepath.ToSlash(transcriptPath),
		IngestedFiles:  ingestedPaths,
		NodesTouched:   totalNodes,
		EdgesTouched:   totalEdges,
	})

	return runErr
}

func appendCommandEvent(jsonlPath string, ev CommandEvent) {
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(jsonlPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

func sanitizeFilenameToken(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func formatShellCommand(argv []string) string {
	parts := make([]string, 0, len(argv))
	for _, a := range argv {
		if strings.ContainsAny(a, " \t\"'$") {
			parts = append(parts, fmt.Sprintf("%q", a))
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

// MaskSecretValue αποκρύπτει τα μυστικά by default στο `rakos creds`, δείχνοντας μέγεθος και SHA-256 fingerprint
// ώστε ο αναλυτής να αναγνωρίζει κοινά passwords/keys χωρίς να διαρρέουν cleartext ή multi-line SSH keys στην οθόνη.
func MaskSecretValue(secretType, val string) string {
	return suggest.MaskSecretValue(secretType, val)
}
