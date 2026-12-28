package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/mcp"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/report"
	"github.com/Kontses/rakos/internal/store"
	"github.com/Kontses/rakos/internal/ui"
	"github.com/Kontses/rakos/internal/watcher"
)

// Version is the current release version of the Rakos binary (overridable via -ldflags "-X").
var Version = "1.2.0"

// App executes Rakos command-line subcommands.
type App struct {
	In       io.Reader
	Out      io.Writer
	Err      io.Writer
	useColor bool
}

// NewApp creates a CLI App bound to the given output streams (facilitating automated tests).
func NewApp(out, errOut io.Writer) *App {
	return &App{In: os.Stdin, Out: out, Err: errOut}
}

// Run parses command-line arguments and dispatches the requested subcommand.
func (a *App) Run(ctx context.Context, args []string) error {
	forceColor, disableColor, colorFiltered := extractColorFlags(args)
	a.useColor = shouldColorize(a.Out, forceColor, disableColor)

	explicitDB, rest := extractGlobalDBFlag(colorFiltered)
	if len(rest) == 0 {
		dbCandidate := explicitDB
		if dbCandidate == "" {
			dbCandidate = DiscoverDBPath("")
		}
		// Αν βρισκόμαστε ήδη σε ενεργό target workspace, το σκέτο `rakos` δείχνει το compact dashboard αντί για το μεγάλο --help.
		if dbCandidate != "" && fileExists(dbCandidate) {
			return a.cmdDashboard(ctx, dbCandidate)
		}
		a.printUsage()
		return nil
	}

	sub := rest[0]
	subArgs := rest[1:]

	dbPath := explicitDB
	if dbPath == "" && sub != "init" && sub != "shell" && sub != "target" && sub != "targets" && sub != "update" && sub != "upgrade" {
		dbPath = DiscoverDBPath("")
	}

	switch sub {
	case "help", "-h", "--help":
		if len(subArgs) > 0 {
			a.printSubcommandHelp(subArgs[0])
			return nil
		}
		a.printUsage()
		return nil
	case "man":
		_, err := io.WriteString(a.Out, ManPageRoff)
		return err
	case "version", "-v", "--version":
		fmt.Fprintf(a.Out, "rakos v%s (Local Graph-Based State & Context Engine)\n", Version)
		return nil
	}

	// Αν περαστεί -h ή --help σε subcommand (πριν από τυχόν "--" ή όνομα εντολής στο run), εμφάνισε βοήθεια.
	if hasHelpFlagForSub(sub, subArgs) {
		if a.printSubcommandHelp(sub) {
			return nil
		}
		a.printUsage()
		return nil
	}

	switch sub {
	case "init":
		return a.cmdInit(ctx, dbPath, subArgs)
	case "dashboard":
		return a.cmdDashboard(ctx, dbPath)
	case "up":
		return a.cmdUp(ctx, dbPath, subArgs)
	case "down":
		return a.cmdDown(dbPath, subArgs)
	case "resume":
		return a.cmdResume(ctx, dbPath, subArgs)
	case "guardrail", "guardrails", "roe", "scope":
		return a.cmdGuardrail(ctx, dbPath, subArgs)
	case "intent", "intents", "hyp":
		return a.cmdIntent(ctx, dbPath, subArgs)
	case "triage":
		return a.cmdTriage(ctx, dbPath, subArgs)
	case "run", "exec-capture":
		return a.cmdRun(ctx, dbPath, subArgs)
	case "ingest":
		return a.cmdIngest(ctx, dbPath, subArgs)
	case "watch":
		return a.cmdWatch(ctx, dbPath, subArgs)
	case "doctor", "audit":
		return a.cmdDoctor(ctx, dbPath, subArgs)
	case "status":
		return a.cmdStatus(ctx, dbPath, subArgs)
	case "hosts":
		return a.cmdHosts(ctx, dbPath, subArgs)
	case "findings":
		return a.cmdFindings(ctx, dbPath, subArgs)
	case "creds":
		return a.cmdCreds(ctx, dbPath, subArgs)
	case "gaps":
		return a.cmdGaps(ctx, dbPath, subArgs)
	case "verify":
		return a.cmdSetStatus(ctx, dbPath, model.StatusVerified, subArgs)
	case "fp":
		return a.cmdSetStatus(ctx, dbPath, model.StatusFalsePositive, subArgs)
	case "oos":
		return a.cmdSetStatus(ctx, dbPath, model.StatusOutOfScope, subArgs)
	case "progress":
		return a.cmdSetStatus(ctx, dbPath, model.StatusInProgress, subArgs)
	case "cred":
		return a.cmdCredAction(ctx, dbPath, subArgs)
	case "add":
		return a.cmdAddDispatcher(ctx, dbPath, subArgs)
	case "pivot":
		return a.cmdPivotDispatcher(ctx, dbPath, subArgs)
	case "pivots":
		return a.cmdPivots(ctx, dbPath, subArgs)
	case "route":
		return a.cmdRoute(ctx, dbPath, subArgs)
	case "suggest", "suggestions":
		return a.cmdSuggest(dbPath, subArgs)
	case "accept":
		return a.cmdAcceptSuggestion(ctx, dbPath, subArgs)
	case "reject":
		return a.cmdRejectSuggestion(dbPath, subArgs)
	case "harvest":
		return a.cmdHarvest(ctx, dbPath, subArgs)
	case "import-nxc":
		return a.cmdImportNXC(ctx, dbPath, subArgs)
	case "attach":
		return a.cmdAttach(ctx, dbPath, subArgs)
	case "promote":
		return a.cmdPromote(ctx, dbPath, subArgs)
	case "note":
		return a.cmdNote(ctx, dbPath, subArgs)
	case "host":
		return a.cmdHostAction(ctx, dbPath, subArgs)
	case "trace":
		return a.cmdTrace(ctx, dbPath, subArgs)
	case "export":
		return a.cmdExport(ctx, dbPath, subArgs)
	case "ui", "gui":
		return a.cmdUI(ctx, dbPath, subArgs)
	case "mcp":
		return a.cmdMCP(ctx, dbPath, subArgs)
	case "shell":
		return a.cmdShell(subArgs)
	case "target", "targets":
		return a.cmdTarget(ctx, subArgs)
	case "update", "upgrade":
		return a.cmdUpdate(ctx, subArgs)
	default:
		return fmt.Errorf("unknown command %q (run 'rakos help' for usage)", sub)
	}
}

// extractGlobalDBFlag εξάγει το ρητό --db flag αν υπάρχει, σταματώντας αυστηρά στο "--"
// ώστε να μην επηρεάζονται τα ορίσματα εξωτερικών εντολών στο `rakos run -- <cmd>`.
func extractGlobalDBFlag(args []string) (string, []string) {
	dbPath := ""
	var cleaned []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			cleaned = append(cleaned, args[i:]...)
			break
		}
		if arg == "--db" && i+1 < len(args) {
			dbPath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(arg, "--db=") {
			dbPath = strings.TrimPrefix(arg, "--db=")
			continue
		}
		cleaned = append(cleaned, arg)
	}
	return dbPath, cleaned
}

func openEngine(dbPath string) (*store.Store, *engine.Engine, error) {
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, nil, err
	}
	return st, engine.New(st), nil
}

func (a *App) cmdInit(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	withAgy := fs.Bool("agy", false, "generate Antigravity skill (.agents/skills/rakos-pentest/SKILL.md)")
	noNotes := fs.Bool("no-notes", false, "skip automatic creation of the notes.md template")
	customName := fs.String("name", "", "custom target name for the notes.md header")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	targetDir := "."
	if fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}

	for _, subDir := range []string{"recon", "exploits", "loot", "evidence"} {
		full := filepath.Join(targetDir, subDir)
		perm := os.FileMode(0o755)
		// OpSec hardening: οι φάκελοι loot/ και evidence/ παίρνουν 0700
		if subDir == "loot" || subDir == "evidence" {
			perm = 0o700
		}
		if err := os.MkdirAll(full, perm); err != nil {
			return fmt.Errorf("create directory %s: %w", full, err)
		}
		if subDir == "loot" || subDir == "evidence" {
			_ = os.Chmod(full, 0o700)
		}
	}

	notesCreated := false
	if !*noNotes {
		created, _, err := EnsureNotesFile(targetDir, *customName)
		if err != nil {
			return fmt.Errorf("create notes.md: %w", err)
		}
		notesCreated = created
	}

	if *withAgy {
		skillDir := filepath.Join(targetDir, ".agents", "skills", "rakos-pentest")
		if err := os.MkdirAll(skillDir, 0o755); err != nil {
			return fmt.Errorf("create agy skill directory: %w", err)
		}
		skillFile := filepath.Join(skillDir, "SKILL.md")
		if err := os.WriteFile(skillFile, []byte(AgySkillMarkdown), 0o644); err != nil {
			return fmt.Errorf("write SKILL.md: %w", err)
		}
	}

	effectiveDB := dbPath
	if effectiveDB == "" {
		effectiveDB = filepath.Join(targetDir, "engagement.db")
	}

	st, _, err := openEngine(effectiveDB)
	if err != nil {
		return err
	}
	defer st.Close()

	stats, err := st.Stats(ctx)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Out, "Initialized workspace at %s\n", filepath.Clean(targetDir))
	fmt.Fprintf(a.Out, "  Directories: recon/, exploits/, loot/, evidence/\n")
	if !*noNotes {
		if notesCreated {
			fmt.Fprintf(a.Out, "  Notes      : notes.md (created structured template)\n")
		} else {
			fmt.Fprintf(a.Out, "  Notes      : notes.md (kept existing file)\n")
		}
	}
	if *withAgy {
		fmt.Fprintf(a.Out, "  AI Skill   : .agents/skills/rakos-pentest/SKILL.md\n")
	}
	fmt.Fprintf(a.Out, "  Database   : %s (nodes: %d, edges: %d)\n", effectiveDB, stats.TotalNodes, stats.TotalEdges)
	return nil
}

func (a *App) cmdIngest(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: rakos ingest <file_or_dir>")
	}
	target := args[0]

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	router := ingest.NewRouter(eng)
	reports, err := router.IngestPath(ctx, target)
	if err != nil {
		return err
	}
	if len(reports) == 0 {
		fmt.Fprintf(a.Out, "No supported structured scan files found at %s\n", target)
		return nil
	}

	ingestedCount := 0
	skippedCount := 0
	warnCount := 0
	for _, rep := range reports {
		if rep.Result.EmptyScanWarning != "" {
			warnCount++
			fmt.Fprintf(a.Err, "  [WARN] [%s] %s: %s\n", rep.Format, rep.FilePath, rep.Result.EmptyScanWarning)
			continue
		}
		if rep.Result.SkippedDuplicate {
			skippedCount++
			fmt.Fprintf(a.Out, "  [=] skipped (already ingested): %s (%s)\n", rep.FilePath, rep.Format)
			continue
		}
		ingestedCount++
		fmt.Fprintf(a.Out, "  [+] ingested [%s] %s -> nodes: %d, edges: %d (%s)\n",
			rep.Format, rep.FilePath, rep.Result.NodesTouched, rep.Result.EdgesTouched, rep.Result.EvidenceID)
	}
	if warnCount > 0 {
		fmt.Fprintf(a.Out, "Completed: %d new/updated files, %d duplicates skipped, %d empty scan warnings.\n", ingestedCount, skippedCount, warnCount)
	} else {
		fmt.Fprintf(a.Out, "Completed: %d new/updated files, %d duplicates skipped.\n", ingestedCount, skippedCount)
	}
	return nil
}

func (a *App) cmdWatch(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	settle := fs.Duration("settle", 750*time.Millisecond, "file write settle/debounce window")
	withUI := fs.Bool("ui", false, "optionally launch the local Graph UI alongside the watcher (127.0.0.1)")
	uiPort := fs.Int("ui-port", 8484, "listen port for the optional Graph UI when --ui is passed")
	daemonMode := fs.Bool("daemon", false, "run watcher detached in the background (.rakos/watch.pid)")
	statusMode := fs.Bool("status", false, "show status and recent log of the background watcher daemon")
	stopMode := fs.Bool("stop", false, "stop the running background watcher daemon")
	autoAttach := fs.Bool("auto-attach", false, "opt-in: automatically attach files dropped into loot/ or exploits/")
	logPath := fs.String("log", "", "optional log file path for watcher events")
	asJSON := fs.Bool("json", false, "output --status in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	if *stopMode {
		return a.stopWatchDaemon(dbPath)
	}
	if *statusMode {
		return a.printWatchDaemonStatus(dbPath, *asJSON)
	}

	watchDir := "."
	if fs.NArg() > 0 {
		watchDir = fs.Arg(0)
	}
	info, err := os.Stat(watchDir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%q is not a directory", watchDir)
	}

	if *daemonMode {
		return a.startWatchDaemon(dbPath, watchDir, *settle, *withUI, *uiPort, *autoAttach, *logPath)
	}

	outWriter := a.Out
	errWriter := a.Err
	if strings.TrimSpace(*logPath) != "" {
		lf, lErr := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if lErr != nil {
			return fmt.Errorf("open log file %s: %w", *logPath, lErr)
		}
		defer lf.Close()
		outWriter = io.MultiWriter(a.Out, lf)
		errWriter = io.MultiWriter(a.Err, lf)
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	hintedPaths := make(map[string]bool)
	resolveBestTargetHint := func() string {
		if hosts, hErr := st.ListHostSummaries(sigCtx); hErr == nil && len(hosts) == 1 {
			return hosts[0].IPOrName
		}
		if tEnv := TargetOrEnv(""); tEnv != "" {
			return tEnv
		}
		return "<target_ip>"
	}

	router := ingest.NewRouter(eng)
	w := watcher.New(router, watcher.Config{
		RootDir:      watchDir,
		SettleWindow: *settle,
		OnIngested: func(rep ingest.FileReport) {
			now := time.Now().Format("15:04:05")
			if rep.Result.EmptyScanWarning != "" {
				fmt.Fprintf(errWriter, "[%s] ! [WARN] [%s] %s: %s\n",
					now, rep.Format, rep.FilePath, rep.Result.EmptyScanWarning)
				return
			}
			fmt.Fprintf(outWriter, "[%s] + [%s] %s -> nodes: %d, edges: %d (%s)\n",
				now, rep.Format, rep.FilePath, rep.Result.NodesTouched, rep.Result.EdgesTouched, rep.Result.EvidenceID)
		},
		OnIgnored: func(path string) {
			now := time.Now().Format("15:04:05")
			slashPath := filepath.ToSlash(path)

			// Σάρωση νέων αρχείων για high-confidence suggestions (flags, SSH keys, .env, shell access)
			if queuedCnt, _, qErr := ScanAndEnqueueWorkspaceSuggestions(dbPath, path); qErr == nil && queuedCnt > 0 {
				fmt.Fprintf(outWriter, "[%s] * queued %d suggestion(s) from %s -> run 'rakos suggest'\n",
					now, queuedCnt, slashPath)
			}

			isLootOrExploit := isUnderLootOrExploitsDir(slashPath)
			if *autoAttach && isLootOrExploit {
				tgt := resolveBestTargetHint()
				if tgt != "" && tgt != "<target_ip>" {
					if artID, _, aErr := eng.AttachArtifact(sigCtx, engine.AttachSpec{
						FilePath:  path,
						TargetRef: tgt,
						Kind:      "loot",
						Notes:     "Auto-attached by rakos watch --auto-attach",
					}); aErr == nil {
						fmt.Fprintf(outWriter, "[%s] + [artifact] auto-attached %s -> %s (%s)\n",
							now, slashPath, tgt, artID)
						return
					}
				}
			}

			if hintedPaths[slashPath] {
				return
			}
			hintedPaths[slashPath] = true

			if isLootOrExploit {
				tgt := resolveBestTargetHint()
				fmt.Fprintf(errWriter, "[%s] i artifact candidate %s -> rakos attach %s --target %s --kind loot\n",
					now, slashPath, slashPath, tgt)
				return
			}

			fmt.Fprintf(errWriter, "[%s] ? ignored unsupported file %s (tip: use -oX/-of json/--log or 'rakos attach')\n",
				now, slashPath)
		},
		OnError: func(path string, err error) {
			now := time.Now().Format("15:04:05")
			fmt.Fprintf(errWriter, "[%s] ! error on %s: %v\n", now, path, err)
		},
	})

	if *withUI {
		uiAddr := fmt.Sprintf("127.0.0.1:%d", *uiPort)
		uiSrv := ui.NewServer(ui.Config{
			Addr:   uiAddr,
			DBPath: dbPath,
		})
		go func() {
			if uErr := uiSrv.ListenAndServe(sigCtx); uErr != nil {
				fmt.Fprintf(errWriter, "[!] Graph UI error: %v\n", uErr)
			}
		}()
		fmt.Fprintf(outWriter, "Rakos Graph UI listening on http://%s\n", uiAddr)
	}

	fmt.Fprintf(outWriter, "Rakos Watcher active on %q (database: %s, settle: %s). Press Ctrl+C to stop.\n",
		filepath.Clean(watchDir), dbPath, settle.String())
	return w.Run(sigCtx)
}

func (a *App) cmdStatus(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	stats, err := st.Stats(ctx)
	if err != nil {
		return err
	}

	if *asJSON {
		return writeJSON(a.Out, stats)
	}

	fmt.Fprintf(a.Out, "=== Rakos Graph Status (%s) ===\n", dbPath)
	fmt.Fprintf(a.Out, "Total Nodes       : %d\n", stats.TotalNodes)
	for _, k := range sortedKeys(stats.NodesByType) {
		fmt.Fprintf(a.Out, "  - %-14s: %d\n", k, stats.NodesByType[k])
	}
	fmt.Fprintf(a.Out, "Total Edges       : %d\n", stats.TotalEdges)
	for _, k := range sortedKeys(stats.EdgesByStatus) {
		fmt.Fprintf(a.Out, "  - %-14s: %d\n", k, stats.EdgesByStatus[k])
	}
	fmt.Fprintf(a.Out, "Evidence Files    : %d\n", stats.TotalEvidence)
	return nil
}

func (a *App) cmdHosts(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("hosts", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	hosts, err := st.ListHostSummaries(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(a.Out, hosts)
	}
	if len(hosts) == 0 {
		fmt.Fprintln(a.Out, "No HOST nodes recorded in the database.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST_ID\tIP\tACCESS\tOPEN_SVCS\tOS\tVHOSTS")
	for _, h := range hosts {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
			h.HostID, h.IPOrName, h.AccessLevel, h.OpenServices, dashIfEmpty(h.OS), dashIfEmpty(h.VHosts))
	}
	return tw.Flush()
}

func (a *App) cmdFindings(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	statusFilter := fs.String("status", "", "filter by status (e.g. DISCOVERED, VERIFIED, FALSE_POSITIVE)")
	asJSON := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	findings, err := st.ListFindings(ctx)
	if err != nil {
		return err
	}

	filterUpper := strings.ToUpper(strings.TrimSpace(*statusFilter))
	if filterUpper != "" {
		var filtered []store.FindingRow
		for _, f := range findings {
			if strings.EqualFold(f.Status, filterUpper) {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}

	if *asJSON {
		return writeJSON(a.Out, findings)
	}
	if len(findings) == 0 {
		fmt.Fprintln(a.Out, "No findings found.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDING_ID\tCATEGORY\tSEVERITY\tSTATUS\tTARGET\tTITLE\tSOURCES")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			f.FindingID, dashIfEmpty(f.Category), strings.ToUpper(f.Severity), f.Status, f.TargetLabel, f.Title, f.EvidenceSources)
	}
	return tw.Flush()
}

func (a *App) cmdCreds(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("creds", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output in JSON format")
	reveal := fs.Bool("reveal", false, "reveal plaintext secret values instead of [REDACTED]")
	expose := fs.Bool("expose-secrets", false, "alias for --reveal")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	showRaw := *reveal || *expose

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	creds, err := st.ListCredentials(ctx)
	if err != nil {
		return err
	}
	if !showRaw {
		for i := range creds {
			creds[i].SecretValue = MaskSecretValue(creds[i].SecretType, creds[i].SecretValue)
		}
	}
	if *asJSON {
		return writeJSON(a.Out, creds)
	}
	if len(creds) == 0 {
		fmt.Fprintln(a.Out, "No credentials stored in the database.")
		return nil
	}

	var multilineBlocks []store.CredentialRow
	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CRED_ID\tSCOPE\tUSERNAME\tTYPE\tSECRET_VALUE\tAUTH_TARGETS\tFAILED_ON\tLEAKED_FROM")
	for _, c := range creds {
		displayVal := c.SecretValue
		// Αν ζητήθηκε --reveal και το secret είναι multi-line (π.χ. SSH private key),
		// τυπώνεται καθαρά κάτω από τον πίνακα ώστε να μη χαλάσει τη στοίχιση του tabwriter.
		if showRaw && strings.Contains(displayVal, "\n") {
			multilineBlocks = append(multilineBlocks, c)
			displayVal = fmt.Sprintf("<multiline %dB — shown below>", len(displayVal))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			c.CredID, c.Scope, c.Username, dashIfEmpty(c.SecretType), dashIfEmpty(displayVal),
			dashIfEmpty(c.AuthenticatedTargets), dashIfEmpty(c.FailedTargets), dashIfEmpty(c.LeakedFrom))
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	for _, mb := range multilineBlocks {
		fmt.Fprintf(a.Out, "\n--- [%s] %s\\%s (%s) ---\n%s\n",
			mb.CredID, mb.Scope, mb.Username, dashIfEmpty(mb.SecretType), mb.SecretValue)
	}
	return nil
}

func (a *App) cmdGaps(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("gaps", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	pivots, err := st.ListPivotOpportunities(ctx)
	if err != nil {
		return err
	}
	gaps, err := st.ListCoverageGaps(ctx)
	if err != nil {
		return err
	}
	guardrails, _ := st.GuardrailsMap(ctx)
	intents, _ := st.ListIntents(ctx, false)

	if *asJSON {
		return writeJSON(a.Out, map[string]any{
			"guardrails":          guardrails,
			"active_intents":      intents,
			"pivot_opportunities": pivots,
			"untested_nodes":      gaps,
		})
	}

	if oosRule, ok := guardrails["out_of_scope"]; ok && strings.TrimSpace(oosRule) != "" {
		fmt.Fprintf(a.Out, "[Guardrail] Out-of-scope targets filtered out: %s\n", oosRule)
	}
	if lockRule, ok := guardrails["lockout_policy"]; ok && strings.TrimSpace(lockRule) != "" {
		fmt.Fprintf(a.Out, "[Guardrail] Lockout policy: %s\n", lockRule)
	}
	if len(guardrails) > 0 {
		fmt.Fprintln(a.Out)
	}

	if len(intents) > 0 {
		fmt.Fprintln(a.Out, "=== [0] Active Analyst Hypotheses (Intents) ===")
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  INTENT_ID\tSTATUS\tPRIORITY\tTARGET\tHYPOTHESIS")
		for _, it := range intents {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n",
				it.ID, it.Status, strings.ToUpper(it.Priority), it.TargetLabel, it.Hypothesis)
		}
		_ = tw.Flush()
		fmt.Fprintln(a.Out)
	}

	fmt.Fprintln(a.Out, "=== [1] Pivot Opportunities (Credentials on Hosts without Shell / access_level=NONE) ===")
	if len(pivots) == 0 {
		fmt.Fprintln(a.Out, "  (No pending pivot opportunities)")
	} else {
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  HOST\tCREDENTIAL\tSTATUS\tTARGET\tOPEN_SERVICES")
		for _, p := range pivots {
			fmt.Fprintf(tw, "  %s\t%s (%s)\t%s\t%s\t%s\n",
				p.HostLabel, p.CredLabel, p.CredID, p.AuthStatus, p.AuthTarget, p.OpenService)
		}
		_ = tw.Flush()
	}

	fmt.Fprintln(a.Out, "\n=== [2] Coverage Gaps (Services & Endpoints without Findings / Further Testing) ===")
	if len(gaps) == 0 {
		fmt.Fprintln(a.Out, "  (No coverage gaps detected)")
	} else {
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  NODE_ID\tTYPE\tLABEL")
		for _, g := range gaps {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", g.NodeID, g.NodeType, g.Label)
		}
		_ = tw.Flush()
	}
	return nil
}

func (a *App) cmdSetStatus(ctx context.Context, dbPath string, status model.EdgeStatus, args []string) error {
	fs := flag.NewFlagSet("status-update", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	note := fs.String("m", "", "analyst verification note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: rakos %s <finding_id_or_edge_id> [-m \"note\"]", strings.ToLower(string(status)))
	}
	targetID := fs.Arg(0)

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	updated, err := eng.SetStatusByID(ctx, targetID, status, *note)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Updated status to %s for %q (%d edges).\n", status, targetID, updated)
	return nil
}

func (a *App) cmdCredAction(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		return a.cmdCreds(ctx, dbPath, args[minInt(len(args), 1):])
	}
	if args[0] != "add" {
		return fmt.Errorf("unknown cred subcommand %q (available: add, list)", args[0])
	}
	return a.cmdAddSecret(ctx, dbPath, args[1:])
}

func (a *App) cmdNote(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("note", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	target := fs.String("target", "", "target (IP, domain, node ID, or canonical_key)")
	hostAlias := fs.String("host", "", "alias for --target")
	title := fs.String("title", "", "finding or observation title")
	category := fs.String("category", "VULN", "category (VULN, PRIVESC, AD_ABUSE, MISCONFIG)")
	severity := fs.String("severity", "info", "severity (info, low, medium, high, critical)")
	cwe := fs.String("cwe", "", "optional CWE identifier")
	cve := fs.String("cve", "", "optional CVE identifier")
	details := fs.String("d", "", "detailed description / business logic note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	rawTarget := strings.TrimSpace(*target)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(*hostAlias)
	}
	effTarget := TargetOrEnv(rawTarget)
	if effTarget == "" || strings.TrimSpace(*title) == "" {
		return errors.New("usage: rakos note [--target <ip_or_$TARGET>] --title \"<title>\" [--category VULN|PRIVESC|AD_ABUSE|MISCONFIG] [--severity high] [-d \"details\"]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	var mut model.GraphMutation
	targetKey, err := ensureTargetExistsOrBuild(ctx, st, eng, &mut, effTarget)
	if err != nil {
		return err
	}

	slug := canon.DeterministicID("manual", *title)
	findKey := canon.FindingKey(targetKey, slug)
	props := map[string]any{
		"category":    strings.ToUpper(strings.TrimSpace(*category)),
		"detector_id": "manual-note",
		"severity":    strings.ToLower(strings.TrimSpace(*severity)),
		"matched_at":  effTarget,
	}
	if strings.TrimSpace(*cwe) != "" {
		props["cwe"] = strings.ToUpper(strings.TrimSpace(*cwe))
	}
	if strings.TrimSpace(*cve) != "" {
		props["cve"] = strings.ToUpper(strings.TrimSpace(*cve))
	}
	if *details != "" {
		props["description"] = *details
	}

	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeFinding,
		CanonicalKey: findKey,
		Label:        *title,
		Properties:   props,
	})
	mut.Edges = append(mut.Edges, model.EdgeInput{
		SourceKey:  targetKey,
		TargetKey:  findKey,
		Relation:   model.RelHasFinding,
		Status:     model.StatusVerified,
		Confidence: 100,
	})

	if _, err := eng.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    *details,
	}); err != nil {
		return err
	}

	fNode, _ := st.GetNodeByCanonicalKey(ctx, findKey)
	fID := findKey
	if fNode != nil {
		fID = fNode.ID
	}
	fmt.Fprintf(a.Out, "Added manual finding/note %s [VERIFIED] on target %s\n", fID, targetKey)
	return nil
}

func (a *App) cmdHostAction(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: rakos host <set-access|merge|rm> ...")
	}
	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	switch args[0] {
	case "set-access":
		var hostRef, level string
		if len(args) >= 3 {
			hostRef = args[1]
			level = args[2]
		} else if len(args) == 2 {
			hostRef = TargetOrEnv("")
			level = args[1]
		}
		if hostRef == "" || level == "" {
			return errors.New("usage: rakos host set-access [<ip_or_$TARGET>] <NONE|USER_SHELL|LOCAL_ADMIN|SYSTEM_ROOT>")
		}
		if err := eng.SetHostAccessLevel(ctx, hostRef, level); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Set access_level of %s to %s\n", hostRef, strings.ToUpper(level))
		return nil

	case "merge":
		if len(args) < 3 {
			return errors.New("usage: rakos host merge <primary_ip> <secondary_ip>")
		}
		primKey, err := eng.ResolveTargetKey(ctx, args[1])
		if err != nil {
			return err
		}
		secKey, err := eng.ResolveTargetKey(ctx, args[2])
		if err != nil {
			return err
		}
		if err := eng.MergeHosts(ctx, primKey, secKey); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Merged node %s into %s\n", secKey, primKey)
		return nil

	case "rm", "remove", "delete", "prune":
		if len(args) < 2 {
			return errors.New("usage: rakos host rm <ip_or_host_id>")
		}
		label, deletedCnt, err := eng.RemoveHost(ctx, args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Removed stale host %s (%d graph nodes pruned)\n", label, deletedCnt)
		return nil

	default:
		return fmt.Errorf("unknown host subcommand %q (available: set-access, merge, rm)", args[0])
	}
}

func isUnderLootOrExploitsDir(slashPath string) bool {
	lower := "/" + strings.TrimPrefix(strings.ToLower(slashPath), "./")
	return strings.Contains(lower, "/loot/") || strings.Contains(lower, "/exploits/")
}

func (a *App) cmdTrace(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	hops := fs.Int("hops", 2, "maximum edge hop depth (1-5)")
	maxNodes := fs.Int("max-nodes", 40, "maximum number of nodes (token budget)")
	exposeSecrets := fs.Bool("expose-secrets", false, "expose plaintext secret values instead of [REDACTED]")
	asJSON := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	rawTarget := ""
	if fs.NArg() > 0 {
		rawTarget = fs.Arg(0)
	} else {
		rawTarget = TargetOrEnv("")
	}
	if rawTarget == "" {
		return errors.New("usage: rakos trace [<ip_or_$TARGET>] [--hops 2] [--max-nodes 40] [--json]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	rootKey, err := eng.ResolveTargetKey(ctx, rawTarget)
	if err != nil {
		return err
	}

	sub, err := eng.TraceSubgraph(ctx, rootKey, *hops, *maxNodes, !*exposeSecrets)
	if err != nil {
		return err
	}

	if *asJSON {
		return writeJSON(a.Out, sub)
	}

	fmt.Fprintf(a.Out, "=== Subgraph for %s (root: %s, nodes: %d, edges: %d) ===\n",
		rootKey, sub.RootID, len(sub.Nodes), len(sub.Edges))
	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOP\tSCORE\tTYPE\tID\tLABEL")
	for _, n := range sub.Nodes {
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\n", n.HopDepth, n.Score, n.Type, n.ID, n.Label)
	}
	_ = tw.Flush()

	if len(sub.OmittedSummary) > 0 {
		fmt.Fprintln(a.Out, "\nOmitted due to Token Budget (omitted_summary):")
		for _, k := range sortedKeys(sub.OmittedSummary) {
			fmt.Fprintf(a.Out, "  - %s: %d\n", k, sub.OmittedSummary[k])
		}
	}
	return nil
}

func ensureTargetExistsOrBuild(
	ctx context.Context,
	st *store.Store,
	eng *engine.Engine,
	mut *model.GraphMutation,
	rawRef string,
) (string, error) {
	resolvedKey, err := eng.ResolveTargetKey(ctx, rawRef)
	if err != nil {
		return "", err
	}
	if _, err := st.GetNodeByCanonicalKey(ctx, resolvedKey); err == nil {
		return resolvedKey, nil
	}
	if strings.HasPrefix(resolvedKey, "host:") {
		ip := strings.TrimPrefix(resolvedKey, "host:")
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: resolvedKey,
			Label:        ip,
			Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
			Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
		})
		return resolvedKey, nil
	}
	if strings.HasPrefix(resolvedKey, "vhost:") {
		fqdn := strings.TrimPrefix(resolvedKey, "vhost:")
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeVHost,
			CanonicalKey: resolvedKey,
			Label:        fqdn,
			Properties:   map[string]any{"fqdn": fqdn},
		})
		return resolvedKey, nil
	}
	return "", fmt.Errorf("target %q not found in database", rawRef)
}

// reorderFlagsFirst allows flags to appear after positional arguments (e.g., `rakos verify find_123 -m "ok"`).
func reorderFlagsFirst(args []string) []string {
	var flagsPart []string
	var posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			// If the flag does not contain '=' and is not a known boolean flag, consume the next argument as its value.
			if !strings.Contains(a, "=") && !isBooleanFlag(a) && i+1 < len(args) {
				flagsPart = append(flagsPart, args[i+1])
				i++
			}
		} else {
			posPart = append(posPart, a)
		}
	}
	return append(flagsPart, posPart...)
}

func isBooleanFlag(f string) bool {
	switch f {
	case "--json", "-json", "--verified", "-verified", "--expose-secrets", "-expose-secrets",
		"--reveal", "-reveal", "--agy", "-agy", "--no-agy", "-no-agy", "--no-notes", "-no-notes",
		"--include-raw-secrets", "-include-raw-secrets",
		"--verified-only", "-verified-only", "--open", "-open", "--ui", "-ui", "--no-ui", "-no-ui",
		"--live", "-live", "--up", "-up", "--shell-eval", "-shell-eval", "--plain", "-plain",
		"--wrap", "-wrap", "--wrap-tools", "-wrap-tools",
		"--daemon", "-daemon", "--status", "-status", "--stop", "-stop", "--auto-attach", "-auto-attach",
		"--apply", "-apply", "--all", "-all", "--promote", "-promote",
		"--interactive", "-interactive", "-i", "--tmux", "-tmux",
		"--auto", "-auto", "--unscoped", "-unscoped",
		"--dry-run", "-dry-run", "--no-inject", "-no-inject", "--check", "-check", "--release", "-release":
		return true
	default:
		return false
	}
}

func (a *App) cmdExport(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	outPath := fs.String("o", "", "output Markdown file path (e.g. report.md — defaults to stdout if omitted)")
	title := fs.String("title", "", "custom report title")
	verifiedOnly := fs.Bool("verified-only", false, "export only VERIFIED findings")
	includeRawSecrets := fs.Bool("include-raw-secrets", false, "include plaintext passwords/hashes instead of [REDACTED]")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	md, err := report.GenerateMarkdown(ctx, st, report.Options{
		Title:             *title,
		VerifiedOnly:      *verifiedOnly,
		IncludeRawSecrets: *includeRawSecrets,
	})
	if err != nil {
		return err
	}

	if strings.TrimSpace(*outPath) != "" {
		if err := os.WriteFile(*outPath, []byte(md), 0o644); err != nil {
			return fmt.Errorf("write report file %s: %w", *outPath, err)
		}
		fmt.Fprintf(a.Out, "Exported Markdown report to %s (%d bytes)\n", *outPath, len(md))
		return nil
	}

	_, err = io.WriteString(a.Out, md)
	return err
}

func (a *App) cmdMCP(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	includeRawSecrets := fs.Bool("include-raw-secrets", false, "expose plaintext secrets over MCP (only for 100% local LLMs such as Ollama)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	inReader := a.In
	if inReader == nil {
		inReader = os.Stdin
	}

	srv := mcp.NewServer(mcp.Config{
		DefaultDBPath:     dbPath,
		IncludeRawSecrets: *includeRawSecrets,
	})
	return srv.Serve(ctx, inReader, a.Out)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (a *App) printUsage() {
	raw := `Rakos — Local-First Graph State & Context Engine (v1.2.0)

Usage:
  rakos                          Compact live engagement dashboard (when inside a target workspace)
  rakos [--db engagement.db] <command> [options]

Daily Core Workflow (Low-Friction):
  up [--open] [--port 8484]      Start background watcher + Graph UI in 1s (mktarget <name> --live)
  down                           Stop background watcher + Graph UI cleanly
  run [--] <cmd> [args...]       Explicit capture ('rk <cmd>'): inject output flags, save transcript & ingest
  accept [id | --all]            Interactive [y/n/a/q] triage of pending flags, keys, hashes & PrivEsc tokens
  ui [--open] [--port 8484]      Offline Graph Explorer with 1-click Finding, Host & Suggestion Triage

Cognitive Core & Context Continuity:
  resume [--json]                1-screen handoff: RoE guardrails, footholds, live tunnel health, intents & gaps
  guardrail [set|list|rm|clear]  Pin scope & Rules of Engagement (--out-of-scope, --lockout, --rate-limit, --rules)
  intent [add|list|done|drop]    Track active analyst hypotheses linked to graph nodes (--promote to VERIFIED)

Ingestion, Shell Harvesting & AD Sync:
  ingest <file_or_dir>           Ingest nmap, bloodhound (.json/.zip), kerbrute, ffuf, gobuster, nuclei, nxc, certipy, secretsdump, potfile, s3
  import-nxc [db] [--subnet C]   Auto-scoped read-only import from ~/.nxc/workspaces/ SQLite databases
  harvest <log...> | --tmux [-i] ANSI-clean loot harvester (whoami /priv, NTLM/Mimikatz, flags, keys) from raw shell/tmux logs
  watch [dir] [--daemon|--stop]  Fine-grained workspace watcher controls (--status, --auto-attach, --settle)

Graph Queries, Multi-Hop Routing & Scripting:
  status / hosts / creds         Graph summary, host inventory, and redacted credentials (--reveal for cleartext)
  findings / gaps / trace <tgt>  Categorized findings, intent-aware coverage gaps, and token-budgeted subgraphs
  pivot <scan|list|route|down>   Live tunnel health (UP/DOWN), dual-homed NIC merge (--from-file) & proxychains routes
  triage <verify|fp|oos> <id>    Lock finding status at Rank 3 of the State Lattice (aliases: verify, fp, oos)
  suggest [--all] / reject <id>  Inspect or reject items in .rakos/suggestions.json
  add / host / attach / promote  Scriptable graph mutations, host management, SHA-256 artifacts & finding promotion
  export [-o report.md] / mcp    Markdown report export (--verified-only), stdio MCP server, doctor, init, target, shell`
	fmt.Fprintln(a.Out, ColorizeHelpText(raw, a.useColor))
}
