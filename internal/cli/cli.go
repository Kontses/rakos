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

	"github.com/tas/secmind/internal/canon"
	"github.com/tas/secmind/internal/engine"
	"github.com/tas/secmind/internal/ingest"
	"github.com/tas/secmind/internal/mcp"
	"github.com/tas/secmind/internal/model"
	"github.com/tas/secmind/internal/report"
	"github.com/tas/secmind/internal/store"
	"github.com/tas/secmind/internal/watcher"
)

// Version είναι η τρέχουσα έκδοση του εκτελέσιμου SecMind.
const Version = "0.4.0"

// App εκτελεί τις εντολές γραμμής εντολών του SecMind.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

// NewApp δημιουργεί CLI App με καθορισμένα streams εξόδου (διευκολύνει τα automated tests).
func NewApp(out, errOut io.Writer) *App {
	return &App{In: os.Stdin, Out: out, Err: errOut}
}

// Run επεξεργάζεται τα ορίσματα γραμμής εντολών και εκτελεί την αντίστοιχη υποεντολή.
func (a *App) Run(ctx context.Context, args []string) error {
	dbPath, rest := extractGlobalDBFlag(args)
	if len(rest) == 0 {
		a.printUsage()
		return nil
	}

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "help", "-h", "--help":
		a.printUsage()
		return nil
	case "version", "-v", "--version":
		fmt.Fprintf(a.Out, "secmind v%s (Local Graph-Based State & Context Engine)\n", Version)
		return nil
	case "init":
		return a.cmdInit(ctx, dbPath, subArgs)
	case "ingest":
		return a.cmdIngest(ctx, dbPath, subArgs)
	case "watch":
		return a.cmdWatch(ctx, dbPath, subArgs)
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
	case "note":
		return a.cmdNote(ctx, dbPath, subArgs)
	case "host":
		return a.cmdHostAction(ctx, dbPath, subArgs)
	case "trace":
		return a.cmdTrace(ctx, dbPath, subArgs)
	case "export":
		return a.cmdExport(ctx, dbPath, subArgs)
	case "mcp":
		return a.cmdMCP(ctx, dbPath, subArgs)
	default:
		return fmt.Errorf("άγνωστη εντολή %q (τρέξε 'secmind help' για οδηγίες)", sub)
	}
}

// extractGlobalDBFlag επιτρέπει τη χρήση του --db οπουδήποτε στη γραμμή εντολών ή μέσω $SECMIND_DB.
func extractGlobalDBFlag(args []string) (string, []string) {
	dbPath := strings.TrimSpace(os.Getenv("SECMIND_DB"))
	if dbPath == "" {
		dbPath = "engagement.db"
	}

	var cleaned []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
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
	withAgy := fs.Bool("agy", false, "δημιουργία Antigravity Skill (.agents/skills/secmind-pentest/SKILL.md)")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	targetDir := "."
	if fs.NArg() > 0 {
		targetDir = fs.Arg(0)
	}

	for _, subDir := range []string{"scans", "web", "findings", "loot"} {
		full := filepath.Join(targetDir, subDir)
		if err := os.MkdirAll(full, 0o755); err != nil {
			return fmt.Errorf("δημιουργία φακέλου %s: %w", full, err)
		}
	}

	if *withAgy {
		skillDir := filepath.Join(targetDir, ".agents", "skills", "secmind-pentest")
		if err := os.MkdirAll(skillDir, 0o755); err != nil {
			return fmt.Errorf("δημιουργία φακέλου agy skill: %w", err)
		}
		skillFile := filepath.Join(skillDir, "SKILL.md")
		if err := os.WriteFile(skillFile, []byte(AgySkillMarkdown), 0o644); err != nil {
			return fmt.Errorf("εγγραφή SKILL.md: %w", err)
		}
	}

	effectiveDB := dbPath
	if targetDir != "." && dbPath == "engagement.db" && os.Getenv("SECMIND_DB") == "" {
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

	fmt.Fprintf(a.Out, "Αρχικοποιήθηκε το workspace στο %s\n", filepath.Clean(targetDir))
	fmt.Fprintf(a.Out, "  Φάκελοι : scans/, web/, findings/, loot/\n")
	if *withAgy {
		fmt.Fprintf(a.Out, "  AI Skill: .agents/skills/secmind-pentest/SKILL.md\n")
	}
	fmt.Fprintf(a.Out, "  Βάση    : %s (κόμβοι: %d, ακμές: %d)\n", effectiveDB, stats.TotalNodes, stats.TotalEdges)
	return nil
}

func (a *App) cmdIngest(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("χρήση: secmind ingest <αρχείο_ή_φάκελος>")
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
		fmt.Fprintf(a.Out, "Δεν βρέθηκαν υποστηριζόμενα δομημένα αρχεία στο %s\n", target)
		return nil
	}

	ingestedCount := 0
	skippedCount := 0
	for _, rep := range reports {
		if rep.Result.SkippedDuplicate {
			skippedCount++
			fmt.Fprintf(a.Out, "  [=] παράλειψη (ήδη επεξεργασμένο): %s (%s)\n", rep.FilePath, rep.Format)
			continue
		}
		ingestedCount++
		fmt.Fprintf(a.Out, "  [+] εισήχθη [%s] %s -> κόμβοι: %d, ακμές: %d (%s)\n",
			rep.Format, rep.FilePath, rep.Result.NodesTouched, rep.Result.EdgesTouched, rep.Result.EvidenceID)
	}
	fmt.Fprintf(a.Out, "Ολοκληρώθηκε: %d νέα/ενημερωμένα αρχεία, %d διπλότυπα παραλείφθηκαν.\n", ingestedCount, skippedCount)
	return nil
}

func (a *App) cmdWatch(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	settle := fs.Duration("settle", 750*time.Millisecond, "χρόνος σταθεροποίησης αρχείου (debounce)")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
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
		return fmt.Errorf("το %q δεν είναι φάκελος", watchDir)
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	router := ingest.NewRouter(eng)
	w := watcher.New(router, watcher.Config{
		RootDir:      watchDir,
		SettleWindow: *settle,
		OnIngested: func(rep ingest.FileReport) {
			now := time.Now().Format("15:04:05")
			fmt.Fprintf(a.Out, "[%s] + [%s] %s -> κόμβοι: %d, ακμές: %d (%s)\n",
				now, rep.Format, rep.FilePath, rep.Result.NodesTouched, rep.Result.EdgesTouched, rep.Result.EvidenceID)
		},
		OnError: func(path string, err error) {
			now := time.Now().Format("15:04:05")
			fmt.Fprintf(a.Err, "[%s] ! σφάλμα στο %s: %v\n", now, path, err)
		},
	})

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(a.Out, "SecMind Watcher ενεργός στο %q (βάση: %s, settle: %s). Πάτησε Ctrl+C για τερματισμό.\n",
		filepath.Clean(watchDir), dbPath, settle.String())
	return w.Run(sigCtx)
}

func (a *App) cmdStatus(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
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

	fmt.Fprintf(a.Out, "=== SecMind Κατάσταση Γραφήματος (%s) ===\n", dbPath)
	fmt.Fprintf(a.Out, "Σύνολο Κόμβων     : %d\n", stats.TotalNodes)
	for _, k := range sortedKeys(stats.NodesByType) {
		fmt.Fprintf(a.Out, "  - %-14s: %d\n", k, stats.NodesByType[k])
	}
	fmt.Fprintf(a.Out, "Σύνολο Ακμών      : %d\n", stats.TotalEdges)
	for _, k := range sortedKeys(stats.EdgesByStatus) {
		fmt.Fprintf(a.Out, "  - %-14s: %d\n", k, stats.EdgesByStatus[k])
	}
	fmt.Fprintf(a.Out, "Αρχεία Evidence   : %d\n", stats.TotalEvidence)
	return nil
}

func (a *App) cmdHosts(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("hosts", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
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
		fmt.Fprintln(a.Out, "Δεν υπάρχουν καταχωρημένοι κόμβοι HOST στη βάση.")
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
	statusFilter := fs.String("status", "", "φίλτρο κατάστασης (π.χ. DISCOVERED, VERIFIED, FALSE_POSITIVE)")
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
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
		fmt.Fprintln(a.Out, "Δεν βρέθηκαν ευρήματα.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDING_ID\tSEVERITY\tSTATUS\tTARGET\tTITLE\tSOURCES")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			f.FindingID, strings.ToUpper(f.Severity), f.Status, f.TargetLabel, f.Title, f.EvidenceSources)
	}
	return tw.Flush()
}

func (a *App) cmdCreds(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("creds", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	creds, err := st.ListCredentials(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(a.Out, creds)
	}
	if len(creds) == 0 {
		fmt.Fprintln(a.Out, "Δεν υπάρχουν αποθηκευμένα credentials στη βάση.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CRED_ID\tSCOPE\tUSERNAME\tTYPE\tSECRET_VALUE\tAUTH_TARGETS\tLEAKED_FROM")
	for _, c := range creds {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			c.CredID, c.Scope, c.Username, dashIfEmpty(c.SecretType), c.SecretValue,
			dashIfEmpty(c.AuthenticatedTargets), dashIfEmpty(c.LeakedFrom))
	}
	return tw.Flush()
}

func (a *App) cmdGaps(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("gaps", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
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

	if *asJSON {
		return writeJSON(a.Out, map[string]any{
			"pivot_opportunities": pivots,
			"untested_nodes":      gaps,
		})
	}

	fmt.Fprintln(a.Out, "=== [1] Ευκαιρίες Pivot (Credentials σε Hosts χωρίς Shell / access_level=NONE) ===")
	if len(pivots) == 0 {
		fmt.Fprintln(a.Out, "  (Καμία εκκρεμής ευκαιρία pivot)")
	} else {
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  HOST\tCREDENTIAL\tSTATUS\tTARGET\tOPEN_SERVICES")
		for _, p := range pivots {
			fmt.Fprintf(tw, "  %s\t%s (%s)\t%s\t%s\t%s\n",
				p.HostLabel, p.CredLabel, p.CredID, p.AuthStatus, p.AuthTarget, p.OpenService)
		}
		_ = tw.Flush()
	}

	fmt.Fprintln(a.Out, "\n=== [2] Κενά Κάλυψης (Υπηρεσίες & Endpoints χωρίς Findings / Περαιτέρω Έλεγχο) ===")
	if len(gaps) == 0 {
		fmt.Fprintln(a.Out, "  (Δεν εντοπίστηκαν κενά κάλυψης)")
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
	note := fs.String("m", "", "σημείωση τεκμηρίωσης αναλυτή")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("χρήση: secmind %s <finding_id_ή_edge_id> [-m \"σημείωση\"]", strings.ToLower(string(status)))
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
	fmt.Fprintf(a.Out, "Ενημερώθηκε η κατάσταση σε %s για %q (%d ακμές).\n", status, targetID, updated)
	return nil
}

func (a *App) cmdCredAction(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		return a.cmdCreds(ctx, dbPath, args[minInt(len(args), 1):])
	}
	if args[0] != "add" {
		return fmt.Errorf("άγνωστη υποεντολή cred %q (διαθέσιμες: add, list)", args[0])
	}

	fs := flag.NewFlagSet("cred add", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	user := fs.String("user", "", "όνομα χρήστη (υποχρεωτικό)")
	secret := fs.String("secret", "", "κωδικός, hash ή token (υποχρεωτικό)")
	scope := fs.String("scope", "local", "domain ή scope (π.χ. corp.local)")
	secType := fs.String("type", "password", "τύπος μυστικού (password, ntlm, ssh_key, token)")
	authTo := fs.String("auth-to", "", "στόχος στον οποίο αυθεντικοποιείται (IP, node ID ή canonical_key)")
	leakedFrom := fs.String("leaked-from", "", "πηγή διαρροής (node ID, IP ή όνομα αρχείου)")
	verified := fs.Bool("verified", false, "σήμανση της ακμής AUTHENTICATES_TO ως VERIFIED")
	note := fs.String("m", "", "σημείωση προέλευσης")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	if strings.TrimSpace(*user) == "" || strings.TrimSpace(*secret) == "" {
		return errors.New("χρήση: secmind cred add --user <username> --secret <value> [--scope corp.local] [--type password] [--auth-to 10.10.10.5] [--verified]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	credKey := canon.CredentialKey(*scope, *user, *secret)
	label := *user
	if *scope != "" && *scope != "local" {
		label = fmt.Sprintf("%s\\%s", *scope, *user)
	}

	var mut model.GraphMutation
	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeCredential,
		CanonicalKey: credKey,
		Label:        label,
		Properties: map[string]any{
			"scope":        *scope,
			"username":     *user,
			"secret_type":  *secType,
			"secret_value": *secret,
		},
	})

	if strings.TrimSpace(*authTo) != "" {
		targetKey, err := ensureTargetExistsOrBuild(ctx, st, eng, &mut, *authTo)
		if err != nil {
			return err
		}
		edgeStatus := model.StatusDiscovered
		conf := 75
		if *verified {
			edgeStatus = model.StatusVerified
			conf = 100
		}
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  credKey,
			TargetKey:  targetKey,
			Relation:   model.RelAuthenticatesTo,
			Status:     edgeStatus,
			Confidence: conf,
		})
	}

	if strings.TrimSpace(*leakedFrom) != "" {
		leakKey, err := ensureArtifactOrNode(ctx, st, eng, &mut, *leakedFrom)
		if err != nil {
			return err
		}
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  credKey,
			TargetKey:  leakKey,
			Relation:   model.RelLeakedFrom,
			Status:     model.StatusVerified,
			Confidence: 95,
		})
	}

	res, err := eng.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
		ToolName: "manual",
		IsManual: true,
		Notes:    *note,
	})
	if err != nil {
		return err
	}

	credNode, _ := st.GetNodeByCanonicalKey(ctx, credKey)
	credID := credKey
	if credNode != nil {
		credID = credNode.ID
	}
	fmt.Fprintf(a.Out, "Καταχωρήθηκε credential %s (%s) [evidence: %s]\n", credID, label, res.EvidenceID)
	return nil
}

func (a *App) cmdNote(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("note", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	target := fs.String("target", "", "στόχος (IP, domain, node ID ή canonical_key)")
	title := fs.String("title", "", "τίτλος ευρήματος ή παρατήρησης")
	severity := fs.String("severity", "info", "κρισιμότητα (info, low, medium, high, critical)")
	details := fs.String("d", "", "αναλυτική περιγραφή / business logic σημείωση")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*target) == "" || strings.TrimSpace(*title) == "" {
		return errors.New("χρήση: secmind note --target <ip_ή_id> --title \"<τίτλος>\" [--severity high] [-d \"λεπτομέρειες\"]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	var mut model.GraphMutation
	targetKey, err := ensureTargetExistsOrBuild(ctx, st, eng, &mut, *target)
	if err != nil {
		return err
	}

	slug := canon.DeterministicID("manual", *title)
	findKey := canon.FindingKey(targetKey, slug)
	props := map[string]any{
		"detector_id": "manual-note",
		"severity":    strings.ToLower(strings.TrimSpace(*severity)),
		"matched_at":  *target,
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
	fmt.Fprintf(a.Out, "Προστέθηκε χειροκίνητο εύρημα/σημείωση %s [VERIFIED] στον στόχο %s\n", fID, targetKey)
	return nil
}

func (a *App) cmdHostAction(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("χρήση: secmind host <set-access|merge> ...")
	}
	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	switch args[0] {
	case "set-access":
		if len(args) < 3 {
			return errors.New("χρήση: secmind host set-access <ip_ή_host_id> <NONE|USER|ADMIN>")
		}
		if err := eng.SetHostAccessLevel(ctx, args[1], args[2]); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Το access_level του %s ορίστηκε σε %s\n", args[1], strings.ToUpper(args[2]))
		return nil

	case "merge":
		if len(args) < 3 {
			return errors.New("χρήση: secmind host merge <κύρια_ip> <δευτερεύουσα_ip>")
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
		fmt.Fprintf(a.Out, "Συγχωνεύθηκε ο κόμβος %s μέσα στον %s\n", secKey, primKey)
		return nil

	default:
		return fmt.Errorf("άγνωστη υποεντολή host %q (διαθέσιμες: set-access, merge)", args[0])
	}
}

func (a *App) cmdTrace(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	hops := fs.Int("hops", 2, "μέγιστο βάθος ακμών (1-5)")
	maxNodes := fs.Int("max-nodes", 40, "ανώτατο όριο κόμβων (token budget)")
	exposeSecrets := fs.Bool("expose-secrets", false, "εμφάνιση καθαρών τιμών secret αντί [REDACTED]")
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("χρήση: secmind trace <ip_ή_id_ή_key> [--hops 2] [--max-nodes 40] [--json]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	rootKey, err := eng.ResolveTargetKey(ctx, fs.Arg(0))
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

	fmt.Fprintf(a.Out, "=== Υπογράφημα για %s (root: %s, κόμβοι: %d, ακμές: %d) ===\n",
		rootKey, sub.RootID, len(sub.Nodes), len(sub.Edges))
	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOP\tSCORE\tTYPE\tID\tLABEL")
	for _, n := range sub.Nodes {
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\n", n.HopDepth, n.Score, n.Type, n.ID, n.Label)
	}
	_ = tw.Flush()

	if len(sub.OmittedSummary) > 0 {
		fmt.Fprintln(a.Out, "\nΠαραλείφθηκαν λόγω Token Budget (omitted_summary):")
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
	return "", fmt.Errorf("ο στόχος %q δεν βρέθηκε στη βάση", rawRef)
}

func ensureArtifactOrNode(
	ctx context.Context,
	st *store.Store,
	eng *engine.Engine,
	mut *model.GraphMutation,
	rawRef string,
) (string, error) {
	if resolved, err := eng.ResolveTargetKey(ctx, rawRef); err == nil {
		if _, gErr := st.GetNodeByCanonicalKey(ctx, resolved); gErr == nil {
			return resolved, nil
		}
	}
	artKey := canon.ArtifactKey(rawRef)
	mut.Nodes = append(mut.Nodes, model.NodeInput{
		Type:         model.NodeArtifact,
		CanonicalKey: artKey,
		Label:        rawRef,
		Properties:   map[string]any{"source": rawRef},
	})
	return artKey, nil
}

// reorderFlagsFirst επιτρέπει flags μετά τα positional ορίσματα (π.χ. `secmind verify find_123 -m "ok"`).
func reorderFlagsFirst(args []string) []string {
	var flagsPart []string
	var posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagsPart = append(flagsPart, a)
			// Αν δεν περιέχει '=' και δεν είναι γνωστό boolean flag, παίρνει την επόμενη τιμή.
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
		"--agy", "-agy", "--include-raw-secrets", "-include-raw-secrets", "--verified-only", "-verified-only":
		return true
	default:
		return false
	}
}

func (a *App) cmdExport(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	outPath := fs.String("o", "", "αρχείο εξόδου Markdown (π.χ. report.md — αν παραλειφθεί, γράφει στο stdout)")
	title := fs.String("title", "", "προσαρμοσμένος τίτλος αναφοράς")
	verifiedOnly := fs.Bool("verified-only", false, "εξαγωγή μόνο των VERIFIED ευρημάτων")
	includeRawSecrets := fs.Bool("include-raw-secrets", false, "συμπερίληψη καθαρών τιμών passwords/hashes αντί [REDACTED]")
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
			return fmt.Errorf("εγγραφή αρχείου αναφοράς %s: %w", *outPath, err)
		}
		fmt.Fprintf(a.Out, "Εξήχθη επιτυχώς η αναφορά Markdown στο %s (%d bytes)\n", *outPath, len(md))
		return nil
	}

	_, err = io.WriteString(a.Out, md)
	return err
}

func (a *App) cmdMCP(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	includeRawSecrets := fs.Bool("include-raw-secrets", false, "αποστολή καθαρών secrets στο MCP (μόνο για 100% τοπικά LLMs π.χ. Ollama)")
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
	fmt.Fprintln(a.Out, `SecMind — Local Graph-Based State & Context Engine

Χρήση:
  secmind [--db engagement.db] <εντολή> [επιλογές]

Βασικές Εντολές (Zero-Friction Capture & AI):
  init [dir] [--agy]             Δημιουργία φακέλων engagement, βάσης & (προαιρετικά) Agy Skill
  ingest <file_or_dir>           Άμεση εισαγωγή αρχείου εξόδου ή ολόκληρου φακέλου (nmap/ffuf/nuclei)
  watch [dir] [--settle 750ms]   Παθητική παρακολούθηση φακέλου με debounce & live ingestion
  mcp [--include-raw-secrets]    Εκκίνηση του MCP Server (JSON-RPC 2.0 over stdio για agy / Ollama)

Ερωτήματα & Επισκόπηση Γραφήματος:
  status [--json]                Συνολική εικόνα κόμβων, ακμών και πειστηρίων
  hosts [--json]                 Λίστα hosts, λειτουργικού, access_level και VHosts (v_hosts)
  findings [--status S] [--json] Λίστα ευρημάτων με πηγές τεκμηρίωσης (v_findings)
  creds [--json]                 Λίστα αποθηκευμένων credentials (v_credentials)
  gaps [--json]                  Ευκαιρίες pivot (creds χωρίς shell) & ανεξερεύνητες υπηρεσίες
  trace <target> [--hops 2]      Συμπιεσμένο cycle-safe υπογράφημα γύρω από κόμβο/IP
  export [-o report.md]          Εξαγωγή πλήρους αναφοράς Markdown με SHA-256 provenance (--verified-only)

Χειροκίνητη Ανάλυση (Το 20% του Pentester):
  verify <id> [-m "σημείωση"]    Σήμανση ευρήματος/ακμής ως VERIFIED (κλειδώνει στο State Lattice)
  fp <id> [-m "σημείωση"]        Σήμανση ως FALSE_POSITIVE (δεν επανεμφανίζεται σε re-scans)
  oos <id> [-m "σημείωση"]       Σήμανση ως OUT_OF_SCOPE
  cred add --user U --secret S   Προσθήκη credential (--scope, --type, --auth-to, --leaked-from, --verified)
  note --target T --title "..."  Προσθήκη χειροκίνητου ευρήματος/παρατήρησης (--severity, -d)
  host set-access <ip> <LEVEL>   Ορισμός πρόσβασης σε NONE, USER ή ADMIN
  host merge <ip1> <ip2>         Χειροκίνητη συγχώνευση δύο IPs του ίδιου μηχανήματος`)
}
