package cli

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
)

// CheckResult αναπαριστά έναν διαγνωστικό έλεγχο της εντολής `rakos doctor`.
type CheckResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // OK, WARN, INFO
	Summary string `json:"summary"`
	Hint    string `json:"hint,omitempty"`
}

// DoctorReport συγκεντρώνει όλους τους ελέγχους υγείας, OpSec και κάλυψης συνεδρίας.
type DoctorReport struct {
	DBPath          string        `json:"db_path"`
	Checks          []CheckResult `json:"checks"`
	UnparsedFiles   []string      `json:"unparsed_recon_files,omitempty"`
	IdentityOnlyCnt int           `json:"identities_without_secrets"`
	PivotOppsCnt    int           `json:"pending_pivot_opportunities"`
}

func (a *App) cmdDoctor(ctx context.Context, dbPath string, args []string) error {
	fsFlags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fsFlags.SetOutput(a.Err)
	asJSON := fsFlags.Bool("json", false, "output diagnostic report in JSON format")
	if err := fsFlags.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	rep, err := buildDoctorReport(ctx, dbPath)
	if err != nil {
		return err
	}
	return a.renderDoctorReport(rep, *asJSON)
}

// buildDoctorReport εκτελεί όλους τους διαγνωστικούς ελέγχους υγείας ώστε να χρησιμοποιείται
// τόσο από το `rakos doctor` όσο και από το compact dashboard του σκέτου `rakos`.
func buildDoctorReport(ctx context.Context, dbPath string) (DoctorReport, error) {
	rep := DoctorReport{
		DBPath: filepath.ToSlash(dbPath),
	}

	// 1. Έλεγχος ύπαρξης και δικαιωμάτων του engagement.db
	dbInfo, statErr := os.Stat(dbPath)
	if statErr != nil {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "database",
			Status:  "WARN",
			Summary: fmt.Sprintf("Database %s does not exist yet", dbPath),
			Hint:    "Run 'rakos init .' or 'mktarget <name>' to initialize the workspace",
		})
		return rep, nil
	}

	if isDBWorldOrGroupAccessible(dbInfo) {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "db_permissions",
			Status:  "WARN",
			Summary: fmt.Sprintf("engagement.db permissions are too permissive (%04o)", dbInfo.Mode().Perm()),
			Hint:    "Run 'chmod 600 engagement.db*' to protect stored secrets",
		})
	} else {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "db_permissions",
			Status:  "OK",
			Summary: "Database file permissions are restricted (owner-only)",
		})
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return rep, err
	}
	defer st.Close()

	stats, err := st.Stats(ctx)
	if err != nil {
		return rep, err
	}
	evList, _ := st.ListAllEvidence(ctx)
	lastIngest := "never"
	ingestedSet := make(map[string]bool)
	for _, ev := range evList {
		if ev.IngestedAt != "" {
			lastIngest = ev.IngestedAt
		}
		if ev.RawFilePath != "" {
			if absEv, aErr := filepath.Abs(filepath.FromSlash(ev.RawFilePath)); aErr == nil {
				ingestedSet[strings.ToLower(filepath.ToSlash(absEv))] = true
			}
			ingestedSet[strings.ToLower(filepath.ToSlash(filepath.Clean(ev.RawFilePath)))] = true
		}
	}

	dbStatus := "OK"
	dbHint := ""
	if stats.TotalNodes == 0 {
		dbStatus = "WARN"
		dbHint = "Graph is empty — use 'rakos run -- <cmd>' (or 'rk <cmd>') to capture tool outputs automatically"
	}
	rep.Checks = append(rep.Checks, CheckResult{
		Name:    "graph_state",
		Status:  dbStatus,
		Summary: fmt.Sprintf("nodes: %d, edges: %d, evidence: %d (last ingest: %s)", stats.TotalNodes, stats.TotalEdges, stats.TotalEvidence, lastIngest),
		Hint:    dbHint,
	})

	// 2. Έλεγχος Watcher Daemon & Graph UI (/api/health)
	daemonSt, daemonAlive := ReadWatchDaemonState(dbPath)
	if daemonAlive && daemonSt != nil {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "watcher_daemon",
			Status:  "OK",
			Summary: fmt.Sprintf("Background watcher active (PID %d, dir: %s)", daemonSt.PID, daemonSt.WatchDir),
		})
	} else {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "watcher_daemon",
			Status:  "INFO",
			Summary: "No background watcher daemon running",
			Hint:    "Start persistent watching with 'rakos watch --daemon' or run tools via 'rakos run -- <cmd>'",
		})
	}

	uiAddr := "127.0.0.1:8484"
	if daemonSt != nil && daemonSt.UIAddr != "" {
		uiAddr = daemonSt.UIAddr
	}
	if probeUIHealth(uiAddr) {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "graph_ui",
			Status:  "OK",
			Summary: fmt.Sprintf("Graph UI online at http://%s/api/health", uiAddr),
		})
	} else {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "graph_ui",
			Status:  "INFO",
			Summary: fmt.Sprintf("Graph UI not listening on %s (optional)", uiAddr),
		})
	}

	// 3. Εντοπισμός μη-εισαχθέντων / ασύμβατων αρχείων στο recon/
	wsDir := filepath.Dir(dbPath)
	reconDir := filepath.Join(wsDir, "recon")
	unparsed := findUnparsedReconFiles(reconDir, ingestedSet)
	rep.UnparsedFiles = unparsed
	if len(unparsed) > 0 {
		sample := strings.Join(unparsed[:minInt(len(unparsed), 3)], ", ")
		if len(unparsed) > 3 {
			sample += fmt.Sprintf(" (+%d more)", len(unparsed)-3)
		}
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "recon_unparsed",
			Status:  "WARN",
			Summary: fmt.Sprintf("%d file(s) in recon/ were not ingested into the graph: %s", len(unparsed), sample),
			Hint:    "Use 'rakos ingest recon/' or attach raw outputs with 'rakos attach <file>'",
		})
	} else {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "recon_unparsed",
			Status:  "OK",
			Summary: "No orphaned/unsupported scan files detected in recon/",
		})
	}

	// 4. Έλεγχος identities χωρίς secret (identity_only) & pending pivot opportunities
	creds, _ := st.ListCredentials(ctx)
	identOnly := 0
	for _, c := range creds {
		if c.SecretType == "identity_only" {
			identOnly++
		}
	}
	rep.IdentityOnlyCnt = identOnly
	if identOnly > 0 {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "identities_without_secrets",
			Status:  "WARN",
			Summary: fmt.Sprintf("%d discovered identity node(s) have no linked secret ('identity_only')", identOnly),
			Hint:    "Link discovered passwords/hashes/keys via 'rakos add secret --user <U> --value <V> --auth-to <IP>' or ingest secretsdump/potfile",
		})
	}

	pivots, _ := st.ListPivotOpportunities(ctx)
	rep.PivotOppsCnt = len(pivots)
	if len(pivots) > 0 {
		rep.Checks = append(rep.Checks, CheckResult{
			Name:    "pivot_opportunities",
			Status:  "WARN",
			Summary: fmt.Sprintf("%d host(s) have valid credentials while access_level=NONE", len(pivots)),
			Hint:    "Run 'rakos gaps' to inspect pivot targets, or record obtained shells with 'rakos add access --host <IP> --level USER_SHELL'",
		})
	}

	// 4b. Έλεγχος υγείας εφήμερων tunnels (ώστε νεκρά Chisel/Ligolo sessions από προηγούμενη μέρα να εντοπίζονται αμέσως)
	if pRoutes, pErr := st.ListPivots(ctx); pErr == nil && len(pRoutes) > 0 {
		pRoutes = engine.EnrichPivotRoutesWithHealth(pRoutes)
		downCnt := 0
		for _, pr := range pRoutes {
			if pr.TunnelStatus == "DOWN" {
				downCnt++
			}
		}
		if downCnt > 0 {
			rep.Checks = append(rep.Checks, CheckResult{
				Name:    "pivot_tunnels",
				Status:  "WARN",
				Summary: fmt.Sprintf("%d configured pivot tunnel(s) are currently DOWN", downCnt),
				Hint:    "Re-establish Ligolo/Chisel or clear stale tunnel bindings with 'rakos pivot clear-tunnel'",
			})
		} else {
			rep.Checks = append(rep.Checks, CheckResult{
				Name:    "pivot_tunnels",
				Status:  "OK",
				Summary: fmt.Sprintf("%d pivot route(s) tracked (no dead tunnels)", len(pRoutes)),
			})
		}
	}

	// 5. Έλεγχος Linux capabilities στο nmap (που ακυρώνουν το LD_PRELOAD του proxychains σε pivots)
	if runtime.GOOS == "linux" {
		if capWarn := checkLinuxNmapSetcap(); capWarn != "" {
			rep.Checks = append(rep.Checks, CheckResult{
				Name:    "nmap_proxychains_setcap",
				Status:  "WARN",
				Summary: capWarn,
				Hint:    "When scanning through proxychains, pass 'nmap --unprivileged -sT -Pn' so LD_PRELOAD works cleanly",
			})
		}
	}

	return rep, nil
}

func (a *App) renderDoctorReport(rep DoctorReport, asJSON bool) error {
	if asJSON {
		return writeJSON(a.Out, rep)
	}
	fmt.Fprintf(a.Out, "=== Rakos Doctor (%s) ===\n", rep.DBPath)
	for _, ch := range rep.Checks {
		badge := "[OK]  "
		switch ch.Status {
		case "WARN":
			badge = "[WARN]"
		case "INFO":
			badge = "[INFO]"
		}
		fmt.Fprintf(a.Out, "  %s %-26s %s\n", badge, ch.Name+":", ch.Summary)
		if ch.Hint != "" {
			fmt.Fprintf(a.Out, "         -> %s\n", ch.Hint)
		}
	}
	return nil
}

func findUnparsedReconFiles(reconDir string, ingestedSet map[string]bool) []string {
	info, err := os.Stat(reconDir)
	if err != nil || !info.IsDir() {
		return nil
	}

	var unparsed []string
	_ = filepath.WalkDir(reconDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		base := strings.ToLower(d.Name())
		if strings.HasPrefix(base, ".") || base == "commands.jsonl" {
			return nil
		}
		// Αν υπάρχει αντίστοιχο .xml για .nmap / .gnmap, δεν θεωρείται ορφανό
		if ingest.HasSiblingNmapXML(path) {
			return nil
		}
		if fi, sErr := d.Info(); sErr == nil && fi.Size() == 0 {
			return nil
		}

		absP, aErr := filepath.Abs(path)
		normAbs := strings.ToLower(filepath.ToSlash(absP))
		normRel := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
		if (aErr == nil && ingestedSet[normAbs]) || ingestedSet[normRel] {
			return nil
		}
		unparsed = append(unparsed, filepath.ToSlash(path))
		return nil
	})
	sort.Strings(unparsed)
	return unparsed
}

func probeUIHealth(addr string) bool {
	client := &http.Client{Timeout: 250 * time.Millisecond}
	resp, err := client.Get("http://" + addr + "/api/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func checkLinuxNmapSetcap() string {
	nmapBin, err := exec.LookPath("nmap")
	if err != nil {
		return ""
	}
	getcapBin, err := exec.LookPath("getcap")
	if err != nil {
		return ""
	}
	out, err := exec.Command(getcapBin, nmapBin).Output()
	if err != nil {
		return ""
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed != "" && strings.Contains(trimmed, "cap_net_") {
		return fmt.Sprintf("Linux capabilities detected on nmap (%s) — breaks proxychains LD_PRELOAD", trimmed)
	}
	return ""
}
