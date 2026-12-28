package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
)

// ResumeBriefing συγκεντρώνει όλη την ενεργή γνωστική & γραφική κατάσταση ενός engagement για το `rakos resume`.
type ResumeBriefing struct {
	DBPath               string                   `json:"db_path"`
	ActiveTarget         string                   `json:"active_target,omitempty"`
	Stats                store.GraphStats         `json:"stats"`
	Guardrails           map[string]string        `json:"guardrails,omitempty"`
	ActiveIntents        []store.IntentRow        `json:"active_intents,omitempty"`
	PendingSuggestions   int                      `json:"pending_suggestions"`
	Hosts                []store.HostSummary      `json:"hosts,omitempty"`
	PivotRoutes          []store.PivotRouteRow    `json:"pivot_routes,omitempty"`
	DownTunnels          int                      `json:"down_tunnels"`
	RecentCommands       []CommandEvent           `json:"recent_commands,omitempty"`
	RecentEvidence       []store.EvidenceRow      `json:"recent_evidence,omitempty"`
	TopPivotOpps         []store.PivotOpportunity `json:"top_pivot_opportunities,omitempty"`
	TopCoverageGaps      []store.CoverageGapRow   `json:"top_coverage_gaps,omitempty"`
	TotalCoverageGapsCnt int                      `json:"total_coverage_gaps_count"`
}

// cmdGuardrail διαχειρίζεται τους καρφιτσωμένους κανόνες εμπλοκής & scope (`rakos guardrail <list|set|rm|clear>`).
func (a *App) cmdGuardrail(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 || args[0] == "list" || args[0] == "ls" || strings.HasPrefix(args[0], "-") {
		listArgs := args
		if len(args) > 0 && (args[0] == "list" || args[0] == "ls") {
			listArgs = args[1:]
		}
		// Αν δόθηκαν απευθείας flags όπως `rakos guardrail --out-of-scope 10.10.99.0/24`, κάνουμε set!
		for _, tok := range listArgs {
			if strings.HasPrefix(tok, "--in-scope") || strings.HasPrefix(tok, "--out-of-scope") ||
				strings.HasPrefix(tok, "--lockout") || strings.HasPrefix(tok, "--rate-limit") || strings.HasPrefix(tok, "--rules") {
				return a.cmdGuardrailSet(ctx, dbPath, listArgs)
			}
		}
		return a.cmdGuardrailList(ctx, dbPath, listArgs)
	}

	sub := strings.ToLower(strings.TrimSpace(args[0]))
	subArgs := args[1:]
	switch sub {
	case "set", "add":
		return a.cmdGuardrailSet(ctx, dbPath, subArgs)
	case "rm", "del", "delete", "unset":
		if len(subArgs) == 0 {
			return errors.New("usage: rakos guardrail rm <in_scope|out_of_scope|lockout_policy|rate_limit|rules|key>")
		}
		st, _, err := openEngine(dbPath)
		if err != nil {
			return err
		}
		defer st.Close()
		deleted, err := st.DeleteGuardrail(ctx, subArgs[0])
		if err != nil {
			return err
		}
		if !deleted {
			fmt.Fprintf(a.Out, "Guardrail %q was not set.\n", subArgs[0])
			return nil
		}
		fmt.Fprintf(a.Out, "Removed guardrail %q.\n", subArgs[0])
		return nil
	case "clear", "reset":
		st, _, err := openEngine(dbPath)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.ClearGuardrails(ctx); err != nil {
			return err
		}
		fmt.Fprintln(a.Out, "Cleared all engagement guardrails.")
		return nil
	default:
		return fmt.Errorf("unknown guardrail subcommand %q (available: list, set, rm, clear)", sub)
	}
}

func (a *App) cmdGuardrailList(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("guardrail list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output guardrails in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	rows, err := st.ListGuardrails(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(a.Out, rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(a.Out, "No engagement guardrails set yet.")
		fmt.Fprintln(a.Out, "Tip: rakos guardrail set --out-of-scope \"10.10.99.0/24\" --lockout \"Max 3 failed logins / no brute-force\"")
		return nil
	}

	fmt.Fprintln(a.Out, "=== Pinned Engagement Guardrails (Scope & RoE) ===")
	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tVALUE\tUPDATED_AT")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Key, r.Value, r.UpdatedAt)
	}
	return tw.Flush()
}

func (a *App) cmdGuardrailSet(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("guardrail set", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	inScope := fs.String("in-scope", "", "in-scope CIDRs, IPs, or domains (e.g. '10.10.10.0/24, *.corp.local')")
	outOfScope := fs.String("out-of-scope", "", "out-of-scope CIDRs, IPs, or domains automatically excluded from gaps")
	lockout := fs.String("lockout", "", "AD/account lockout policy (e.g. 'Max 3 failed logins/30m — NO password spraying')")
	rateLimit := fs.String("rate-limit", "", "rate limit or scanning constraint (e.g. 'Max 20 req/s, no DoS')")
	rules := fs.String("rules", "", "general Rules of Engagement note pinned to MCP & resume")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	updates := make(map[string]string)
	if strings.TrimSpace(*inScope) != "" {
		updates["in_scope"] = *inScope
	}
	if strings.TrimSpace(*outOfScope) != "" {
		updates["out_of_scope"] = *outOfScope
	}
	if strings.TrimSpace(*lockout) != "" {
		updates["lockout_policy"] = *lockout
	}
	if strings.TrimSpace(*rateLimit) != "" {
		updates["rate_limit"] = *rateLimit
	}
	if strings.TrimSpace(*rules) != "" {
		updates["rules"] = *rules
	}
	if fs.NArg() >= 2 {
		updates[fs.Arg(0)] = strings.Join(fs.Args()[1:], " ")
	}

	if len(updates) == 0 {
		return errors.New("usage: rakos guardrail set [--in-scope \"...\"] [--out-of-scope \"...\"] [--lockout \"...\"] [--rate-limit \"...\"] [--rules \"...\"] | <key> <value>")
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	for k, v := range updates {
		if err := st.SetGuardrail(ctx, k, v); err != nil {
			return err
		}
		fmt.Fprintf(a.Out, "Pinned guardrail [%s] = %s\n", k, strings.TrimSpace(v))
	}
	return nil
}

// cmdIntent διαχειρίζεται τις ενεργές υποθέσεις του αναλυτή (`rakos intent <list|add|done|block|drop>`).
func (a *App) cmdIntent(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 || args[0] == "list" || args[0] == "ls" || strings.HasPrefix(args[0], "-") {
		listArgs := args
		if len(args) > 0 && (args[0] == "list" || args[0] == "ls") {
			listArgs = args[1:]
		}
		return a.cmdIntentList(ctx, dbPath, listArgs)
	}

	sub := strings.ToLower(strings.TrimSpace(args[0]))
	subArgs := args[1:]
	switch sub {
	case "add", "new":
		return a.cmdIntentAdd(ctx, dbPath, subArgs)
	case "done", "prove", "proven":
		return a.cmdIntentResolve(ctx, dbPath, "PROVEN", subArgs)
	case "block", "blocked":
		return a.cmdIntentResolve(ctx, dbPath, "BLOCKED", subArgs)
	case "drop", "rm", "cancel":
		return a.cmdIntentResolve(ctx, dbPath, "DROPPED", subArgs)
	case "reopen", "active":
		return a.cmdIntentResolve(ctx, dbPath, "ACTIVE", subArgs)
	default:
		return fmt.Errorf("unknown intent subcommand %q (available: list, add, done, block, drop)", sub)
	}
}

func (a *App) cmdIntentList(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("intent list", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	showAll := fs.Bool("all", false, "include PROVEN and DROPPED intents")
	asJSON := fs.Bool("json", false, "output intents in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	rows, err := st.ListIntents(ctx, *showAll)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(a.Out, rows)
	}
	if len(rows) == 0 {
		if *showAll {
			fmt.Fprintln(a.Out, "No analyst intents recorded.")
		} else {
			fmt.Fprintln(a.Out, "No active or blocked intents (add one with: rakos intent add \"Test LFI on /view?file=\" --target 10.10.10.5).")
		}
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INTENT_ID\tSTATUS\tPRIORITY\tTARGET\tHYPOTHESIS\tNOTE")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Status, strings.ToUpper(r.Priority), r.TargetLabel, r.Hypothesis, dashIfEmpty(r.ResolutionNote))
	}
	return tw.Flush()
}

func (a *App) cmdIntentAdd(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("intent add", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	target := fs.String("target", "", "target IP, VHost, or node ID (defaults to $TARGET if set)")
	hostAlias := fs.String("host", "", "alias for --target")
	priority := fs.String("priority", "normal", "priority (high, normal, low)")
	titleFlag := fs.String("title", "", "hypothesis text (if not given positionally)")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	hyp := strings.TrimSpace(*titleFlag)
	if hyp == "" && fs.NArg() > 0 {
		hyp = strings.TrimSpace(strings.Join(fs.Args(), " "))
	}
	if hyp == "" {
		return errors.New("usage: rakos intent add \"<hypothesis>\" [--target <ip_or_vhost>] [--priority high|normal|low]")
	}

	rawTarget := strings.TrimSpace(*target)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(*hostAlias)
	}
	effTarget := TargetOrEnv(rawTarget)

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	nodeID := ""
	if effTarget != "" {
		if rKey, rErr := eng.ResolveTargetKey(ctx, effTarget); rErr == nil {
			if n, nErr := st.GetNodeByCanonicalKey(ctx, rKey); nErr == nil && n != nil {
				nodeID = n.ID
			}
		}
	}

	it, err := st.AddIntent(ctx, nodeID, effTarget, hyp, *priority)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded intent %s [%s / %s] on %s: %s\n",
		it.ID, it.Status, strings.ToUpper(it.Priority), it.TargetLabel, it.Hypothesis)
	return nil
}

func (a *App) cmdIntentResolve(ctx context.Context, dbPath string, newStatus string, args []string) error {
	fs := flag.NewFlagSet("intent update", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	note := fs.String("m", "", "resolution or blocker note")
	promote := fs.Bool("promote", false, "when marking PROVEN, also promote into a VERIFIED finding on the target")
	category := fs.String("category", "VULN", "finding category when --promote is used (VULN, PRIVESC, AD_ABUSE, MISCONFIG)")
	severity := fs.String("severity", "high", "finding severity when --promote is used (info, low, medium, high, critical)")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: rakos intent %s <intent_id> [-m \"note\"] [--promote]", strings.ToLower(newStatus))
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	it, err := st.UpdateIntentStatus(ctx, fs.Arg(0), newStatus, *note)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Updated intent %s -> %s (%s)\n", it.ID, it.Status, it.Hypothesis)

	if *promote && newStatus == "PROVEN" {
		effTarget := it.TargetRef
		if effTarget == "" && it.TargetLabel != "(engagement)" {
			effTarget = it.TargetLabel
		}
		effTarget = TargetOrEnv(effTarget)
		if effTarget == "" {
			return errors.New("cannot --promote intent without a target node/IP (use 'rakos add finding --host <IP> --title ...')")
		}
		fID, tKey, fErr := eng.AddFinding(ctx, engine.FindingSpec{
			TargetRef: effTarget,
			Title:     it.Hypothesis,
			Category:  *category,
			Severity:  *severity,
			Details:   strings.TrimSpace(fmt.Sprintf("Promoted from proven intent %s. %s", it.ID, it.ResolutionNote)),
		})
		if fErr != nil {
			return fErr
		}
		fmt.Fprintf(a.Out, "Promoted intent %s -> FINDING %s [%s / %s / VERIFIED] on %s\n",
			it.ID, fID, strings.ToUpper(*category), strings.ToUpper(*severity), tKey)
	}
	return nil
}

// cmdTriage ενοποιεί τις εντολές analyst triage (`rakos triage <verify|fp|oos|progress> <id>`).
func (a *App) cmdTriage(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: rakos triage <verify|fp|oos|progress> <finding_id_or_edge_id> [-m \"note\"]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch action {
	case "verify", "verified":
		return a.cmdSetStatus(ctx, dbPath, model.StatusVerified, rest)
	case "fp", "false-positive", "false_positive":
		return a.cmdSetStatus(ctx, dbPath, model.StatusFalsePositive, rest)
	case "oos", "out-of-scope", "out_of_scope":
		return a.cmdSetStatus(ctx, dbPath, model.StatusOutOfScope, rest)
	case "progress", "in-progress", "in_progress":
		return a.cmdSetStatus(ctx, dbPath, model.StatusInProgress, rest)
	default:
		return fmt.Errorf("unknown triage status %q (available: verify, fp, oos, progress)", action)
	}
}

// cmdResume παράγει το 1-screen Context Handoff ("Πού είχα μείνει;") όταν ξανανοίγεις ένα engagement.
func (a *App) cmdResume(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output resume briefing in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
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
	guardrails, _ := st.GuardrailsMap(ctx)
	intents, _ := st.ListIntents(ctx, false)
	hosts, _ := st.ListHostSummaries(ctx)
	pivotRoutes, _ := st.ListPivots(ctx)
	pivotRoutes = engine.EnrichPivotRoutesWithHealth(pivotRoutes)

	downTunnels := 0
	for _, pr := range pivotRoutes {
		if pr.TunnelStatus == "DOWN" {
			downTunnels++
		}
	}

	pendingSugs := 0
	if sugs, sErr := loadSuggestionsQueue(dbPath); sErr == nil {
		for _, sg := range sugs {
			if sg.Status == SuggestionPending {
				pendingSugs++
			}
		}
	}

	wsDir := filepath.Dir(dbPath)
	recentCmds := readRecentCommandEvents(filepath.Join(wsDir, "recon", "commands.jsonl"), 3)
	allEv, _ := st.ListAllEvidence(ctx)
	var recentEv []store.EvidenceRow
	if len(allEv) > 0 {
		start := len(allEv) - 3
		if start < 0 {
			start = 0
		}
		for i := len(allEv) - 1; i >= start; i-- {
			recentEv = append(recentEv, allEv[i])
		}
	}

	pivotOpps, _ := st.ListPivotOpportunities(ctx)
	if len(pivotOpps) > 3 {
		pivotOpps = pivotOpps[:3]
	}
	gaps, _ := st.ListCoverageGaps(ctx)
	totalGaps := len(gaps)
	if len(gaps) > 5 {
		gaps = gaps[:5]
	}

	brief := ResumeBriefing{
		DBPath:               filepath.ToSlash(dbPath),
		ActiveTarget:         strings.TrimSpace(os.Getenv("TARGET")),
		Stats:                stats,
		Guardrails:           guardrails,
		ActiveIntents:        intents,
		PendingSuggestions:   pendingSugs,
		Hosts:                hosts,
		PivotRoutes:          pivotRoutes,
		DownTunnels:          downTunnels,
		RecentCommands:       recentCmds,
		RecentEvidence:       recentEv,
		TopPivotOpps:         pivotOpps,
		TopCoverageGaps:      gaps,
		TotalCoverageGapsCnt: totalGaps,
	}

	if *asJSON {
		return writeJSON(a.Out, brief)
	}

	targetHdr := brief.DBPath
	if brief.ActiveTarget != "" {
		targetHdr = fmt.Sprintf("%s (%s)", brief.ActiveTarget, brief.DBPath)
	}
	fmt.Fprintf(a.Out, "=== Rakos Session Resume — %s ===\n", targetHdr)
	fmt.Fprintf(a.Out, "Graph Snapshot : %d nodes | %d edges | %d evidence files | %d hosts\n",
		stats.TotalNodes, stats.TotalEdges, stats.TotalEvidence, len(hosts))

	// 1. Guardrails (RoE & Scope)
	if len(guardrails) > 0 {
		fmt.Fprintln(a.Out, "\n[1] Pinned Guardrails (Scope & RoE):")
		for _, k := range []string{"out_of_scope", "lockout_policy", "rate_limit", "in_scope", "rules"} {
			if v, ok := guardrails[k]; ok {
				fmt.Fprintf(a.Out, "  ! %-15s : %s\n", k, v)
			}
		}
		for k, v := range guardrails {
			switch k {
			case "out_of_scope", "lockout_policy", "rate_limit", "in_scope", "rules":
			default:
				fmt.Fprintf(a.Out, "  ! %-15s : %s\n", k, v)
			}
		}
	}

	// 2. Footholds & Compromised Hosts
	if len(hosts) > 0 {
		fmt.Fprintln(a.Out, "\n[2] Hosts & Footholds:")
		for _, h := range hosts {
			vh := ""
			if h.VHosts != "" {
				vh = fmt.Sprintf(" (%s)", h.VHosts)
			}
			fmt.Fprintf(a.Out, "  - %-16s [%-12s] open_svcs=%d%s\n", h.IPOrName, h.AccessLevel, h.OpenServices, vh)
		}
	}

	// 3. Pivot Routes & Live Tunnel Health
	if len(pivotRoutes) > 0 {
		fmt.Fprintln(a.Out, "\n[3] Pivot Topology & Live Tunnel Health:")
		for _, pr := range pivotRoutes {
			badge := "[" + pr.TunnelStatus + "]"
			fmt.Fprintf(a.Out, "  - %-11s %-18s via %-15s (%s)\n",
				badge, pr.CIDR, dashIfEmpty(pr.ViaHost), pr.TunnelDetail)
		}
		if downTunnels > 0 {
			fmt.Fprintf(a.Out, "  -> Warning: %d configured tunnel(s) are currently DOWN. Re-establish Ligolo/Chisel or run 'rakos pivot clear-tunnel'.\n", downTunnels)
		}
	}

	// 4. Active Intents & Pending Suggestions
	fmt.Fprintln(a.Out, "\n[4] Active Hypotheses (Intents) & Review Queue:")
	if len(intents) == 0 {
		fmt.Fprintln(a.Out, "  - (No active intents — add one with: rakos intent add \"<hypothesis>\")")
	} else {
		for _, it := range intents {
			fmt.Fprintf(a.Out, "  - [%s/%s] %s (%s): %s\n",
				it.ID, it.Status, strings.ToUpper(it.Priority), it.TargetLabel, it.Hypothesis)
		}
	}
	if pendingSugs > 0 {
		fmt.Fprintf(a.Out, "  * %d pending loot/flag item(s) waiting in review queue -> run 'rakos suggest'\n", pendingSugs)
	}

	// 5. Recent Activity
	if len(recentCmds) > 0 || len(recentEv) > 0 {
		fmt.Fprintln(a.Out, "\n[5] Where You Left Off (Recent Activity):")
		if len(recentCmds) > 0 {
			for _, cmd := range recentCmds {
				fmt.Fprintf(a.Out, "  - [%s] %s (exit=%d, +%d nodes)\n",
					cmd.Timestamp, strings.Join(cmd.Argv, " "), cmd.ExitCode, cmd.NodesTouched)
			}
		} else {
			for _, ev := range recentEv {
				src := ev.RawFilePath
				if src == "" {
					src = ev.Notes
				}
				fmt.Fprintf(a.Out, "  - [%s] %s: %s\n", ev.IngestedAt, ev.SourceTool, dashIfEmpty(src))
			}
		}
	}

	// 6. Top Next High-Signal Actions (In-Scope)
	if len(pivotOpps) > 0 || len(gaps) > 0 {
		fmt.Fprintln(a.Out, "\n[6] Recommended Next Actions (In-Scope):")
		for _, po := range pivotOpps {
			fmt.Fprintf(a.Out, "  * [PIVOT CRED] %s valid on %s (%s) while access_level=NONE\n",
				po.CredLabel, po.HostLabel, po.OpenService)
		}
		for _, g := range gaps {
			fmt.Fprintf(a.Out, "  - [UNTESTED %-8s] %s (%s)\n", g.NodeType, g.Label, g.NodeID)
		}
		if totalGaps > len(gaps) {
			fmt.Fprintf(a.Out, "  ... (+%d more untested nodes; run 'rakos gaps' for full list)\n", totalGaps-len(gaps))
		}
	}

	return nil
}

// cmdDashboard εκτελείται αυτόματα όταν ο χρήστης πληκτρολογεί σκέτο `rakos` μέσα σε ενεργό target workspace:
// συνδυάζει live κατάσταση daemon/UI, συνοπτική αναφορά resume, εκκρεμή suggestions και ενεργά warnings του doctor.
func (a *App) cmdDashboard(ctx context.Context, dbPath string) error {
	_, _, _ = ScanAndEnqueueWorkspaceSuggestions(dbPath)

	daemonSt, daemonAlive := ReadWatchDaemonState(dbPath)
	watcherBadge := "STOPPED"
	uiAddr := "127.0.0.1:8484"
	if daemonAlive && daemonSt != nil {
		watcherBadge = fmt.Sprintf("RUNNING (PID %d)", daemonSt.PID)
		if daemonSt.UIAddr != "" {
			uiAddr = daemonSt.UIAddr
		}
	}
	uiBadge := "OFFLINE"
	if probeUIHealth(uiAddr) {
		uiBadge = fmt.Sprintf("ONLINE (http://%s)", uiAddr)
	}

	fmt.Fprintf(a.Out, "Live Workspace : Watcher %s | Graph UI %s\n", watcherBadge, uiBadge)
	if !daemonAlive {
		fmt.Fprintln(a.Out, "                 -> Tip: run 'rakos up' to start background watcher + Graph UI in 1s")
	}
	fmt.Fprintln(a.Out)

	if err := a.cmdResume(ctx, dbPath, nil); err != nil {
		return err
	}

	if docRep, dErr := buildDoctorReport(ctx, dbPath); dErr == nil {
		var warns []CheckResult
		for _, ch := range docRep.Checks {
			// Αποφεύγουμε διπλή εκτύπωση για graph_state=0 αν μόλις έγινε init, ή για pivot_tunnels που ήδη φαίνονται στο resume.
			if ch.Status == "WARN" && ch.Name != "pivot_tunnels" {
				warns = append(warns, ch)
			}
		}
		if len(warns) > 0 {
			fmt.Fprintln(a.Out, "\n[!] Doctor Warnings:")
			for _, w := range warns {
				fmt.Fprintf(a.Out, "  ! %-24s %s\n", w.Name+":", w.Summary)
			}
		}
	}

	fmt.Fprintln(a.Out, "\nQuick Commands : rk <cmd> | rakos up / down | rakos accept | rakos ui --open | rakos help")
	return nil
}

func readRecentCommandEvents(jsonlPath string, maxItems int) []CommandEvent {
	f, err := os.Open(jsonlPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var all []CommandEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev CommandEvent
		if json.Unmarshal([]byte(line), &ev) == nil {
			all = append(all, ev)
		}
	}
	if len(all) == 0 {
		return nil
	}
	var recent []CommandEvent
	for i := len(all) - 1; i >= 0 && len(recent) < maxItems; i-- {
		recent = append(recent, all[i])
	}
	return recent
}
