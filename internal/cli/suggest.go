package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Kontses/rakos/internal/suggest"
)

// Type aliases ώστε όλοι οι υπάρχοντες callers και τα tests του πακέτου cli να παραμένουν 100% συμβατά.
type SuggestionStatus = suggest.Status

const (
	SuggestionPending  SuggestionStatus = suggest.StatusPending
	SuggestionAccepted SuggestionStatus = suggest.StatusAccepted
	SuggestionRejected SuggestionStatus = suggest.StatusRejected
)

type LootSuggestion = suggest.Item

func loadSuggestionsQueue(dbPath string) ([]LootSuggestion, error) {
	return suggest.LoadQueue(dbPath)
}

// ScanAndEnqueueWorkspaceSuggestions σκανάρει τα loot/, evidence/ και recon/ transcripts
// για high-confidence flags, SSH keys, .kdbx/.pfx/.ccache και config secrets χωρίς να κάνει auto-commit.
func ScanAndEnqueueWorkspaceSuggestions(dbPath string, extraPaths ...string) (int, []LootSuggestion, error) {
	return suggest.ScanAndEnqueue(dbPath, suggest.ScanOptions{
		DefaultTarget: TargetOrEnv(""),
	}, extraPaths...)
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
			// Αφαίρεση RawValue από το JSON output του suggest για OpSec.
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
	fmt.Fprintln(a.Out, "\nReview actions: 'rakos accept' (interactive [y/n/a/q]), 'rakos accept <id | --all>', or 'rakos reject <id | --all>'")
	return nil
}

func (a *App) cmdAcceptSuggestion(ctx context.Context, dbPath string, args []string) error {
	fsFlags := flag.NewFlagSet("accept", flag.ContinueOnError)
	fsFlags.SetOutput(a.Err)
	acceptAll := fsFlags.Bool("all", false, "accept all PENDING suggestions without prompting")
	interactiveFlag := fsFlags.Bool("interactive", false, "interactively review PENDING suggestions one by one")
	interactiveShort := fsFlags.Bool("i", false, "shorthand for --interactive")
	targetOverride := fsFlags.String("target", "", "override target IP/VHost when committing to graph")
	if err := fsFlags.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	// Αν δεν δόθηκε ούτε ID ούτε --all (ή ζητήθηκε ρητά -i/--interactive), τρέχουμε interactive review [y/n/s/a/q].
	if (!*acceptAll && fsFlags.NArg() == 0) || *interactiveFlag || *interactiveShort {
		return a.runInteractiveAccept(ctx, dbPath, strings.TrimSpace(*targetOverride))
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

		if err := suggest.CommitAccepted(ctx, eng, *s, effTarget); err != nil {
			return fmt.Errorf("commit suggestion %s: %w", s.ID, err)
		}
		s.Status = SuggestionAccepted
		acceptedCnt++
		fmt.Fprintf(a.Out, "Accepted %s [%s] -> committed to engagement.db\n", s.ID, s.Kind)
	}

	if acceptedCnt == 0 {
		return fmt.Errorf("no PENDING suggestion matched %q", strOrAll(wantID, *acceptAll))
	}
	return suggest.SaveQueue(dbPath, list)
}

// runInteractiveAccept επιτρέπει γρήγορο triage των PENDING suggestions ένα-ένα ([y]es / [n]o / [s]kip / [a]ll / [q]uit)
// χωρίς να χρειάζεται ο χρήστης να κάνει copy-paste IDs από το `rakos suggest`.
func (a *App) runInteractiveAccept(ctx context.Context, dbPath string, targetOverride string) error {
	_, list, err := ScanAndEnqueueWorkspaceSuggestions(dbPath)
	if err != nil {
		return err
	}

	// Ταξινόμηση των δεικτών των PENDING στοιχείων με βάση το ID ώστε η σειρά να ταυτίζεται με το `rakos suggest`.
	var pendingIdx []int
	for i, s := range list {
		if s.Status == SuggestionPending {
			pendingIdx = append(pendingIdx, i)
		}
	}
	sort.Slice(pendingIdx, func(i, j int) bool {
		return list[pendingIdx[i]].ID < list[pendingIdx[j]].ID
	})

	if len(pendingIdx) == 0 {
		fmt.Fprintln(a.Out, "No pending loot/flag suggestions in queue.")
		return nil
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	inReader := a.In
	if inReader == nil {
		inReader = os.Stdin
	}
	reader := bufio.NewReader(inReader)

	acceptRest := false
	acceptedCnt := 0
	rejectedCnt := 0
	skippedCnt := 0
	dirty := false

	for pos, idx := range pendingIdx {
		s := &list[idx]
		effTarget := targetOverride
		if effTarget == "" {
			effTarget = s.TargetHint
		}
		if effTarget == "" {
			effTarget = TargetOrEnv("")
		}

		if !acceptRest {
			fmt.Fprintf(a.Out, "\n[%d/%d] %s [%s] (target: %s)\n",
				pos+1, len(pendingIdx), s.ID, s.Kind, dashIfEmpty(effTarget))
			fmt.Fprintf(a.Out, "      Preview : %s\n", s.Preview)
			fmt.Fprintf(a.Out, "      Source  : %s\n", s.SourceFile)
			fmt.Fprint(a.Out, "Action? [y]es / [n]o (reject) / [s]kip / [a]ll / [q]uit: ")

			line, rErr := reader.ReadString('\n')
			if line == "" && errors.Is(rErr, io.EOF) {
				fmt.Fprintln(a.Out)
				break
			}
			choice := strings.ToLower(strings.TrimSpace(line))
			switch choice {
			case "y", "yes":
				// Προχωράμε σε commit παρακάτω.
			case "a", "all":
				acceptRest = true
			case "n", "no", "r", "reject":
				s.Status = SuggestionRejected
				rejectedCnt++
				dirty = true
				fmt.Fprintf(a.Out, "  [-] Rejected %s\n", s.ID)
				continue
			case "q", "quit":
				fmt.Fprintln(a.Out, "Stopped interactive review.")
				goto finish
			case "", "s", "skip":
				skippedCnt++
				fmt.Fprintf(a.Out, "  [=] Skipped %s (kept PENDING)\n", s.ID)
				continue
			default:
				skippedCnt++
				fmt.Fprintf(a.Out, "  [=] Unrecognized choice %q — skipped %s\n", choice, s.ID)
				continue
			}
		}

		// Αν απαιτείται target και λείπει, ζητάμε target διαδραστικά (εκτός αν είμαστε σε batch 'all').
		if effTarget == "" && suggestionRequiresTarget(s.Kind) {
			if !acceptRest {
				fmt.Fprintf(a.Out, "  Target IP/VHost for %s (or Enter to skip): ", s.ID)
				tLine, _ := reader.ReadString('\n')
				effTarget = strings.TrimSpace(tLine)
			}
			if effTarget == "" {
				skippedCnt++
				fmt.Fprintf(a.Err, "  [!] Skipped %s: target is required (pass --target <ip> or set $TARGET)\n", s.ID)
				continue
			}
		}

		if cErr := suggest.CommitAccepted(ctx, eng, *s, effTarget); cErr != nil {
			skippedCnt++
			fmt.Fprintf(a.Err, "  [!] Failed to commit %s: %v\n", s.ID, cErr)
			continue
		}
		s.Status = SuggestionAccepted
		acceptedCnt++
		dirty = true
		fmt.Fprintf(a.Out, "  [+] Accepted %s [%s] -> committed to engagement.db\n", s.ID, s.Kind)
	}

finish:
	if dirty {
		if err := suggest.SaveQueue(dbPath, list); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.Out, "\nReview summary: %d accepted, %d rejected, %d skipped.\n", acceptedCnt, rejectedCnt, skippedCnt)
	return nil
}

func suggestionRequiresTarget(kind string) bool {
	switch kind {
	case "artifact", "access", "flag", "finding":
		return true
	default:
		return false
	}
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

	list, err := suggest.LoadQueue(dbPath)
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
	return suggest.SaveQueue(dbPath, list)
}

// cmdHarvest πραγματοποιεί opt-in ANSI-clean εξαγωγή ευρημάτων υψηλής βεβαιότητας (whoami /priv, NTLM hashes,
// Mimikatz, flags, SSH keys, shells) από raw reverse shell transcripts ή tmux logs (~/Logs/tmux/).
func (a *App) cmdHarvest(ctx context.Context, dbPath string, args []string) error {
	fsFlags := flag.NewFlagSet("harvest", flag.ContinueOnError)
	fsFlags.SetOutput(a.Err)
	tmuxAuto := fsFlags.Bool("tmux", false, "scan recent logs in ~/Logs/tmux/ (modified within --since window)")
	sinceDur := fsFlags.Duration("since", 12*time.Hour, "time window when scanning --tmux logs")
	targetOverride := fsFlags.String("target", "", "default target IP/VHost hint for harvested items")
	interactive := fsFlags.Bool("interactive", false, "immediately open interactive 'rakos accept' after harvesting")
	interactiveShort := fsFlags.Bool("i", false, "shorthand for --interactive")
	if err := fsFlags.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	var paths []string
	for _, p := range fsFlags.Args() {
		paths = append(paths, expandHomePath(p))
	}

	if *tmuxAuto {
		tmuxDir := expandHomePath("~/Logs/tmux")
		cutoff := time.Now().Add(-*sinceDur)
		if info, err := os.Stat(tmuxDir); err == nil && info.IsDir() {
			_ = filepath.WalkDir(tmuxDir, func(p string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil || d.IsDir() {
					return nil
				}
				if fi, iErr := d.Info(); iErr == nil && fi.ModTime().After(cutoff) {
					paths = append(paths, p)
				}
				return nil
			})
		} else {
			return fmt.Errorf("tmux log directory %s not found", tmuxDir)
		}
	}

	if len(paths) == 0 {
		return errors.New("usage: rakos harvest <logfile_or_dir...> | --tmux [--since 12h] [--target <ip>] [-i]")
	}

	effTarget := strings.TrimSpace(*targetOverride)
	if effTarget == "" {
		effTarget = TargetOrEnv("")
	}

	added, list, err := suggest.ScanAndEnqueue(dbPath, suggest.ScanOptions{
		HarvestShellLogs: true,
		DefaultTarget:    effTarget,
	}, paths...)
	if err != nil {
		return err
	}

	pendingTotal := 0
	for _, it := range list {
		if it.Status == SuggestionPending {
			pendingTotal++
		}
	}

	fmt.Fprintf(a.Out, "Harvested %d path(s) (ANSI/spinner stripped) -> %d new suggestion(s) queued (%d total pending).\n",
		len(paths), added, pendingTotal)
	if (*interactive || *interactiveShort) && pendingTotal > 0 {
		return a.runInteractiveAccept(ctx, dbPath, effTarget)
	}
	if pendingTotal > 0 {
		fmt.Fprintln(a.Out, "Run 'rakos accept' to review interactively or open the Graph UI.")
	}
	return nil
}

func strOrAll(id string, all bool) string {
	if all {
		return "--all"
	}
	return id
}
