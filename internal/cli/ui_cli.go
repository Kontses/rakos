package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Kontses/SecMind/internal/ui"
)

func (a *App) cmdUI(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	host := fs.String("host", "127.0.0.1", "διεύθυνση ακρόασης (127.0.0.1 εξ ορισμού για ασφάλεια OpSec)")
	port := fs.Int("port", 8484, "θύρα ακρόασης του τοπικού Graph UI")
	openBrowser := fs.Bool("open", false, "αυτόματο άνοιγμα του προεπιλεγμένου browser")
	includeRawSecrets := fs.Bool("include-raw-secrets", false, "εμφάνιση καθαρών τιμών secrets στο Side-Panel αντί [REDACTED]")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	// Βεβαιωνόμαστε ότι η βάση υπάρχει/έχει αρχικοποιηθεί πριν σηκωθεί το UI.
	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	_ = st.Close()

	addr := fmt.Sprintf("%s:%d", *host, *port)
	url := fmt.Sprintf("http://%s", addr)

	srv := ui.NewServer(ui.Config{
		Addr:              addr,
		DBPath:            dbPath,
		IncludeRawSecrets: *includeRawSecrets,
	})

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(a.Out, "SecMind Graph UI ενεργό στο %s (βάση: %s)\n", url, dbPath)
	fmt.Fprintln(a.Out, "  Λειτουργία Query-First (Τοπολογία, Blast Radius, Attack Path & Side-Panel). Πάτησε Ctrl+C για έξοδο.")

	if *openBrowser {
		go func() {
			time.Sleep(250 * time.Millisecond)
			launchBrowser(url)
		}()
	}

	return srv.ListenAndServe(sigCtx)
}

func launchBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
