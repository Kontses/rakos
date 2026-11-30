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

	"github.com/Kontses/rakos/internal/ui"
)

func (a *App) cmdUI(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	host := fs.String("host", "127.0.0.1", "bind address (defaults to 127.0.0.1 for OpSec safety)")
	port := fs.Int("port", 8484, "listen port for the local Graph UI")
	openBrowser := fs.Bool("open", false, "automatically open the default browser")
	includeRawSecrets := fs.Bool("include-raw-secrets", false, "expose plaintext secret values in the side panel instead of [REDACTED]")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	// Ensure the database exists and is initialized before starting the UI server.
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

	fmt.Fprintf(a.Out, "Rakos Graph UI listening on %s (database: %s)\n", url, dbPath)
	fmt.Fprintln(a.Out, "  Query-First mode (Topology, Blast Radius, Attack Path & Side Panel). Press Ctrl+C to exit.")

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
