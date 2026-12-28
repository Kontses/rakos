package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// WatchDaemonState αποθηκεύει την κατάσταση του background watcher στο .rakos/watch.pid.
type WatchDaemonState struct {
	PID       int    `json:"pid"`
	WatchDir  string `json:"watch_dir"`
	DBPath    string `json:"db_path"`
	LogPath   string `json:"log_path"`
	UIAddr    string `json:"ui_addr,omitempty"`
	StartedAt string `json:"started_at"`
}

func rakosStateDir(dbPath string) string {
	wsDir := "."
	if strings.TrimSpace(dbPath) != "" {
		wsDir = filepath.Dir(dbPath)
	}
	return filepath.Join(wsDir, ".rakos")
}

func watchPIDFilePath(dbPath string) string {
	return filepath.Join(rakosStateDir(dbPath), "watch.pid")
}

func defaultWatchLogPath(dbPath string) string {
	return filepath.Join(rakosStateDir(dbPath), "watch.log")
}

// ReadWatchDaemonState διαβάζει το .rakos/watch.pid και επαληθεύει αν η διεργασία είναι ενεργή.
func ReadWatchDaemonState(dbPath string) (*WatchDaemonState, bool) {
	pidFile := watchPIDFilePath(dbPath)
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return nil, false
	}
	var st WatchDaemonState
	if err := json.Unmarshal(raw, &st); err != nil || st.PID <= 0 {
		return nil, false
	}
	return &st, isProcessAlive(st.PID)
}

func (a *App) startWatchDaemon(dbPath, watchDir string, settle time.Duration, withUI bool, uiPort int, autoAttach bool, customLog string) error {
	absDB, err := filepath.Abs(dbPath)
	if err != nil {
		absDB = filepath.Clean(dbPath)
	}
	absWatch, err := filepath.Abs(watchDir)
	if err != nil {
		absWatch = filepath.Clean(watchDir)
	}

	if existing, alive := ReadWatchDaemonState(absDB); alive {
		fmt.Fprintf(a.Out, "Rakos Watcher daemon is already running (PID %d, watching %s, log: %s)\n",
			existing.PID, existing.WatchDir, existing.LogPath)
		return nil
	}

	stateDir := rakosStateDir(absDB)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create .rakos state directory: %w", err)
	}

	logPath := customLog
	if strings.TrimSpace(logPath) == "" {
		logPath = defaultWatchLogPath(absDB)
	}
	absLog, err := filepath.Abs(logPath)
	if err != nil {
		absLog = filepath.Clean(logPath)
	}

	logFile, err := os.OpenFile(absLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open daemon log file %s: %w", absLog, err)
	}
	defer logFile.Close()

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate rakos executable: %w", err)
	}

	childArgs := []string{"--db", absDB, "watch", "--settle", settle.String()}
	if autoAttach {
		childArgs = append(childArgs, "--auto-attach")
	}
	uiAddr := ""
	if withUI {
		uiAddr = fmt.Sprintf("127.0.0.1:%d", uiPort)
		childArgs = append(childArgs, "--ui", "--ui-port", fmt.Sprintf("%d", uiPort))
	}
	childArgs = append(childArgs, absWatch)

	cmd := exec.Command(exePath, childArgs...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	configureDetachedProcess(cmd)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start background watcher: %w", err)
	}

	state := WatchDaemonState{
		PID:       cmd.Process.Pid,
		WatchDir:  filepath.ToSlash(absWatch),
		DBPath:    filepath.ToSlash(absDB),
		LogPath:   filepath.ToSlash(absLog),
		UIAddr:    uiAddr,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if stateBytes, mErr := json.MarshalIndent(state, "", "  "); mErr == nil {
		_ = os.WriteFile(watchPIDFilePath(absDB), stateBytes, 0o600)
	}
	_ = cmd.Process.Release()

	fmt.Fprintf(a.Out, "Started Rakos Watcher daemon [PID %d]\n  Watching : %s\n  Database : %s\n  Log file : %s\n",
		state.PID, state.WatchDir, state.DBPath, state.LogPath)
	if uiAddr != "" {
		fmt.Fprintf(a.Out, "  Graph UI : http://%s\n", uiAddr)
	}
	return nil
}

func (a *App) stopWatchDaemon(dbPath string) error {
	pidFile := watchPIDFilePath(dbPath)
	st, alive := ReadWatchDaemonState(dbPath)
	if st == nil {
		fmt.Fprintln(a.Out, "No Rakos Watcher daemon PID file found for this workspace.")
		return nil
	}
	if !alive {
		_ = os.Remove(pidFile)
		fmt.Fprintf(a.Out, "Cleaned up stale watcher PID file (PID %d was not running).\n", st.PID)
		return nil
	}
	if err := stopProcess(st.PID); err != nil {
		return fmt.Errorf("stop watcher daemon (PID %d): %w", st.PID, err)
	}
	_ = os.Remove(pidFile)
	fmt.Fprintf(a.Out, "Stopped Rakos Watcher daemon (PID %d).\n", st.PID)
	return nil
}

func (a *App) printWatchDaemonStatus(dbPath string, asJSON bool) error {
	st, alive := ReadWatchDaemonState(dbPath)
	if asJSON {
		return writeJSON(a.Out, map[string]any{
			"running": alive,
			"daemon":  st,
		})
	}
	if st == nil {
		fmt.Fprintln(a.Out, "Watcher Daemon : STOPPED (start with: rakos up)")
		return nil
	}
	statusStr := "STOPPED (stale PID file)"
	if alive {
		statusStr = fmt.Sprintf("RUNNING (PID %d, since %s)", st.PID, st.StartedAt)
	}
	fmt.Fprintf(a.Out, "Watcher Daemon : %s\n", statusStr)
	fmt.Fprintf(a.Out, "Watched Dir    : %s\n", st.WatchDir)
	if st.UIAddr != "" {
		fmt.Fprintf(a.Out, "Graph UI       : http://%s\n", st.UIAddr)
	}
	fmt.Fprintf(a.Out, "Log File       : %s\n", st.LogPath)
	if rawLog, err := os.ReadFile(filepath.FromSlash(st.LogPath)); err == nil && len(rawLog) > 0 {
		lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
		start := 0
		if len(lines) > 5 {
			start = len(lines) - 5
		}
		fmt.Fprintln(a.Out, "Recent Log:")
		for _, l := range lines[start:] {
			fmt.Fprintf(a.Out, "  %s\n", l)
		}
	}
	return nil
}

// cmdUp σηκώνει με μία εντολή (`rakos up`) τον background watcher και το Graph UI για το ενεργό workspace.
func (a *App) cmdUp(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	port := fs.Int("port", 8484, "listen port for the local Graph UI")
	uiPortAlias := fs.Int("ui-port", 0, "alias for --port")
	noUI := fs.Bool("no-ui", false, "start only the background watcher without the Graph UI")
	openBrowser := fs.Bool("open", false, "open the Graph UI in the default browser once ready")
	autoAttach := fs.Bool("auto-attach", false, "automatically attach files dropped into loot/ or exploits/")
	settle := fs.Duration("settle", 750*time.Millisecond, "file write settle/debounce window")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	effPort := *port
	if *uiPortAlias > 0 {
		effPort = *uiPortAlias
	}
	wantUI := !*noUI

	if strings.TrimSpace(dbPath) == "" {
		dbPath = "engagement.db"
	}
	absDB, err := filepath.Abs(dbPath)
	if err != nil {
		absDB = filepath.Clean(dbPath)
	}

	// Διασφάλιση ότι η βάση υπάρχει και είναι αρχικοποιημένη πριν ξεκινήσει ο daemon.
	st, _, err := openEngine(absDB)
	if err != nil {
		return err
	}
	_ = st.Close()

	watchDir := filepath.Dir(absDB)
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

	// Αν τρέχει ήδη watcher χωρίς UI ενώ το `rakos up` ζητάει UI, κάνουμε γρήγορο restart με ενεργό UI.
	if existing, alive := ReadWatchDaemonState(absDB); alive && existing != nil {
		if wantUI && strings.TrimSpace(existing.UIAddr) == "" {
			_ = a.stopWatchDaemon(absDB)
		} else {
			fmt.Fprintf(a.Out, "Rakos Live Workspace is already up [PID %d]\n  Watching : %s\n", existing.PID, existing.WatchDir)
			if existing.UIAddr != "" {
				fmt.Fprintf(a.Out, "  Graph UI : http://%s\n", existing.UIAddr)
				if *openBrowser {
					launchBrowser("http://" + existing.UIAddr)
				}
			}
			return nil
		}
	}

	if err := a.startWatchDaemon(absDB, watchDir, *settle, wantUI, effPort, *autoAttach, ""); err != nil {
		return err
	}

	if wantUI && *openBrowser {
		uiAddr := fmt.Sprintf("127.0.0.1:%d", effPort)
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if ctx.Err() != nil || probeUIHealth(uiAddr) {
				break
			}
			time.Sleep(80 * time.Millisecond)
		}
		launchBrowser("http://" + uiAddr)
	}
	return nil
}

// cmdDown τερματίζει καθαρά τον background watcher και το Graph UI του ενεργού workspace (`rakos down`).
func (a *App) cmdDown(dbPath string, args []string) error {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	return a.stopWatchDaemon(dbPath)
}
