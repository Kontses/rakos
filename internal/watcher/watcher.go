package watcher

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kontses/rakos/internal/ingest"
	"github.com/fsnotify/fsnotify"
)

// Config configures the passive directory Watcher.
type Config struct {
	RootDir      string
	SettleWindow time.Duration
	TickInterval time.Duration
	OnIngested   func(rep ingest.FileReport)
	OnIgnored    func(path string)
	OnError      func(path string, err error)
}

type pendingEntry struct {
	lastSize          int64
	lastModTime       time.Time
	stableSince       time.Time
	waitingMoreWrites bool
}

// Watcher recursively monitors an engagement directory and ingests files once they settle.
type Watcher struct {
	router *ingest.Router
	cfg    Config
}

// New creates a new Watcher backed by the ingestion Router.
func New(router *ingest.Router, cfg Config) *Watcher {
	if cfg.SettleWindow <= 0 {
		cfg.SettleWindow = 750 * time.Millisecond
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = cfg.SettleWindow / 3
		if cfg.TickInterval < 50*time.Millisecond {
			cfg.TickInterval = 50 * time.Millisecond
		}
		if cfg.TickInterval > 250*time.Millisecond {
			cfg.TickInterval = 250 * time.Millisecond
		}
	}
	return &Watcher{
		router: router,
		cfg:    cfg,
	}
}

// Run starts recursive monitoring (bootstrap scan + fsnotify loop + debounce queue)
// and shuts down cleanly when ctx is canceled (e.g. Ctrl+C).
func (w *Watcher) Run(ctx context.Context) error {
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer fsw.Close()

	if err := addWatchRecursive(fsw, w.cfg.RootDir); err != nil {
		return err
	}

	// 1. Bootstrap scan for files already present in the directory.
	initialReports, err := w.router.IngestPath(ctx, w.cfg.RootDir)
	if err != nil && w.cfg.OnError != nil {
		w.cfg.OnError(w.cfg.RootDir, err)
	}
	for _, rep := range initialReports {
		if !rep.Result.SkippedDuplicate && w.cfg.OnIngested != nil {
			w.cfg.OnIngested(rep)
		}
	}

	pending := make(map[string]*pendingEntry)
	ticker := time.NewTicker(w.cfg.TickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil

		case ev, ok := <-fsw.Events:
			if !ok {
				return nil
			}
			w.handleFSEvent(fsw, pending, ev)

		case wErr, ok := <-fsw.Errors:
			if !ok {
				return nil
			}
			if w.cfg.OnError != nil {
				w.cfg.OnError(w.cfg.RootDir, wErr)
			}

		case <-ticker.C:
			w.processSettledFiles(ctx, pending)
		}
	}
}

func (w *Watcher) handleFSEvent(fsw *fsnotify.Watcher, pending map[string]*pendingEntry, ev fsnotify.Event) {
	if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename) == 0 {
		return
	}

	cleanPath := filepath.Clean(ev.Name)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return
	}

	// If a new subdirectory was created, add it recursively to the watcher
	// and enqueue any files already written inside it.
	if info.IsDir() {
		if strings.HasPrefix(filepath.Base(cleanPath), ".") {
			return
		}
		_ = addWatchRecursive(fsw, cleanPath)
		_ = filepath.WalkDir(cleanPath, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() || ingest.ShouldSkipIngestionPath(p) {
				return nil
			}
			if st, sErr := d.Info(); sErr == nil {
				touchPending(pending, filepath.Clean(p), st.Size(), st.ModTime())
			}
			return nil
		})
		return
	}

	if ingest.ShouldSkipIngestionPath(cleanPath) {
		return
	}
	touchPending(pending, cleanPath, info.Size(), info.ModTime())
}

func touchPending(pending map[string]*pendingEntry, path string, size int64, modTime time.Time) {
	now := time.Now()
	ent, exists := pending[path]
	if !exists {
		pending[path] = &pendingEntry{
			lastSize:          size,
			lastModTime:       modTime,
			stableSince:       now,
			waitingMoreWrites: false,
		}
		return
	}
	if ent.lastSize != size || !ent.lastModTime.Equal(modTime) || ent.waitingMoreWrites {
		ent.lastSize = size
		ent.lastModTime = modTime
		ent.stableSince = now
		ent.waitingMoreWrites = false
	}
}

func (w *Watcher) processSettledFiles(ctx context.Context, pending map[string]*pendingEntry) {
	now := time.Now()
	for path, ent := range pending {
		info, err := os.Stat(path)
		if err != nil {
			delete(pending, path)
			continue
		}

		// Check whether file size or mtime changed since the last tick.
		if info.Size() != ent.lastSize || !info.ModTime().Equal(ent.lastModTime) {
			ent.lastSize = info.Size()
			ent.lastModTime = info.ModTime()
			ent.stableSince = now
			ent.waitingMoreWrites = false
			continue
		}

		if ent.waitingMoreWrites {
			continue
		}

		if now.Sub(ent.stableSince) < w.cfg.SettleWindow {
			continue
		}

		rep, err := w.router.IngestFile(ctx, path)
		if err != nil {
			if errors.Is(err, ingest.ErrFileIncomplete) {
				// File is still incomplete (e.g. nmap has not written </nmaprun> yet).
				// Wait for subsequent writes without wasting CPU or raising an error.
				ent.waitingMoreWrites = true
				continue
			}
			delete(pending, path)
			if errors.Is(err, ingest.ErrUnsupportedFile) {
				if w.cfg.OnIgnored != nil && !ingest.ShouldSkipIngestionPath(path) {
					w.cfg.OnIgnored(path)
				}
			} else if w.cfg.OnError != nil {
				w.cfg.OnError(path, err)
			}
			continue
		}

		delete(pending, path)
		if !rep.Result.SkippedDuplicate && w.cfg.OnIngested != nil {
			w.cfg.OnIngested(rep)
		}
	}
}

func addWatchRecursive(fsw *fsnotify.Watcher, root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if path != root && strings.HasPrefix(d.Name(), ".") {
			return filepath.SkipDir
		}
		return fsw.Add(path)
	})
}
