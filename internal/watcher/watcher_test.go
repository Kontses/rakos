package watcher_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/ingest"
	"github.com/Kontses/SecMind/internal/store"
	"github.com/Kontses/SecMind/internal/watcher"
)

func TestWatcherHandlesPartialWritesAndDynamicSubdirs(t *testing.T) {
	tmpRoot := t.TempDir()
	dbFile := filepath.Join(tmpRoot, "engagement.db")

	st, err := store.Open(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	eng := engine.New(st)
	router := ingest.NewRouter(eng)

	var mu sync.Mutex
	var ingestedFiles []string
	var watchErrors []error

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w := watcher.New(router, watcher.Config{
		RootDir:      tmpRoot,
		SettleWindow: 120 * time.Millisecond,
		TickInterval: 40 * time.Millisecond,
		OnIngested: func(rep ingest.FileReport) {
			mu.Lock()
			ingestedFiles = append(ingestedFiles, string(rep.Format))
			mu.Unlock()
		},
		OnError: func(_ string, err error) {
			mu.Lock()
			watchErrors = append(watchErrors, err)
			mu.Unlock()
		},
	})

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- w.Run(ctx)
	}()

	// Μικρή αναμονή για να εγγραφεί το αρχικό fsnotify watch.
	time.Sleep(80 * time.Millisecond)

	// 1. Δυναμική δημιουργία νέου υποφακέλου scans/ την ώρα που τρέχει ο watcher.
	scansDir := filepath.Join(tmpRoot, "scans")
	if err := os.MkdirAll(scansDir, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)

	// 2. Εγγραφή ΗΜΙΤΕΛΟΥΣ Nmap XML (χωρίς </nmaprun>) -> δεν πρέπει να σκάσει ούτε να γίνει ingest!
	nmapFile := filepath.Join(scansDir, "live_scan.xml")
	fullNmap, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "nmap.xml"))
	if err != nil {
		t.Fatal(err)
	}
	half := len(fullNmap) / 2
	if err := os.WriteFile(nmapFile, fullNmap[:half], 0o644); err != nil {
		t.Fatal(err)
	}

	// Περιμένουμε πάνω από το SettleWindow ενώ το αρχείο είναι ακόμα μισό.
	time.Sleep(220 * time.Millisecond)
	mu.Lock()
	if len(watchErrors) > 0 {
		t.Fatalf("ο watcher δεν έπρεπε να πετάξει σφάλμα σε μισογραμμένο αρχείο: %v", watchErrors)
	}
	if len(ingestedFiles) != 0 {
		t.Fatalf("το μισογραμμένο XML δεν έπρεπε να έχει εισαχθεί ακόμα: %v", ingestedFiles)
	}
	mu.Unlock()

	// 3. Ολοκλήρωση της εγγραφής του αρχείου XML.
	f, err := os.OpenFile(nmapFile, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(fullNmap[half:]); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	// Αναμονή έως 1.5s για την ολοκλήρωση του debounce & ingestion.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := len(ingestedFiles)
		mu.Unlock()
		if count >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	cancel()
	<-doneCh

	mu.Lock()
	defer mu.Unlock()
	if len(watchErrors) > 0 {
		t.Fatalf("μη αναμενόμενα σφάλματα watcher: %v", watchErrors)
	}
	if len(ingestedFiles) != 1 || ingestedFiles[0] != "nmap" {
		t.Fatalf("αναμενόταν αυτόματη εισαγωγή του ολοκληρωμένου nmap.xml, βρέθηκαν: %v", ingestedFiles)
	}

	stats, err := st.Stats(context.Background())
	if err != nil || stats.NodesByType["HOST"] != 1 {
		t.Fatalf("αναμενόταν 1 κόμβος HOST στη βάση μετά το watch: %+v (err=%v)", stats, err)
	}
}
