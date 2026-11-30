package ui

import (
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kontses/SecMind/internal/store"
)

//go:embed static/*
var embeddedStatic embed.FS

var safeFilenameRegex = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Config παραμετροποιεί τον προαιρετικό τοπικό Web UI Server του SecMind.
type Config struct {
	Addr              string // π.χ. "127.0.0.1:8484" (strictly localhost εξ ορισμού)
	DBPath            string
	IncludeRawSecrets bool
}

// Server εκθέτει το οπτικό Query-First Graph UI πάνω από τη βάση engagement.db.
type Server struct {
	cfg Config
}

// NewServer δημιουργεί νέο UI Server χωρίς να ξεκινά ακρόαση δικτύου μέχρι να κληθεί ρητά.
func NewServer(cfg Config) *Server {
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = "127.0.0.1:8484"
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		cfg.DBPath = "engagement.db"
	}
	return &Server{cfg: cfg}
}

// Handler επιστρέφει τον http.Handler (χρήσιμο και για fast unit testing με httptest).
func (s *Server) Handler() (http.Handler, error) {
	subFS, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/meta", s.handleMeta)
	mux.HandleFunc("/api/search", s.handleSearch)
	mux.HandleFunc("/api/graph/topology", s.handleTopology)
	mux.HandleFunc("/api/graph/blast-radius", s.handleBlastRadius)
	mux.HandleFunc("/api/graph/attack-path", s.handleAttackPath)
	mux.HandleFunc("/api/graph/host", s.handleHostFocus)
	mux.HandleFunc("/api/node", s.handleNodeDetail)
	mux.HandleFunc("/api/save-evidence", s.handleSaveEvidence)
	mux.Handle("/", http.FileServer(http.FS(subFS)))

	return mux, nil
}

// ListenAndServe εκκινεί τον τοπικό HTTP server και τερματίζει καθαρά μόλις ακυρωθεί το context (Ctrl+C).
func (s *Server) ListenAndServe(ctx context.Context) error {
	handler, err := s.Handler()
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("αδυναμία δέσμευσης θύρας UI (%s): %w", s.cfg.Addr, err)
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if srvErr := httpSrv.Serve(ln); srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			errCh <- srvErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	case srvErr := <-errCh:
		return srvErr
	}
}

func (s *Server) openStore() (*store.Store, error) {
	return store.Open(s.cfg.DBPath)
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	stats, err := st.Stats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	pivots, _ := st.ListPivots(r.Context())

	writeJSONResp(w, map[string]any{
		"db_path":      filepath.ToSlash(s.cfg.DBPath),
		"target_env":   strings.TrimSpace(os.Getenv("TARGET")),
		"stats":        stats,
		"pivots_count": len(pivots),
	})
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	q := r.URL.Query().Get("q")
	items, err := SearchNodes(r.Context(), st, q, 20)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if items == nil {
		items = []SearchItem{}
	}
	writeJSONResp(w, map[string]any{"results": items})
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	g, err := BuildTopologyLens(r.Context(), st)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSONResp(w, g)
}

func (s *Server) handleBlastRadius(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	id := r.URL.Query().Get("id")
	g, err := BuildBlastRadiusLens(r.Context(), st, id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSONResp(w, g)
}

func (s *Server) handleAttackPath(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	target := r.URL.Query().Get("target")
	g, err := BuildAttackPathLens(r.Context(), st, target)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSONResp(w, g)
}

func (s *Server) handleHostFocus(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	id := r.URL.Query().Get("id")
	g, err := BuildHostFocusLens(r.Context(), st, id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSONResp(w, g)
}

func (s *Server) handleNodeDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, errors.New("απαιτείται η παράμετρος id"))
		return
	}

	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	defer st.Close()

	detail, err := GetNodeInspectorDetail(r.Context(), st, id, s.cfg.IncludeRawSecrets)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	writeJSONResp(w, detail)
}

func (s *Server) handleSaveEvidence(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, errors.New("επιτρέπεται μόνο POST"))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024*1024)
	var req struct {
		Filename string `json:"filename"`
		DataURL  string `json:"data_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("μη έγκυρο JSON body: %w", err))
		return
	}

	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(req.DataURL, prefix) {
		writeErr(w, http.StatusBadRequest, errors.New("αναμενόταν data:image/png;base64"))
		return
	}
	pngBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.DataURL, prefix))
	if err != nil || len(pngBytes) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("αποτυχία αποκωδικοποίησης PNG base64"))
		return
	}

	baseName := filepath.Base(strings.TrimSpace(req.Filename))
	baseName = safeFilenameRegex.ReplaceAllString(baseName, "_")
	if baseName == "" || baseName == "." || baseName == "_" {
		baseName = fmt.Sprintf("secmind_graph_%s.png", time.Now().Format("20060102_150405"))
	}
	if !strings.HasSuffix(strings.ToLower(baseName), ".png") {
		baseName += ".png"
	}

	wsDir := filepath.Dir(s.cfg.DBPath)
	evidenceDir := filepath.Join(wsDir, "evidence")
	if err := os.MkdirAll(evidenceDir, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	fullPath := filepath.Join(evidenceDir, baseName)
	if err := os.WriteFile(fullPath, pngBytes, 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	writeJSONResp(w, map[string]any{
		"saved_path": filepath.ToSlash(fullPath),
		"bytes":      len(pngBytes),
	})
}

func writeJSONResp(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
