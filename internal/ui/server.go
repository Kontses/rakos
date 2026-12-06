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

	"github.com/Kontses/rakos/internal/store"
)

//go:embed static/*
var embeddedStatic embed.FS

var safeFilenameRegex = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Config configures the optional local Web UI Server for Rakos.
type Config struct {
	Addr              string // e.g., "127.0.0.1:8484" (strictly localhost by default)
	DBPath            string
	IncludeRawSecrets bool
}

// Server exposes the visual Query-First Graph UI backed by engagement.db.
type Server struct {
	cfg Config
}

// NewServer creates a new UI Server without binding to the network until explicitly started.
func NewServer(cfg Config) *Server {
	if strings.TrimSpace(cfg.Addr) == "" {
		cfg.Addr = "127.0.0.1:8484"
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		cfg.DBPath = "engagement.db"
	}
	return &Server{cfg: cfg}
}

// Handler returns the http.Handler (also useful for fast unit testing with httptest).
func (s *Server) Handler() (http.Handler, error) {
	subFS, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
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

// ListenAndServe starts the local HTTP server and shuts down cleanly when ctx is canceled (Ctrl+C).
func (s *Server) ListenAndServe(ctx context.Context) error {
	handler, err := s.Handler()
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("failed to bind UI port (%s): %w", s.cfg.Addr, err)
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

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	st, err := s.openStore()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	}
	defer st.Close()

	stats, err := st.Stats(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	}

	writeJSONResp(w, map[string]any{
		"status":         "ok",
		"db_path":        filepath.ToSlash(s.cfg.DBPath),
		"total_nodes":    stats.TotalNodes,
		"total_edges":    stats.TotalEdges,
		"total_evidence": stats.TotalEvidence,
	})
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
		writeErr(w, http.StatusBadRequest, errors.New("id parameter is required"))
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
		writeErr(w, http.StatusMethodNotAllowed, errors.New("only POST is allowed"))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024*1024)
	var req struct {
		Filename string `json:"filename"`
		DataURL  string `json:"data_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid JSON body: %w", err))
		return
	}

	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(req.DataURL, prefix) {
		writeErr(w, http.StatusBadRequest, errors.New("expected data:image/png;base64"))
		return
	}
	pngBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.DataURL, prefix))
	if err != nil || len(pngBytes) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("failed to decode base64 PNG"))
		return
	}

	baseName := filepath.Base(strings.TrimSpace(req.Filename))
	baseName = safeFilenameRegex.ReplaceAllString(baseName, "_")
	if baseName == "" || baseName == "." || baseName == "_" {
		baseName = fmt.Sprintf("rakos_graph_%s.png", time.Now().Format("20060102_150405"))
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
