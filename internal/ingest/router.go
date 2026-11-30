package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/parser/certipy"
	"github.com/Kontses/SecMind/internal/parser/ffuf"
	"github.com/Kontses/SecMind/internal/parser/netexec"
	"github.com/Kontses/SecMind/internal/parser/nmap"
	"github.com/Kontses/SecMind/internal/parser/nuclei"
	"github.com/Kontses/SecMind/internal/parser/potfile"
)

var (
	// ErrUnsupportedFile επιστρέφεται όταν το αρχείο δεν ταιριάζει σε γνωστό δομημένο format.
	ErrUnsupportedFile = errors.New("μη υποστηριζόμενος τύπος αρχείου")
	// ErrFileIncomplete επιστρέφεται όταν το εργαλείο γράφει ακόμα στο αρχείο (π.χ. λείπει το </nmaprun>).
	ErrFileIncomplete = errors.New("το αρχείο εξόδου δεν έχει ολοκληρωθεί ακόμα")
)

// FileFormat αναπαριστά τον αναγνωρισμένο τύπο δομημένου αρχείου.
type FileFormat string

const (
	FormatUnknown FileFormat = ""
	FormatNmapXML FileFormat = "nmap"
	FormatFfuf    FileFormat = "ffuf"
	FormatNuclei  FileFormat = "nuclei"
	FormatNetExec FileFormat = "netexec"
	FormatCertipy FileFormat = "certipy"
	FormatPotfile FileFormat = "potfile"
)

// FileReport περιγράφει το αποτέλεσμα εισαγωγής ενός μεμονωμένου αρχείου.
type FileReport struct {
	FilePath string
	Format   FileFormat
	Result   engine.IngestResult
}

// Router αναλαμβάνει την αυτόματη αναγνώριση μορφής αρχείων και τη δρομολόγησή τους στον Graph Engine.
type Router struct {
	eng *engine.Engine
}

// NewRouter δημιουργεί νέο ingestion router πάνω από τον Graph Engine.
func NewRouter(eng *engine.Engine) *Router {
	return &Router{eng: eng}
}

// ShouldIgnorePath φιλτράρει προσωρινά αρχεία, βάσεις SQLite, ASCII εξόδους του nmap -oA (.nmap/.gnmap),
// εικόνες screenshots (π.χ. Flameshot στο evidence/) και κρυφούς φακέλους (.git).
func ShouldIgnorePath(path string) bool {
	base := filepath.Base(path)
	if base == "" || strings.HasPrefix(base, ".") {
		return true
	}
	lower := strings.ToLower(base)
	for _, suffix := range []string{
		".db", ".db-wal", ".db-shm", ".db-journal",
		".tmp", ".part", ".swp", ".bak", "~", ".exe",
		".nmap", ".gnmap",
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico", ".pdf",
		".md",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// DetectFormat εξετάζει περιεχόμενο και επέκταση για ντετερμινιστική αναγνώριση εργαλείου
// και έλεγχο δομικής πληρότητας (Settling/Integrity check).
func DetectFormat(path string, raw []byte) (FileFormat, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return FormatUnknown, ErrFileIncomplete
	}

	ext := strings.ToLower(filepath.Ext(path))

	// 1. Έλεγχος Nmap XML (<nmaprun ... </nmaprun>)
	if ext == ".xml" || bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.Contains(trimmed[:minInt(len(trimmed), 512)], []byte("<nmaprun")) {
		if bytes.Contains(trimmed, []byte("<nmaprun")) {
			if !bytes.Contains(trimmed, []byte("</nmaprun>")) {
				return FormatNmapXML, ErrFileIncomplete
			}
			return FormatNmapXML, nil
		}
		return FormatUnknown, ErrUnsupportedFile
	}

	// 2. Έλεγχος JSON / JSONL
	if ext == ".jsonl" || ext == ".json" || trimmed[0] == '{' {
		// Πρώτα ελέγχουμε αν είναι JSONL (πολλαπλές γραμμές JSON ή .jsonl του Nuclei).
		firstLine := firstNonEmptyLine(trimmed)
		if isNucleiLine(firstLine) {
			return FormatNuclei, nil
		}
		if ext == ".jsonl" {
			// Αν η πρώτη γραμμή ξεκινάει με '{' αλλά δεν έχει κλείσει ακόμα.
			if len(firstLine) > 0 && firstLine[0] == '{' && !json.Valid(firstLine) {
				return FormatNuclei, ErrFileIncomplete
			}
			return FormatUnknown, ErrUnsupportedFile
		}

		// Έλεγχος ενιαίου JSON αντικειμένου (π.χ. ffuf -of json ή certipy find -json).
		if trimmed[0] == '{' {
			if !json.Valid(trimmed) {
				return FormatFfuf, ErrFileIncomplete
			}
			if certipy.LooksLikeCertipyJSON(trimmed) {
				return FormatCertipy, nil
			}
			var probe map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &probe); err == nil {
				_, hasResults := probe["results"]
				_, hasCmd := probe["commandline"]
				_, hasCfg := probe["config"]
				if hasResults && (hasCmd || hasCfg) {
					return FormatFfuf, nil
				}
			}
		}
	}

	// 3. Έλεγχος hashcat.potfile / john.pot (.potfile, .pot).
	if potfile.LooksLikePotfile(path, trimmed) {
		return FormatPotfile, nil
	}

	// 4. Έλεγχος NetExec / CrackMapExec text logs (.log, .txt, .nxc, .out).
	if netexec.LooksLikeNetExec(trimmed) {
		return FormatNetExec, nil
	}

	return FormatUnknown, ErrUnsupportedFile
}

func firstNonEmptyLine(b []byte) []byte {
	for _, line := range bytes.Split(b, []byte("\n")) {
		t := bytes.TrimSpace(line)
		if len(t) > 0 {
			return t
		}
	}
	return nil
}

func isNucleiLine(line []byte) bool {
	if len(line) == 0 || line[0] != '{' || !json.Valid(line) {
		return false
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(line, &probe); err != nil {
		return false
	}
	_, hasTemplate := probe["template-id"]
	_, hasInfo := probe["info"]
	return hasTemplate && hasInfo
}

// IngestFile διαβάζει, αναγνωρίζει και εισάγει ένα αρχείο στον Graph Engine.
func (r *Router) IngestFile(ctx context.Context, filePath string) (FileReport, error) {
	if ShouldIgnorePath(filePath) {
		return FileReport{FilePath: filePath}, ErrUnsupportedFile
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return FileReport{FilePath: filePath}, err
	}
	if info.IsDir() {
		return FileReport{FilePath: filePath}, ErrUnsupportedFile
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		return FileReport{FilePath: filePath}, err
	}

	format, err := DetectFormat(filePath, raw)
	if err != nil {
		return FileReport{FilePath: filePath, Format: format}, err
	}

	cleanPath := filepath.ToSlash(filePath)
	meta := model.SourceMeta{
		ToolName:   string(format),
		FilePath:   cleanPath,
		ObservedAt: time.Now().UTC(),
		IsManual:   false,
	}

	var res engine.IngestResult
	switch format {
	case FormatNmapXML:
		res, err = r.eng.IngestSnapshot(ctx, raw, meta, nmap.Parse)
	case FormatFfuf:
		res, err = r.eng.IngestSnapshot(ctx, raw, meta, ffuf.Parse)
	case FormatNuclei:
		res, err = r.eng.IngestStreamingJSONL(ctx, raw, meta, nuclei.Parse)
	case FormatNetExec:
		res, err = r.eng.IngestStreamingJSONL(ctx, raw, meta, netexec.Parse)
	case FormatCertipy:
		res, err = r.eng.IngestSnapshot(ctx, raw, meta, certipy.Parse)
	case FormatPotfile:
		res, err = r.eng.IngestStreamingJSONL(ctx, raw, meta, potfile.Parse)
	default:
		return FileReport{FilePath: cleanPath}, ErrUnsupportedFile
	}
	if err != nil {
		return FileReport{FilePath: cleanPath, Format: format}, err
	}

	return FileReport{
		FilePath: cleanPath,
		Format:   format,
		Result:   res,
	}, nil
}

// IngestPath δέχεται είτε αρχείο είτε φάκελο (αναδρομικά) και εισάγει όλα τα υποστηριζόμενα αρχεία
// με ντετερμινιστική σειρά προτεραιότητας (nmap -> ffuf -> nuclei).
func (r *Router) IngestPath(ctx context.Context, targetPath string) ([]FileReport, error) {
	info, err := os.Stat(targetPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		rep, err := r.IngestFile(ctx, targetPath)
		if err != nil {
			return nil, err
		}
		return []FileReport{rep}, nil
	}

	var candidateFiles []string
	err = filepath.WalkDir(targetPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != targetPath && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !ShouldIgnorePath(path) {
			candidateFiles = append(candidateFiles, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf(" σάρωση φακέλου %s: %w", targetPath, err)
	}

	// Ταξινόμηση ώστε τα .xml (nmap) να προηγούνται των .json (ffuf) και .jsonl (nuclei).
	sort.Slice(candidateFiles, func(i, j int) bool {
		pi := extPriority(filepath.Ext(candidateFiles[i]))
		pj := extPriority(filepath.Ext(candidateFiles[j]))
		if pi != pj {
			return pi < pj
		}
		return candidateFiles[i] < candidateFiles[j]
	})

	var reports []FileReport
	for _, f := range candidateFiles {
		rep, fErr := r.IngestFile(ctx, f)
		if fErr != nil {
			if errors.Is(fErr, ErrUnsupportedFile) || errors.Is(fErr, ErrFileIncomplete) {
				continue
			}
			return reports, fmt.Errorf("σφάλμα στο %s: %w", f, fErr)
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func extPriority(ext string) int {
	switch strings.ToLower(ext) {
	case ".xml":
		return 1
	case ".json":
		return 2
	case ".jsonl":
		return 3
	case ".log", ".txt", ".nxc":
		return 4
	case ".potfile", ".pot":
		return 5
	default:
		return 6
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
