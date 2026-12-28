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

	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/bloodhound"
	"github.com/Kontses/rakos/internal/parser/certipy"
	"github.com/Kontses/rakos/internal/parser/ffuf"
	"github.com/Kontses/rakos/internal/parser/gobuster"
	"github.com/Kontses/rakos/internal/parser/kerbrute"
	"github.com/Kontses/rakos/internal/parser/netexec"
	"github.com/Kontses/rakos/internal/parser/nmap"
	"github.com/Kontses/rakos/internal/parser/nmaptext"
	"github.com/Kontses/rakos/internal/parser/nuclei"
	"github.com/Kontses/rakos/internal/parser/potfile"
	"github.com/Kontses/rakos/internal/parser/s3"
	"github.com/Kontses/rakos/internal/parser/secretsdump"
)

const TranscriptCmdHeaderPrefix = "# rakos-cmd: "

var (
	// ErrUnsupportedFile is returned when a file does not match any known structured tool format.
	ErrUnsupportedFile = errors.New("unsupported file type")
	// ErrFileIncomplete is returned when a tool is still writing to the file (e.g. missing </nmaprun>).
	ErrFileIncomplete = errors.New("output file is not yet complete")
)

// FileFormat represents a recognized structured tool output format.
type FileFormat string

const (
	FormatUnknown     FileFormat = ""
	FormatNmapXML     FileFormat = "nmap"
	FormatNmapText    FileFormat = "nmap_text"
	FormatFfuf        FileFormat = "ffuf"
	FormatGobuster    FileFormat = "gobuster"
	FormatNuclei      FileFormat = "nuclei"
	FormatNetExec     FileFormat = "netexec"
	FormatCertipy     FileFormat = "certipy"
	FormatBloodHound  FileFormat = "bloodhound"
	FormatKerbrute    FileFormat = "kerbrute"
	FormatPotfile     FileFormat = "potfile"
	FormatSecretsDump FileFormat = "secretsdump"
	FormatS3          FileFormat = "s3"
)

// FileReport describes the ingestion result for a single file.
type FileReport struct {
	FilePath string
	Format   FileFormat
	Result   engine.IngestResult
}

// Router handles automatic file format detection and dispatches files to the Graph Engine.
type Router struct {
	eng *engine.Engine
}

// NewRouter creates a new ingestion router backed by the Graph Engine.
func NewRouter(eng *engine.Engine) *Router {
	return &Router{eng: eng}
}

// ShouldIgnorePath filters out temporary files, SQLite databases, ASCII nmap -oA outputs (.nmap/.gnmap),
// screenshot images (e.g. Flameshot under evidence/), and hidden directories (.git).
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

// HasSiblingNmapXML επιστρέφει true αν δίπλα σε ένα αρχείο .nmap ή .gnmap υπάρχει ήδη το αντίστοιχο .xml (από -oA),
// ώστε να αποφεύγεται διπλό ingestion ενώ ταυτόχρονα να υποστηρίζονται μεμονωμένα -oN / -oG αρχεία.
func HasSiblingNmapXML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".nmap" && ext != ".gnmap" {
		return false
	}
	xmlSibling := strings.TrimSuffix(path, filepath.Ext(path)) + ".xml"
	info, err := os.Stat(xmlSibling)
	return err == nil && !info.IsDir()
}

// ShouldSkipIngestionPath εφαρμόζει το ShouldIgnorePath, επιτρέποντας όμως orphan .nmap / .gnmap αρχεία
// όταν ΔΕΝ υπάρχει δίπλα τους αντίστοιχο .xml αρχείο.
func ShouldSkipIngestionPath(path string) bool {
	lower := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(lower, ".nmap") || strings.HasSuffix(lower, ".gnmap") {
		return HasSiblingNmapXML(path)
	}
	if lower == "commands.jsonl" {
		return true
	}
	return ShouldIgnorePath(path)
}

// StripTranscriptHeader αφαιρεί την προαιρετική γραμμή `# rakos-cmd: <cmd>` από την κορυφή ενός transcript,
// επιστρέφοντας ξεχωριστά την εντολή εκτέλεσης και το καθαρό περιεχόμενο εξόδου.
func StripTranscriptHeader(raw []byte) (cmdLine string, body []byte) {
	if !bytes.HasPrefix(raw, []byte(TranscriptCmdHeaderPrefix)) {
		return "", raw
	}
	nlIdx := bytes.IndexByte(raw, '\n')
	if nlIdx < 0 {
		return strings.TrimSpace(string(raw[len(TranscriptCmdHeaderPrefix):])), nil
	}
	cmdLine = strings.TrimSpace(string(raw[len(TranscriptCmdHeaderPrefix):nlIdx]))
	return cmdLine, raw[nlIdx+1:]
}

// DetectFormat inspects file content and extension for deterministic tool identification
// and structural completeness (settling/integrity check).
func DetectFormat(path string, raw []byte) (FileFormat, error) {
	cmdLine, body := StripTranscriptHeader(raw)
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return FormatUnknown, ErrFileIncomplete
	}

	ext := strings.ToLower(filepath.Ext(path))

	// 0. Έλεγχος ZIP archive του BloodHound (bloodhound-python --zip / SharpHound .zip)
	if complete, matched := bloodhound.InspectBloodHoundZip(path, trimmed); matched {
		if !complete {
			return FormatBloodHound, ErrFileIncomplete
		}
		return FormatBloodHound, nil
	}

	// 1. Check XML formats: Nmap XML (<nmaprun>) or S3 XML (<ListBucketResult> / <ListAllMyBucketsResult>)
	if ext == ".xml" || bytes.HasPrefix(trimmed, []byte("<?xml")) ||
		bytes.Contains(trimmed[:minInt(len(trimmed), 1024)], []byte("<nmaprun")) ||
		bytes.Contains(trimmed[:minInt(len(trimmed), 1024)], []byte("<ListBucketResult")) ||
		bytes.Contains(trimmed[:minInt(len(trimmed), 1024)], []byte("<ListAllMyBucketsResult")) {
		if bytes.Contains(trimmed, []byte("<nmaprun")) {
			if !bytes.Contains(trimmed, []byte("</nmaprun>")) {
				return FormatNmapXML, ErrFileIncomplete
			}
			return FormatNmapXML, nil
		}
		if complete, matched := s3.LooksLikeS3(trimmed, cmdLine); matched {
			if !complete {
				return FormatS3, ErrFileIncomplete
			}
			return FormatS3, nil
		}
		if ext == ".xml" || bytes.HasPrefix(trimmed, []byte("<?xml")) {
			return FormatUnknown, ErrUnsupportedFile
		}
	}

	// 2. Check JSON / JSONL
	if ext == ".jsonl" || ext == ".json" || trimmed[0] == '{' {
		// First check whether this is JSONL (multi-line JSON or Nuclei .jsonl).
		firstLine := firstNonEmptyLine(trimmed)
		if isNucleiLine(firstLine) {
			return FormatNuclei, nil
		}
		if ext == ".jsonl" {
			// If the first line starts with '{' but has not been closed yet.
			if len(firstLine) > 0 && firstLine[0] == '{' && !json.Valid(firstLine) {
				return FormatNuclei, ErrFileIncomplete
			}
			return FormatUnknown, ErrUnsupportedFile
		}

		// Check single JSON document formats (ffuf -of json, certipy find -json, bloodhound .json, aws s3api / LocalStack JSON).
		trimmedNoBOM := bytes.TrimPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF})
		if len(trimmedNoBOM) > 0 && trimmedNoBOM[0] == '{' {
			if !json.Valid(trimmedNoBOM) {
				return FormatFfuf, ErrFileIncomplete
			}
			if certipy.LooksLikeCertipyJSON(trimmedNoBOM) {
				return FormatCertipy, nil
			}
			if bloodhound.LooksLikeBloodHoundJSON(trimmedNoBOM) {
				return FormatBloodHound, nil
			}
			if complete, matched := s3.LooksLikeS3(trimmedNoBOM, cmdLine); matched {
				if !complete {
					return FormatS3, ErrFileIncomplete
				}
				return FormatS3, nil
			}
			var probe map[string]json.RawMessage
			if err := json.Unmarshal(trimmedNoBOM, &probe); err == nil {
				_, hasResults := probe["results"]
				_, hasCmd := probe["commandline"]
				_, hasCfg := probe["config"]
				if hasResults && (hasCmd || hasCfg) {
					return FormatFfuf, nil
				}
			}
		}
	}

	// 3. Check hashcat.potfile / john.pot (.potfile, .pot).
	if potfile.LooksLikePotfile(path, trimmed) {
		return FormatPotfile, nil
	}

	// 4. Check NetExec / CrackMapExec text logs (.log, .txt, .nxc, .out).
	if netexec.LooksLikeNetExec(trimmed) {
		return FormatNetExec, nil
	}

	// 5. Έλεγχος Impacket secretsdump (SAM / NTDS / DCC2 hashes).
	if secretsdump.LooksLikeSecretsDump(trimmed) {
		return FormatSecretsDump, nil
	}

	// 6. Fallback έλεγχος Nmap Normal (-oN / stdout) ή Grepable (-oG / .gnmap).
	if complete, matched := nmaptext.LooksLikeNmapText(trimmed); matched {
		if !complete {
			return FormatNmapText, ErrFileIncomplete
		}
		return FormatNmapText, nil
	}

	// 7. Έλεγχος Gobuster (vhost, dir, dns).
	if complete, matched := gobuster.LooksLikeGobuster(trimmed, cmdLine); matched {
		if !complete {
			return FormatGobuster, ErrFileIncomplete
		}
		return FormatGobuster, nil
	}

	// 8. Έλεγχος Kerbrute (userenum, passwordspray, bruteuser).
	if complete, matched := kerbrute.LooksLikeKerbrute(trimmed, cmdLine); matched {
		if !complete {
			return FormatKerbrute, ErrFileIncomplete
		}
		return FormatKerbrute, nil
	}

	// 9. Έλεγχος AWS CLI S3 / HTTP S3 headers.
	if complete, matched := s3.LooksLikeS3(trimmed, cmdLine); matched {
		if !complete {
			return FormatS3, ErrFileIncomplete
		}
		return FormatS3, nil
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

// IngestFile reads, detects, and ingests a single file into the Graph Engine.
func (r *Router) IngestFile(ctx context.Context, filePath string) (FileReport, error) {
	return r.IngestFileWithCommand(ctx, filePath, "")
}

// IngestFileWithCommand πραγματοποιεί ingest ενός αρχείου μεταφέροντας προαιρετικό command-line context
// (π.χ. από το `rakos run` ώστε εργαλεία όπως gobuster `-o` ή aws να διατηρούν τα flags εκτέλεσης).
func (r *Router) IngestFileWithCommand(ctx context.Context, filePath string, explicitCmdLine string) (FileReport, error) {
	if ShouldSkipIngestionPath(filePath) {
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

	headerCmd, body := StripTranscriptHeader(raw)
	effectiveCmd := strings.TrimSpace(explicitCmdLine)
	if effectiveCmd == "" {
		effectiveCmd = headerCmd
	}

	// Αν δόθηκε explicitCmdLine σε αρχείο χωρίς transcript header, συνθέτουμε εικονικό header για το DetectFormat
	detectBuf := raw
	if headerCmd == "" && effectiveCmd != "" {
		detectBuf = append([]byte(TranscriptCmdHeaderPrefix+effectiveCmd+"\n"), raw...)
	}

	format, err := DetectFormat(filePath, detectBuf)
	if err != nil {
		return FileReport{FilePath: filePath, Format: format}, err
	}

	cleanPath := filepath.ToSlash(filePath)
	meta := model.SourceMeta{
		ToolName:    string(format),
		FilePath:    cleanPath,
		CommandLine: effectiveCmd,
		ObservedAt:  time.Now().UTC(),
		IsManual:    false,
	}

	var res engine.IngestResult
	switch format {
	case FormatNmapXML:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, nmap.Parse)
	case FormatFfuf:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, ffuf.Parse)
	case FormatGobuster:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, gobuster.Parse)
	case FormatNuclei:
		res, err = r.eng.IngestStreamingJSONL(ctx, body, meta, nuclei.Parse)
	case FormatNetExec:
		res, err = r.eng.IngestStreamingJSONL(ctx, body, meta, netexec.Parse)
	case FormatCertipy:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, certipy.Parse)
	case FormatBloodHound:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, bloodhound.Parse)
	case FormatKerbrute:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, kerbrute.Parse)
	case FormatPotfile:
		res, err = r.eng.IngestStreamingJSONL(ctx, body, meta, potfile.Parse)
	case FormatSecretsDump:
		res, err = r.eng.IngestStreamingJSONL(ctx, body, meta, secretsdump.Parse)
	case FormatNmapText:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, nmaptext.Parse)
	case FormatS3:
		res, err = r.eng.IngestSnapshot(ctx, body, meta, s3.Parse)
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

// IngestPath accepts either a file or a directory (recursively) and ingests all supported files
// in deterministic priority order (nmap -> ffuf -> nuclei).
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
		if !ShouldSkipIngestionPath(path) {
			candidateFiles = append(candidateFiles, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking directory %s: %w", targetPath, err)
	}

	// Sort so .xml (nmap) precedes .json (ffuf) and .jsonl (nuclei).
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
			return reports, fmt.Errorf("error ingesting %s: %w", f, fErr)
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
