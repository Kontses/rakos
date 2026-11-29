package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/mcp"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/store"
)

type rpcOut struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestMCPStdioSessionEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "engagement.db")
	fixturesDir := filepath.Join("..", "..", "testdata", "fixtures")

	// Προσθήκη ενός credential στη βάση ώστε να ελεγχθεί το OpSec Secret Redaction μέσω MCP.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(st)
	credKey := canon.CredentialKey("corp.local", "svc_backup", "TopSecretPass#2026")
	_, err = eng.ApplyMutations(context.Background(), []model.GraphMutation{{
		Nodes: []model.NodeInput{
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:10.10.10.5",
				Label:        "10.10.10.5",
				Properties:   map[string]any{"ip": "10.10.10.5", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "10.10.10.5"}},
			},
			{
				Type:         model.NodeCredential,
				CanonicalKey: credKey,
				Label:        "corp.local\\svc_backup",
				Properties: map[string]any{
					"scope":        "corp.local",
					"username":     "svc_backup",
					"secret_type":  "password",
					"secret_value": "TopSecretPass#2026",
				},
			},
		},
		Edges: []model.EdgeInput{{
			SourceKey:  credKey,
			TargetKey:  "host:10.10.10.5",
			Relation:   model.RelAuthenticatesTo,
			Status:     model.StatusVerified,
			Confidence: 100,
		}},
	}}, model.SourceMeta{ToolName: "manual", IsManual: true, Notes: "Seeded cred"})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Κατασκευή αλληλουχίας μηνυμάτων MCP (newline-delimited JSON-RPC 2.0).
	requests := []any{
		map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "initialize",
			"params": map[string]any{
				"protocolVersion": "2024-11-05",
			},
		},
		// Notification χωρίς ID -> ΔΕΝ πρέπει να παράγει απάντηση!
		map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/initialized",
		},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      2,
			"method":  "tools/list",
		},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      3,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "ingest_scan_output",
				"arguments": map[string]any{
					"path": fixturesDir,
				},
			},
		},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      4,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "get_engagement_overview",
				"arguments": map[string]any{},
			},
		},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      5,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "get_host_context",
				"arguments": map[string]any{
					"target":    "10.10.10.5",
					"max_hops":  2,
					"max_nodes": 6,
				},
			},
		},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      6,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "find_coverage_gaps",
				"arguments": map[string]any{"limit": 5},
			},
		},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      7,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "record_analyst_observation",
				"arguments": map[string]any{
					"action":   "add_note",
					"target":   "api.corp.local",
					"title":    "Broken Function Level Authorization on /api/v1/admin/tokens",
					"severity": "critical",
					"details":  "Unauthenticated JWT bypass confirmed",
				},
			},
		},
	}

	var inBuf bytes.Buffer
	for _, r := range requests {
		b, _ := json.Marshal(r)
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}

	var outBuf bytes.Buffer
	srv := mcp.NewServer(mcp.Config{
		DefaultDBPath:     dbPath,
		IncludeRawSecrets: false,
	})
	if err := srv.Serve(context.Background(), &inBuf, &outBuf); err != nil {
		t.Fatalf("Serve απέτυχε: %v", err)
	}

	// Αυστηρός έλεγχος OpSec: Το καθαρό μυστικό ΔΕΝ επιτρέπεται να εμφανίζεται πουθενά στο MCP output!
	fullOutput := outBuf.String()
	if strings.Contains(fullOutput, "TopSecretPass#2026") {
		t.Fatalf("ΔΙΑΡΡΟΗ SECRET ΣΤΟ MCP OUTPUT: %s", fullOutput)
	}
	if !strings.Contains(fullOutput, "[REDACTED:") {
		t.Fatalf("αναμενόταν [REDACTED:...] στο MCP output: %s", fullOutput)
	}

	// Ανάγνωση των 7 απαντήσεων (το notification χωρίς ID δεν παράγει απάντηση).
	responses := make(map[int]rpcOut)
	scanner := bufio.NewScanner(&outBuf)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ro rpcOut
		if err := json.Unmarshal([]byte(line), &ro); err != nil {
			t.Fatalf("μη έγκυρη γραμμή JSON-RPC απάντησης: %v (%s)", err, line)
		}
		if ro.Error != nil {
			t.Fatalf("JSON-RPC error στο id=%d: %+v", ro.ID, ro.Error)
		}
		responses[ro.ID] = ro
	}
	if len(responses) != 7 {
		t.Fatalf("αναμένονταν ακριβώς 7 απαντήσεις (χωρίς απάντηση στο notification), λήφθηκαν %d", len(responses))
	}

	// Έλεγχος ότι το tools/list επιστρέφει και τα 8 εργαλεία.
	var listRes struct {
		Tools []mcp.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(responses[2].Result, &listRes); err != nil || len(listRes.Tools) != 8 {
		t.Fatalf("αναμένονταν 8 MCP tools στο tools/list, βρέθηκαν %d (err=%v)", len(listRes.Tools), err)
	}

	// Έλεγχος ότι το record_analyst_observation κατέγραψε το εύρημα και μπορούμε να ανακτήσουμε το evidence του!
	var obsCall mcp.CallToolResult
	if err := json.Unmarshal(responses[7].Result, &obsCall); err != nil || obsCall.IsError {
		t.Fatalf("αποτυχία record_analyst_observation: %+v (err=%v)", obsCall, err)
	}
	var obsPayload map[string]string
	_ = json.Unmarshal([]byte(obsCall.Content[0].Text), &obsPayload)
	findingID := obsPayload["finding_id"]
	if findingID == "" {
		t.Fatalf("έλειπε το finding_id από την απάντηση του add_note: %+v", obsPayload)
	}

	// Δοκιμή Content-Length framing με κλήση get_evidence_by_id!
	evReqBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      99,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "get_evidence_by_id",
			"arguments": map[string]any{"id": findingID},
		},
	})
	framedReq := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(evReqBody), string(evReqBody))
	var framedOut bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(framedReq), &framedOut); err != nil {
		t.Fatalf("Serve με Content-Length απέτυχε: %v", err)
	}
	if !strings.HasPrefix(framedOut.String(), "Content-Length:") || !strings.Contains(framedOut.String(), "mcp_agent") {
		t.Fatalf("μη αναμενόμενη απάντηση στο get_evidence_by_id: %s", framedOut.String())
	}
}
