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

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/mcp"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/store"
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

	// Seed a credential in the database to verify OpSec secret redaction over MCP.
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

	// Build sequence of MCP messages (newline-delimited JSON-RPC 2.0).
	requests := []any{
		map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "initialize",
			"params": map[string]any{
				"protocolVersion": "2024-11-05",
			},
		},
		// Notification without ID -> MUST NOT produce a response.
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
		t.Fatalf("Serve failed: %v", err)
	}

	// Strict OpSec check: plaintext secret MUST NEVER appear anywhere in MCP output.
	fullOutput := outBuf.String()
	if strings.Contains(fullOutput, "TopSecretPass#2026") {
		t.Fatalf("SECRET LEAKED IN MCP OUTPUT: %s", fullOutput)
	}
	if !strings.Contains(fullOutput, "[REDACTED:") {
		t.Fatalf("expected [REDACTED:...] in MCP output: %s", fullOutput)
	}

	// Read all 7 responses (the notification without ID produces no response).
	responses := make(map[int]rpcOut)
	scanner := bufio.NewScanner(&outBuf)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ro rpcOut
		if err := json.Unmarshal([]byte(line), &ro); err != nil {
			t.Fatalf("invalid JSON-RPC response line: %v (%s)", err, line)
		}
		if ro.Error != nil {
			t.Fatalf("JSON-RPC error on id=%d: %+v", ro.ID, ro.Error)
		}
		responses[ro.ID] = ro
	}
	if len(responses) != 7 {
		t.Fatalf("expected exactly 7 responses (excluding notification), got %d", len(responses))
	}

	// Verify that tools/list returns all 8 tools.
	var listRes struct {
		Tools []mcp.ToolDefinition `json:"tools"`
	}
	if err := json.Unmarshal(responses[2].Result, &listRes); err != nil || len(listRes.Tools) != 8 {
		t.Fatalf("expected 8 MCP tools in tools/list, got %d (err=%v)", len(listRes.Tools), err)
	}

	// Verify that record_analyst_observation persisted the finding and its provenance is retrievable.
	var obsCall mcp.CallToolResult
	if err := json.Unmarshal(responses[7].Result, &obsCall); err != nil || obsCall.IsError {
		t.Fatalf("record_analyst_observation failed: %+v (err=%v)", obsCall, err)
	}
	var obsPayload map[string]string
	_ = json.Unmarshal([]byte(obsCall.Content[0].Text), &obsPayload)
	findingID := obsPayload["finding_id"]
	if findingID == "" {
		t.Fatalf("missing finding_id in add_note response: %+v", obsPayload)
	}

	// Test Content-Length framing via get_evidence_by_id.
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
		t.Fatalf("Serve with Content-Length failed: %v", err)
	}
	if !strings.HasPrefix(framedOut.String(), "Content-Length:") || !strings.Contains(framedOut.String(), "mcp_agent") {
		t.Fatalf("unexpected response from get_evidence_by_id: %s", framedOut.String())
	}
}

func TestMCPPinnedGuardrailsOutOfScopeAndIntents(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "engagement.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(st)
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
				Type:         model.NodeService,
				CanonicalKey: "svc:host:10.10.10.5:tcp:80",
				Label:        "10.10.10.5:80/tcp (http)",
				Properties:   map[string]any{"port": 80, "proto": "tcp", "service": "http"},
			},
			{
				Type:         model.NodeHost,
				CanonicalKey: "host:10.10.99.9",
				Label:        "10.10.99.9",
				Properties:   map[string]any{"ip": "10.10.99.9", "access_level": "NONE"},
				Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: "10.10.99.9"}},
			},
			{
				Type:         model.NodeService,
				CanonicalKey: "svc:host:10.10.99.9:tcp:443",
				Label:        "10.10.99.9:443/tcp (https)",
				Properties:   map[string]any{"port": 443, "proto": "tcp", "service": "https"},
			},
		},
		Edges: []model.EdgeInput{
			{SourceKey: "host:10.10.10.5", TargetKey: "svc:host:10.10.10.5:tcp:80", Relation: model.RelExposes, Status: model.StatusDiscovered, Confidence: 95},
			{SourceKey: "host:10.10.99.9", TargetKey: "svc:host:10.10.99.9:tcp:443", Relation: model.RelExposes, Status: model.StatusDiscovered, Confidence: 95},
		},
	}}, model.SourceMeta{ToolName: "nmap"})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	reqs := []any{
		map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name": "record_analyst_observation",
				"arguments": map[string]any{
					"action":          "set_guardrail",
					"guardrail_key":   "out_of_scope",
					"guardrail_value": "10.10.99.0/24",
				},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{
				"name": "record_analyst_observation",
				"arguments": map[string]any{
					"action":     "add_intent",
					"target":     "10.10.10.5",
					"hypothesis": "Fuzz virtual hosts on port 80",
					"priority":   "high",
				},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{
				"name":      "find_coverage_gaps",
				"arguments": map[string]any{},
			},
		},
		map[string]any{
			"jsonrpc": "2.0", "id": 4, "method": "tools/call",
			"params": map[string]any{
				"name":      "get_host_context",
				"arguments": map[string]any{"target": "10.10.99.9"},
			},
		},
	}

	var inBuf, outBuf bytes.Buffer
	for _, r := range reqs {
		b, _ := json.Marshal(r)
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}

	srv := mcp.NewServer(mcp.Config{DefaultDBPath: dbPath})
	if err := srv.Serve(context.Background(), &inBuf, &outBuf); err != nil {
		t.Fatal(err)
	}

	resps := make(map[int]mcp.CallToolResult)
	sc := bufio.NewScanner(&outBuf)
	for sc.Scan() {
		var ro rpcOut
		if err := json.Unmarshal(sc.Bytes(), &ro); err != nil {
			t.Fatal(err)
		}
		var ctr mcp.CallToolResult
		if err := json.Unmarshal(ro.Result, &ctr); err != nil || ctr.IsError {
			t.Fatalf("tool call id=%d failed: %+v", ro.ID, ctr)
		}
		resps[ro.ID] = ctr
	}

	// Έλεγχος ότι το find_coverage_gaps περιέχει pinned guardrails + active_intents ΚΑΙ εξαιρεί το 10.10.99.9!
	gapsText := resps[3].Content[0].Text
	if !strings.Contains(gapsText, "10.10.99.0/24") || !strings.Contains(gapsText, "Fuzz virtual hosts") {
		t.Fatalf("expected pinned guardrails and active_intents in find_coverage_gaps: %s", gapsText)
	}
	if strings.Contains(gapsText, "10.10.99.9:443") {
		t.Fatalf("out-of-scope service 10.10.99.9:443 must not appear in MCP untested_nodes: %s", gapsText)
	}

	// Έλεγχος ότι το get_host_context για τον 10.10.99.9 επιστρέφει `"out_of_scope":true`!
	oosHostText := resps[4].Content[0].Text
	if !strings.Contains(oosHostText, `"out_of_scope":true`) {
		t.Fatalf("expected out_of_scope:true warning in get_host_context for 10.10.99.9: %s", oosHostText)
	}
}
