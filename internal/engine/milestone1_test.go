package engine_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/ffuf"
	"github.com/Kontses/rakos/internal/parser/nmap"
	"github.com/Kontses/rakos/internal/parser/nuclei"
	"github.com/Kontses/rakos/internal/store"
)

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "fixtures", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("fixture %s not found: %v", p, err)
	}
	return p
}

func openTestEngine(t *testing.T) (*store.Store, *engine.Engine) {
	t.Helper()
	dbFile := filepath.Join(t.TempDir(), "engagement.db")
	st, err := store.Open(dbFile)
	if err != nil {
		t.Fatalf("failed to open SQLite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, engine.New(st)
}

// 1. Verify pure parsers without a database and rejection of truncated XML.
func TestPureParsersWithoutDatabase(t *testing.T) {
	truncatedXML := []byte(`<?xml version="1.0"?><nmaprun><host><status state="up"/>`)
	if _, err := nmap.Parse(truncatedXML, model.SourceMeta{ToolName: "nmap"}); err == nil {
		t.Fatal("expected error on truncated Nmap XML missing </nmaprun>")
	}

	nmapBytes, err := os.ReadFile(fixturePath(t, "nmap.xml"))
	if err != nil {
		t.Fatal(err)
	}
	muts, err := nmap.Parse(nmapBytes, model.SourceMeta{ToolName: "nmap"})
	if err != nil {
		t.Fatalf("nmap.Parse failed: %v", err)
	}
	if len(muts) != 1 || len(muts[0].Nodes) == 0 {
		t.Fatal("expected nodes from nmap.xml")
	}
}

// 2. Milestone 1 Core Verification: Ingest 3 fixtures + strict idempotency (2x run = identical graph)
// + HOST/VHOST separation + parameterized endpoint samples.
func TestMilestone1FixturesIdempotencyAndViews(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	nmapRaw, _ := os.ReadFile(fixturePath(t, "nmap.xml"))
	ffufRaw, _ := os.ReadFile(fixturePath(t, "ffuf.json"))
	nucleiRaw, _ := os.ReadFile(fixturePath(t, "nuclei.jsonl"))

	// First ingestion of all 3 files.
	if _, err := eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/nmap.xml"}, nmap.Parse); err != nil {
		t.Fatalf("1st nmap ingest: %v", err)
	}
	if _, err := eng.IngestSnapshot(ctx, ffufRaw, model.SourceMeta{ToolName: "ffuf", FilePath: "web/ffuf.json"}, ffuf.Parse); err != nil {
		t.Fatalf("1st ffuf ingest: %v", err)
	}
	if _, err := eng.IngestStreamingJSONL(ctx, nucleiRaw, model.SourceMeta{ToolName: "nuclei", FilePath: "findings/nuclei.jsonl"}, nuclei.Parse); err != nil {
		t.Fatalf("1st nuclei ingest: %v", err)
	}

	stats1, err := st.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Verify HOST vs VHOST separation:
	// 1 HOST (10.10.10.5 — 10.10.10.99 was down) and 2 distinct VHOSTs (api.corp.local, admin.corp.local).
	if stats1.NodesByType["HOST"] != 1 {
		t.Fatalf("expected 1 HOST node, got %d", stats1.NodesByType["HOST"])
	}
	if stats1.NodesByType["VHOST"] != 2 {
		t.Fatalf("expected 2 VHOST nodes (api & admin), got %d", stats1.NodesByType["VHOST"])
	}
	// 3 open services (22, 445, 8080 — 3306 was closed).
	if stats1.NodesByType["SERVICE"] != 3 {
		t.Fatalf("expected 3 open SERVICE nodes, got %d", stats1.NodesByType["SERVICE"])
	}
	// 3 findings: 1 from Nmap NSE (smb-signing) + 2 from Nuclei (git-config, actuator-env).
	if stats1.NodesByType["FINDING"] != 3 {
		t.Fatalf("expected 3 FINDING nodes, got %d", stats1.NodesByType["FINDING"])
	}

	// Verify collapsing /api/v1/users/101 (200) & /api/v1/users/102 (500) into the same ENDPOINT node while retaining samples.
	epKey := "ep:svc:host:10.10.10.5:tcp:8080:api.corp.local:GET:/api/v1/users/{int}?active&sort"
	epNode, err := st.GetNodeByCanonicalKey(ctx, epKey)
	if err != nil {
		t.Fatalf("normalized ENDPOINT node (%s) not found: %v", epKey, err)
	}
	samplesRaw, ok := epNode.Properties["samples_by_status"].(map[string]any)
	if !ok || samplesRaw["200"] == nil || samplesRaw["500"] == nil {
		t.Fatalf("samples_by_status (200 & 500) lost on normalized node: %+v", epNode.Properties)
	}

	// Second ingestion of the SAME 3 files -> strict idempotency.
	rNmap, err := eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/nmap.xml"}, nmap.Parse)
	if err != nil || !rNmap.SkippedDuplicate {
		t.Fatalf("expected O(1) SkippedDuplicate on 2nd nmap ingest (err=%v, res=%+v)", err, rNmap)
	}
	rFfuf, err := eng.IngestSnapshot(ctx, ffufRaw, model.SourceMeta{ToolName: "ffuf", FilePath: "web/ffuf.json"}, ffuf.Parse)
	if err != nil || !rFfuf.SkippedDuplicate {
		t.Fatalf("expected O(1) SkippedDuplicate on 2nd ffuf ingest (err=%v, res=%+v)", err, rFfuf)
	}
	rNuc, err := eng.IngestStreamingJSONL(ctx, nucleiRaw, model.SourceMeta{ToolName: "nuclei", FilePath: "findings/nuclei.jsonl"}, nuclei.Parse)
	if err != nil || !rNuc.SkippedDuplicate {
		t.Fatalf("expected SkippedDuplicate on 2nd nuclei ingest (err=%v, res=%+v)", err, rNuc)
	}

	stats2, err := st.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats1.TotalNodes != stats2.TotalNodes || stats1.TotalEdges != stats2.TotalEdges || stats1.TotalEvidence != stats2.TotalEvidence {
		t.Fatalf("graph mutated on 2nd ingestion! before=%+v, after=%+v", stats1, stats2)
	}

	// Verify SQLite views (v_hosts, v_findings, v_coverage_gaps).
	hosts, err := st.ListHostSummaries(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].OpenServices != 3 {
		t.Fatalf("unexpected v_hosts result: err=%v, hosts=%+v", err, hosts)
	}
	findings, err := st.ListFindings(ctx)
	if err != nil || len(findings) != 3 {
		t.Fatalf("unexpected v_findings result: err=%v, findings=%+v", err, findings)
	}
	gaps, err := st.ListCoverageGaps(ctx)
	if err != nil || len(gaps) == 0 {
		t.Fatalf("expected entries in v_coverage_gaps (e.g., ssh 22/tcp, samba 445/tcp): err=%v, gaps=%+v", err, gaps)
	}
}

// 3. Verify streaming JSONL (last_offset): reads only newly appended lines when Nuclei appends output.
func TestStreamingJSONLIncrementalOffset(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	fullBytes, _ := os.ReadFile(fixturePath(t, "nuclei.jsonl"))
	lines := bytes.SplitAfter(bytes.TrimSpace(fullBytes), []byte("\n"))
	if len(lines) < 2 {
		t.Fatal("nuclei.jsonl requires at least 2 lines")
	}

	part1 := append([]byte(nil), lines[0]...)
	if !bytes.HasSuffix(part1, []byte("\n")) {
		part1 = append(part1, '\n')
	}

	res1, err := eng.IngestStreamingJSONL(ctx, part1, model.SourceMeta{
		ToolName: "nuclei",
		FilePath: "findings/live_nuclei.jsonl",
	}, nuclei.Parse)
	if err != nil {
		t.Fatal(err)
	}
	if res1.BytesProcessed != len(part1) {
		t.Fatalf("expected %d bytes processed, got %d", len(part1), res1.BytesProcessed)
	}

	// Append 2nd line to the same file (simulating live Nuclei output).
	part2 := append(append([]byte(nil), part1...), lines[1]...)
	if !bytes.HasSuffix(part2, []byte("\n")) {
		part2 = append(part2, '\n')
	}

	res2, err := eng.IngestStreamingJSONL(ctx, part2, model.SourceMeta{
		ToolName: "nuclei",
		FilePath: "findings/live_nuclei.jsonl",
	}, nuclei.Parse)
	if err != nil {
		t.Fatal(err)
	}
	expectedDelta := len(part2) - len(part1)
	if res2.BytesProcessed != expectedDelta {
		t.Fatalf("streaming offset failed: read %d bytes instead of only %d new bytes", res2.BytesProcessed, expectedDelta)
	}

	stats, _ := st.Stats(ctx)
	if stats.NodesByType["FINDING"] != 2 {
		t.Fatalf("expected 2 findings after incremental append, got %d", stats.NodesByType["FINDING"])
	}
	if stats.TotalEvidence != 1 {
		t.Fatalf("expected 1 unified evidence record for streaming file, got %d", stats.TotalEvidence)
	}
}

// 4. Verify State Precedence Lattice: a re-scan MUST NOT overwrite an analyst's FALSE_POSITIVE disposition.
func TestStatePrecedenceLatticePreventsDowngrade(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	nmapRaw, _ := os.ReadFile(fixturePath(t, "nmap.xml"))
	if _, err := eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/scan1.xml"}, nmap.Parse); err != nil {
		t.Fatal(err)
	}

	// Locate the HAS_FINDING edge and manually mark it as FALSE_POSITIVE.
	edges, err := st.ListEdges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var findingEdgeID string
	for _, ed := range edges {
		if ed.RelationType == model.RelHasFinding {
			findingEdgeID = ed.ID
			break
		}
	}
	if findingEdgeID == "" {
		t.Fatal("HAS_FINDING edge not found")
	}

	if err := eng.UpdateEdgeStatus(ctx, findingEdgeID, model.StatusFalsePositive, "Manually confirmed as false positive"); err != nil {
		t.Fatalf("UpdateEdgeStatus failed: %v", err)
	}

	// New Nmap scan (different start timestamp -> new SHA-256) re-reports the same finding as DISCOVERED.
	rescanRaw := bytes.Replace(nmapRaw, []byte(`start="1732880000"`), []byte(`start="1732899999"`), 1)
	if _, err := eng.IngestSnapshot(ctx, rescanRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/scan2.xml"}, nmap.Parse); err != nil {
		t.Fatal(err)
	}

	findings, err := st.ListFindings(ctx)
	if err != nil || len(findings) != 1 {
		t.Fatalf("expected 1 finding, got: %+v", findings)
	}
	if findings[0].Status != string(model.StatusFalsePositive) {
		t.Fatalf("LATTICE VIOLATION: re-scan downgraded FALSE_POSITIVE to %s!", findings[0].Status)
	}
	// Both scans and the manual action must still be recorded in M:N provenance.
	if !strings.Contains(findings[0].EvidenceSources, "scans/scan1.xml") || !strings.Contains(findings[0].EvidenceSources, "scans/scan2.xml") {
		t.Fatalf("M:N provenance lost from edge_evidence: %s", findings[0].EvidenceSources)
	}
}

// 5. Verify automatic Union-Find Host Merge via shared SSH HostKey + Secret Redaction & Cycle-Safe Subgraph.
func TestDualHomedHostMergeAndSubgraphCompression(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	nmapRaw, _ := os.ReadFile(fixturePath(t, "nmap.xml"))
	ffufRaw, _ := os.ReadFile(fixturePath(t, "ffuf.json"))
	_, _ = eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/eth0.xml"}, nmap.Parse)
	_, _ = eng.IngestSnapshot(ctx, ffufRaw, model.SourceMeta{ToolName: "ffuf", FilePath: "web/ffuf.json"}, ffuf.Parse)

	// Second interface (172.16.1.5) of the same machine sharing the SAME SSH HostKey fingerprint.
	secondNICXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" start="1732900000" version="7.94">
  <host>
    <status state="up"/>
    <address addr="172.16.1.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH"/>
        <script id="ssh-hostkey" output="256 SHA256:abc123def456hostkeyfp (ED25519)"/>
      </port>
    </ports>
  </host>
</nmaprun>`)

	if _, err := eng.IngestSnapshot(ctx, secondNICXML, model.SourceMeta{ToolName: "nmap", FilePath: "scans/eth1.xml"}, nmap.Parse); err != nil {
		t.Fatalf("ingest 2nd network interface: %v", err)
	}

	stats, _ := st.Stats(ctx)
	if stats.NodesByType["HOST"] != 1 {
		t.Fatalf("expected automatic merge into 1 HOST node via shared SSH hostkey, got %d", stats.NodesByType["HOST"])
	}

	// Add Credential (with relational cycle) and verify:
	// a) v_credentials shows the cleartext password to the analyst,
	// b) TraceSubgraph redacts the password ([REDACTED:...]), avoids infinite loops, and populates omitted_summary.
	credKey := canon.CredentialKey("corp.local", "jdoe", "Winter2026!Secret")
	_, err := eng.ApplyMutations(ctx, []model.GraphMutation{{
		Nodes: []model.NodeInput{{
			Type:         model.NodeCredential,
			CanonicalKey: credKey,
			Label:        "corp.local\\jdoe",
			Properties: map[string]any{
				"scope":        "corp.local",
				"username":     "jdoe",
				"secret_type":  "password",
				"secret_value": "Winter2026!Secret",
			},
		}},
		Edges: []model.EdgeInput{
			{
				SourceKey:  credKey,
				TargetKey:  "host:172.16.1.5", // Resolves via alias to original host:10.10.10.5.
				Relation:   model.RelAuthenticatesTo,
				Status:     model.StatusVerified,
				Confidence: 100,
			},
		},
	}}, model.SourceMeta{ToolName: "manual", IsManual: true, Notes: "Found in PDF metadata"})
	if err != nil {
		t.Fatalf("add credential onto merged IP alias: %v", err)
	}

	creds, err := st.ListCredentials(ctx)
	if err != nil || len(creds) != 1 || creds[0].SecretValue != "Winter2026!Secret" {
		t.Fatalf("analyst must see cleartext secret in v_credentials: %+v (err=%v)", creds, err)
	}

	sub, err := eng.TraceSubgraph(ctx, "host:10.10.10.5", 3, 8, true)
	if err != nil {
		t.Fatalf("TraceSubgraph failed: %v", err)
	}
	if len(sub.Nodes) != 8 {
		t.Fatalf("expected hard cap of 8 nodes, got %d", len(sub.Nodes))
	}
	if sub.OmittedSummary["endpoints_403"] == 0 {
		t.Fatalf("expected truncated 403 endpoints in omitted_summary: %+v", sub.OmittedSummary)
	}

	foundRedactedCred := false
	for _, n := range sub.Nodes {
		if n.Type == model.NodeCredential {
			val, _ := n.Properties["secret_value"].(string)
			if !strings.HasPrefix(val, "[REDACTED:") {
				t.Fatalf("SECRET LEAK in MCP subgraph! secret_value=%q", val)
			}
			foundRedactedCred = true
		}
	}
	if !foundRedactedCred {
		t.Fatal("high-priority VERIFIED credential should be included within top-8 nodes")
	}
}
