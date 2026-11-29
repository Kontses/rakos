package engine_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kontses/SecMind/internal/canon"
	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/model"
	"github.com/Kontses/SecMind/internal/parser/ffuf"
	"github.com/Kontses/SecMind/internal/parser/nmap"
	"github.com/Kontses/SecMind/internal/parser/nuclei"
	"github.com/Kontses/SecMind/internal/store"
)

func fixturePath(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "fixtures", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("δεν βρέθηκε το fixture %s: %v", p, err)
	}
	return p
}

func openTestEngine(t *testing.T) (*store.Store, *engine.Engine) {
	t.Helper()
	dbFile := filepath.Join(t.TempDir(), "engagement.db")
	st, err := store.Open(dbFile)
	if err != nil {
		t.Fatalf("αποτυχία ανοίγματος SQLite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, engine.New(st)
}

// 1. Έλεγχος Pure Parsers χωρίς βάση δεδομένων & απόρριψης ημιτελούς XML.
func TestPureParsersWithoutDatabase(t *testing.T) {
	truncatedXML := []byte(`<?xml version="1.0"?><nmaprun><host><status state="up"/>`)
	if _, err := nmap.Parse(truncatedXML, model.SourceMeta{ToolName: "nmap"}); err == nil {
		t.Fatal("αναμενόταν σφάλμα σε ημιτελές Nmap XML χωρίς </nmaprun>")
	}

	nmapBytes, err := os.ReadFile(fixturePath(t, "nmap.xml"))
	if err != nil {
		t.Fatal(err)
	}
	muts, err := nmap.Parse(nmapBytes, model.SourceMeta{ToolName: "nmap"})
	if err != nil {
		t.Fatalf("nmap.Parse απέτυχε: %v", err)
	}
	if len(muts) != 1 || len(muts[0].Nodes) == 0 {
		t.Fatal("αναμένονταν κόμβοι από το nmap.xml")
	}
}

// 2. Κεντρικός Έλεγχος Milestone 1: Εισαγωγή 3 Fixtures + Αυστηρή Idempotency (2x run = ίδιο γράφημα)
// + Διαχωρισμός HOST/VHOST + Parameterized Endpoint Samples.
func TestMilestone1FixturesIdempotencyAndViews(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	nmapRaw, _ := os.ReadFile(fixturePath(t, "nmap.xml"))
	ffufRaw, _ := os.ReadFile(fixturePath(t, "ffuf.json"))
	nucleiRaw, _ := os.ReadFile(fixturePath(t, "nuclei.jsonl"))

	// 1η Εισαγωγή όλων των 3 αρχείων.
	if _, err := eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/nmap.xml"}, nmap.Parse); err != nil {
		t.Fatalf("1ο ingest nmap: %v", err)
	}
	if _, err := eng.IngestSnapshot(ctx, ffufRaw, model.SourceMeta{ToolName: "ffuf", FilePath: "web/ffuf.json"}, ffuf.Parse); err != nil {
		t.Fatalf("1ο ingest ffuf: %v", err)
	}
	if _, err := eng.IngestStreamingJSONL(ctx, nucleiRaw, model.SourceMeta{ToolName: "nuclei", FilePath: "findings/nuclei.jsonl"}, nuclei.Parse); err != nil {
		t.Fatalf("1ο ingest nuclei: %v", err)
	}

	stats1, err := st.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Έλεγχος διαχωρισμού HOST vs VHOST:
	// 1 HOST (10.10.10.5 — ο 10.10.10.99 ήταν down) και 2 ξεχωριστά VHOSTs (api.corp.local, admin.corp.local).
	if stats1.NodesByType["HOST"] != 1 {
		t.Fatalf("αναμενόταν 1 κόμβος HOST, βρέθηκαν %d", stats1.NodesByType["HOST"])
	}
	if stats1.NodesByType["VHOST"] != 2 {
		t.Fatalf("αναμένονταν 2 κόμβοι VHOST (api & admin), βρέθηκαν %d", stats1.NodesByType["VHOST"])
	}
	// 3 ανοιχτές υπηρεσίες (22, 445, 8080 — η 3306 ήταν closed!).
	if stats1.NodesByType["SERVICE"] != 3 {
		t.Fatalf("αναμένονταν 3 ανοιχτές υπηρεσίες, βρέθηκαν %d", stats1.NodesByType["SERVICE"])
	}
	// 3 ευρήματα: 1 από Nmap NSE (smb-signing) + 2 από Nuclei (git-config, actuator-env).
	if stats1.NodesByType["FINDING"] != 3 {
		t.Fatalf("αναμένονταν 3 ευρήματα (FINDING), βρέθηκαν %d", stats1.NodesByType["FINDING"])
	}

	// Έλεγχος σύμπτυξης /api/v1/users/101 (200) & /api/v1/users/102 (500) στον ίδιο κόμβο ENDPOINT με διατήρηση samples!
	epKey := "ep:svc:host:10.10.10.5:tcp:8080:api.corp.local:GET:/api/v1/users/{int}?active&sort"
	epNode, err := st.GetNodeByCanonicalKey(ctx, epKey)
	if err != nil {
		t.Fatalf("δεν βρέθηκε ο κανονικοποιημένος κόμβος ENDPOINT (%s): %v", epKey, err)
	}
	samplesRaw, ok := epNode.Properties["samples_by_status"].(map[string]any)
	if !ok || samplesRaw["200"] == nil || samplesRaw["500"] == nil {
		t.Fatalf("χάθηκαν τα samples_by_status (200 & 500) στον κανονικοποιημένο κόμβο: %+v", epNode.Properties)
	}

	// 2η Εισαγωγή των ΙΔΙΩΝ 3 αρχείων -> Αυστηρή Idempotency!
	rNmap, err := eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/nmap.xml"}, nmap.Parse)
	if err != nil || !rNmap.SkippedDuplicate {
		t.Fatalf("αναμενόταν O(1) SkippedDuplicate στο 2ο nmap ingest (err=%v, res=%+v)", err, rNmap)
	}
	rFfuf, err := eng.IngestSnapshot(ctx, ffufRaw, model.SourceMeta{ToolName: "ffuf", FilePath: "web/ffuf.json"}, ffuf.Parse)
	if err != nil || !rFfuf.SkippedDuplicate {
		t.Fatalf("αναμενόταν O(1) SkippedDuplicate στο 2ο ffuf ingest (err=%v, res=%+v)", err, rFfuf)
	}
	rNuc, err := eng.IngestStreamingJSONL(ctx, nucleiRaw, model.SourceMeta{ToolName: "nuclei", FilePath: "findings/nuclei.jsonl"}, nuclei.Parse)
	if err != nil || !rNuc.SkippedDuplicate {
		t.Fatalf("αναμενόταν SkippedDuplicate στο 2ο nuclei ingest (err=%v, res=%+v)", err, rNuc)
	}

	stats2, err := st.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stats1.TotalNodes != stats2.TotalNodes || stats1.TotalEdges != stats2.TotalEdges || stats1.TotalEvidence != stats2.TotalEvidence {
		t.Fatalf("αλλοιώθηκε το γράφημα στη 2η εισαγωγή! πριν=%+v, μετά=%+v", stats1, stats2)
	}

	// Έλεγχος των SQLite Views (v_hosts, v_findings, v_coverage_gaps).
	hosts, err := st.ListHostSummaries(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].OpenServices != 3 {
		t.Fatalf("εσφαλμένη εικόνα στο v_hosts: err=%v, hosts=%+v", err, hosts)
	}
	findings, err := st.ListFindings(ctx)
	if err != nil || len(findings) != 3 {
		t.Fatalf("εσφαλμένη εικόνα στο v_findings: err=%v, findings=%+v", err, findings)
	}
	gaps, err := st.ListCoverageGaps(ctx)
	if err != nil || len(gaps) == 0 {
		t.Fatalf("αναμένονταν εγγραφές στο v_coverage_gaps (π.χ. ssh 22/tcp, samba 445/tcp): err=%v, gaps=%+v", err, gaps)
	}
}

// 3. Έλεγχος Streaming JSONL (last_offset): Διαβάζει μόνο τις νέες γραμμές όταν το Nuclei κάνει append!
func TestStreamingJSONLIncrementalOffset(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	fullBytes, _ := os.ReadFile(fixturePath(t, "nuclei.jsonl"))
	lines := bytes.SplitAfter(bytes.TrimSpace(fullBytes), []byte("\n"))
	if len(lines) < 2 {
		t.Fatal("το nuclei.jsonl χρειάζεται τουλάχιστον 2 γραμμές")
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
		t.Fatalf("αναμενόταν επεξεργασία %d bytes, έγιναν %d", len(part1), res1.BytesProcessed)
	}

	// Προσθήκη 2ης γραμμής στο ίδιο αρχείο (όπως κάνει live το nuclei).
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
		t.Fatalf("streaming offset απέτυχε: διαβάστηκαν %d bytes αντί μόνο των %d νέων bytes", res2.BytesProcessed, expectedDelta)
	}

	stats, _ := st.Stats(ctx)
	if stats.NodesByType["FINDING"] != 2 {
		t.Fatalf("αναμένονταν 2 ευρήματα μετά το incremental append, βρέθηκαν %d", stats.NodesByType["FINDING"])
	}
	if stats.TotalEvidence != 1 {
		t.Fatalf("αναμενόταν 1 ενιαίο evidence record για το streaming αρχείο, βρέθηκαν %d", stats.TotalEvidence)
	}
}

// 4. Έλεγχος State Precedence Lattice: Επαναληπτικό scan ΔΕΝ επιτρέπεται να σβήσει FALSE_POSITIVE αναλυτή!
func TestStatePrecedenceLatticePreventsDowngrade(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	nmapRaw, _ := os.ReadFile(fixturePath(t, "nmap.xml"))
	if _, err := eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/scan1.xml"}, nmap.Parse); err != nil {
		t.Fatal(err)
	}

	// Βρίσκουμε την ακμή HAS_FINDING και τη μαρκάρουμε χειροκίνητα ως FALSE_POSITIVE.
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
		t.Fatal("δεν βρέθηκε ακμή HAS_FINDING")
	}

	if err := eng.UpdateEdgeStatus(ctx, findingEdgeID, model.StatusFalsePositive, "Επιβεβαιώθηκε χειροκίνητα ως false positive"); err != nil {
		t.Fatalf("αποτυχία UpdateEdgeStatus: %v", err)
	}

	// Νέο Nmap scan (διαφορετικό start timestamp -> νέο SHA-256) ξαναβρίσκει το ίδιο εύρημα ως DISCOVERED!
	rescanRaw := bytes.Replace(nmapRaw, []byte(`start="1732880000"`), []byte(`start="1732899999"`), 1)
	if _, err := eng.IngestSnapshot(ctx, rescanRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/scan2.xml"}, nmap.Parse); err != nil {
		t.Fatal(err)
	}

	findings, err := st.ListFindings(ctx)
	if err != nil || len(findings) != 1 {
		t.Fatalf("αναμενόταν 1 εύρημα, βρέθηκαν: %+v", findings)
	}
	if findings[0].Status != string(model.StatusFalsePositive) {
		t.Fatalf("ΠΑΡΑΒΙΑΣΗ LATTICE: το re-scan υποβάθμισε το FALSE_POSITIVE σε %s!", findings[0].Status)
	}
	// Πρέπει όμως να έχουν καταγραφεί και τα δύο scans + η manual ενέργεια στο provenance!
	if !strings.Contains(findings[0].EvidenceSources, "scans/scan1.xml") || !strings.Contains(findings[0].EvidenceSources, "scans/scan2.xml") {
		t.Fatalf("χάθηκε το M:N provenance από το edge_evidence: %s", findings[0].EvidenceSources)
	}
}

// 5. Έλεγχος Αυτόματου Union-Find Host Merge μέσω κοινού SSH HostKey + Secret Redaction & Cycle-Safe Subgraph.
func TestDualHomedHostMergeAndSubgraphCompression(t *testing.T) {
	ctx := context.Background()
	st, eng := openTestEngine(t)

	nmapRaw, _ := os.ReadFile(fixturePath(t, "nmap.xml"))
	ffufRaw, _ := os.ReadFile(fixturePath(t, "ffuf.json"))
	_, _ = eng.IngestSnapshot(ctx, nmapRaw, model.SourceMeta{ToolName: "nmap", FilePath: "scans/eth0.xml"}, nmap.Parse)
	_, _ = eng.IngestSnapshot(ctx, ffufRaw, model.SourceMeta{ToolName: "ffuf", FilePath: "web/ffuf.json"}, ffuf.Parse)

	// Δεύτερο interface (172.16.1.5) του ίδιου μηχανήματος με το ΙΔΙΟ SSH HostKey fingerprint!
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
		t.Fatalf("ingest 2ης κάρτας δικτύου: %v", err)
	}

	stats, _ := st.Stats(ctx)
	if stats.NodesByType["HOST"] != 1 {
		t.Fatalf("αναμενόταν αυτόματο merge στον 1 κόμβο HOST λόγω κοινού SSH hostkey, βρέθηκαν %d", stats.NodesByType["HOST"])
	}

	// Προσθήκη Credential (με κύκλο σχέσεων) και έλεγχος:
	// α) v_credentials δείχνει το καθαρό password στον χρήστη,
	// β) TraceSubgraph κρύβει το password ([REDACTED:...]), δεν κολλάει σε κύκλο, και γεμίζει το omitted_summary!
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
				TargetKey:  "host:172.16.1.5", // Επίλυση μέσω alias στον αρχικό host:10.10.10.5!
				Relation:   model.RelAuthenticatesTo,
				Status:     model.StatusVerified,
				Confidence: 100,
			},
		},
	}}, model.SourceMeta{ToolName: "manual", IsManual: true, Notes: "Βρέθηκε σε PDF metadata"})
	if err != nil {
		t.Fatalf("προσθήκη credential πάνω σε merged IP alias: %v", err)
	}

	creds, err := st.ListCredentials(ctx)
	if err != nil || len(creds) != 1 || creds[0].SecretValue != "Winter2026!Secret" {
		t.Fatalf("ο χρήστης πρέπει να βλέπει το καθαρό secret στο v_credentials: %+v (err=%v)", creds, err)
	}

	sub, err := eng.TraceSubgraph(ctx, "host:10.10.10.5", 3, 8, true)
	if err != nil {
		t.Fatalf("TraceSubgraph απέτυχε: %v", err)
	}
	if len(sub.Nodes) != 8 {
		t.Fatalf("αναμενόταν σκληρό όριο 8 κόμβων, επιστράφηκαν %d", len(sub.Nodes))
	}
	if sub.OmittedSummary["endpoints_403"] == 0 {
		t.Fatalf("αναμενόταν καταγραφή των κομμένων 403 endpoints στο omitted_summary: %+v", sub.OmittedSummary)
	}

	foundRedactedCred := false
	for _, n := range sub.Nodes {
		if n.Type == model.NodeCredential {
			val, _ := n.Properties["secret_value"].(string)
			if !strings.HasPrefix(val, "[REDACTED:") {
				t.Fatalf("ΔΙΑΡΡΟΗ ΜΥΣΤΙΚΟΥ στο MCP subgraph! secret_value=%q", val)
			}
			foundRedactedCred = true
		}
	}
	if !foundRedactedCred {
		t.Fatal("το υψηλής προτεραιότητας VERIFIED credential έπρεπε να βρίσκεται μέσα στους top-8 κόμβους")
	}
}
