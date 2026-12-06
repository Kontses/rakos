package s3_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/s3"
)

func TestS3ParserZeroBloatAndPrioritizedSamples(t *testing.T) {
	// Δημιουργία εξόδου aws s3 ls με 30 εικόνες και 2 κρίσιμα αρχεία (.htaccess, index.php).
	// Επιβεβαιώνουμε ότι δημιουργείται 1 μόνο ENDPOINT node (όχι 32 OBJECT nodes) και ότι τα κρίσιμα αρχεία μπαίνουν πρώτα στο sample_objects.
	var sb strings.Builder
	sb.WriteString("                           PRE images/\n")
	for i := 1; i <= 30; i++ {
		sb.WriteString(fmt.Sprintf("2026-12-07 00:01:02      45000 images/photo_%02d.jpg\n", i))
	}
	sb.WriteString("2026-12-07 00:01:05        192 .htaccess\n")
	sb.WriteString("2026-12-07 00:01:06      11322 index.php\n")

	meta := model.SourceMeta{
		ToolName:    "s3",
		CommandLine: "aws s3 ls s3://thetoppers.htb --endpoint-url http://s3.thetoppers.htb --no-sign-request",
	}

	muts, err := s3.Parse([]byte(sb.String()), meta)
	if err != nil {
		t.Fatalf("s3.Parse failed: %v", err)
	}
	if len(muts) != 1 {
		t.Fatalf("expected 1 GraphMutation batch, got %d", len(muts))
	}

	endpointCnt := 0
	hasAnonFinding := false
	var bucketProps map[string]any
	for _, n := range muts[0].Nodes {
		if n.Type == model.NodeEndpoint {
			endpointCnt++
			bucketProps = n.Properties
		}
		if n.Type == model.NodeFinding && strings.Contains(n.CanonicalKey, "s3-anonymous-list") {
			hasAnonFinding = true
		}
	}

	if endpointCnt != 1 {
		t.Fatalf("expected strictly 1 ENDPOINT node for the bucket (zero bloat), got %d", endpointCnt)
	}
	if !hasAnonFinding {
		t.Fatal("expected automatic s3-anonymous-list MISCONFIG finding when --no-sign-request is used")
	}

	samples, ok := bucketProps["sample_objects"].([]string)
	if !ok || len(samples) != 20 {
		t.Fatalf("expected bounded 20 sample_objects, got %v", bucketProps["sample_objects"])
	}
	if samples[0] != "index.php" || samples[1] != ".htaccess" {
		t.Fatalf("expected high-interest files (index.php, .htaccess) prioritized first, got: %v", samples[:4])
	}
}

func TestS3AnonymousUploadEscalatesToCriticalVuln(t *testing.T) {
	raw := []byte("upload: exploits/shell.php to s3://thetoppers.htb/shell.php\n")
	meta := model.SourceMeta{
		ToolName:    "s3",
		CommandLine: "aws s3 cp exploits/shell.php s3://thetoppers.htb/shell.php --endpoint-url http://s3.thetoppers.htb --no-sign-request",
	}

	muts, err := s3.Parse(raw, meta)
	if err != nil {
		t.Fatalf("s3.Parse upload failed: %v", err)
	}

	foundCrit := false
	for _, n := range muts[0].Nodes {
		if n.Type == model.NodeFinding && strings.Contains(n.CanonicalKey, "s3-anonymous-write") {
			if n.Properties["severity"] == "critical" && n.Properties["category"] == "VULN" {
				foundCrit = true
			}
		}
	}
	if !foundCrit {
		t.Fatalf("expected CRITICAL VULN finding on anonymous .php upload to S3, nodes: %+v", muts[0].Nodes)
	}
}

func TestS3XMLAndLocalStackDetection(t *testing.T) {
	xmlResp := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>thetoppers.htb</Name>
  <Contents><Key>index.php</Key><Size>11322</Size></Contents>
</ListBucketResult>`)

	complete, matched := s3.LooksLikeS3(xmlResp, "curl -s http://s3.thetoppers.htb/")
	if !matched || !complete {
		t.Fatalf("expected complete match on ListBucketResult XML, got complete=%v matched=%v", complete, matched)
	}

	muts, err := s3.Parse(xmlResp, model.SourceMeta{
		ToolName:    "s3",
		CommandLine: "curl -s http://s3.thetoppers.htb/",
	})
	if err != nil || len(muts) == 0 {
		t.Fatalf("expected mutations from S3 XML, err=%v", err)
	}

	localstackHealth := []byte(`{"services": {"s3": "running"}, "version": "1.4.0"}`)
	lsComplete, lsMatched := s3.LooksLikeS3(localstackHealth, "curl -s http://s3.thetoppers.htb/health")
	if !lsMatched || !lsComplete {
		t.Fatal("expected LocalStack health JSON to be recognized")
	}
}
