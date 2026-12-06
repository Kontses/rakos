package gobuster_test

import (
	"testing"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/gobuster"
)

func TestGobusterVHostAndDirParsing(t *testing.T) {
	vhostOut := []byte("===============================================================\n" +
		"Gobuster v3.6\n" +
		"[+] Url:          http://thetoppers.htb\n" +
		"[+] Wordlist:     /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt\n" +
		"===============================================================\n" +
		"Progress: 120 / 5000 (2.40%)\r\x1b[2KFound: s3.thetoppers.htb Status: 200 [Size: 145]\n" +
		"Finished\n")

	complete, matched := gobuster.LooksLikeGobuster(vhostOut, "")
	if !matched || !complete {
		t.Fatalf("expected Gobuster vhost output to match as complete (complete=%v, matched=%v)", complete, matched)
	}

	muts, err := gobuster.Parse(vhostOut, model.SourceMeta{ToolName: "gobuster"})
	if err != nil || len(muts) != 1 {
		t.Fatalf("gobuster.Parse failed: %v", err)
	}

	foundS3VHost := false
	for _, n := range muts[0].Nodes {
		if n.Type == model.NodeVHost && n.Label == "s3.thetoppers.htb" {
			foundS3VHost = true
		}
	}
	if !foundS3VHost {
		t.Fatalf("s3.thetoppers.htb VHost was not extracted: %+v", muts[0].Nodes)
	}

	// Έλεγχος Gobuster dir mode με parameterization (/users/101 & /users/102 -> 1 ENDPOINT)
	dirOut := []byte("/users/101            (Status: 200) [Size: 512]\n" +
		"/users/102            (Status: 200) [Size: 518]\n" +
		"/missing              (Status: 404) [Size: 120]\n")

	dirMuts, err := gobuster.Parse(dirOut, model.SourceMeta{
		ToolName:    "gobuster",
		CommandLine: "gobuster dir -u http://10.129.179.48 -w common.txt -o recon/gb.txt",
	})
	if err != nil || len(dirMuts) != 1 {
		t.Fatalf("gobuster dir parse failed: %v", err)
	}

	epCnt := 0
	for _, n := range dirMuts[0].Nodes {
		if n.Type == model.NodeEndpoint {
			epCnt++
		}
	}
	if epCnt != 1 {
		t.Fatalf("expected parameterized paths collapsed into 1 ENDPOINT (and 404 ignored), got %d", epCnt)
	}
}
