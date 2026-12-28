package kerbrute_test

import (
	"testing"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/kerbrute"
)

func TestKerbruteParserUsersLoginsAndASREP(t *testing.T) {
	sample := "\x1b[32m2026/12/28 01:20:01 >  Using KDC(s):\x1b[0m\n" +
		"2026/12/28 01:20:01 >  \t10.10.10.10:88\n" +
		"2026/12/28 01:20:02 >  [+] VALID USERNAME:\t jdoe@CORP.LOCAL\n" +
		"2026/12/28 01:20:03 >  [+] VALID LOGIN:\t svc_backup@corp.local:Backup2026!\n" +
		"2026/12/28 01:20:04 >  [+] VALID LOGIN WITH HASH:\t admin@corp.local:8846f7eaee8fb117ad06bdd830b7586c\n" +
		"2026/12/28 01:20:05 >  [!] roastme@corp.local - ASREP-roastable! (hash: $krb5asrep$23$roastme@CORP.LOCAL:abcdef012345)\n"

	// Χωρίς το τελικό "Done!", όταν υπάρχει το banner "Using KDC(s):", πρέπει να θεωρείται incomplete.
	if comp, matched := kerbrute.LooksLikeKerbrute([]byte(sample), ""); comp || !matched {
		t.Fatalf("expected incomplete kerbrute run to report (false, true), got (%v, %v)", comp, matched)
	}

	full := sample + "2026/12/28 01:20:06 >  Done! Tested 45 usernames in 1.2 seconds\n"
	if comp, matched := kerbrute.LooksLikeKerbrute([]byte(full), ""); !comp || !matched {
		t.Fatalf("expected completed kerbrute run to report (true, true), got (%v, %v)", comp, matched)
	}

	muts, err := kerbrute.Parse([]byte(full), model.SourceMeta{ToolName: "kerbrute"})
	if err != nil || len(muts) != 1 {
		t.Fatalf("kerbrute.Parse failed: %v", err)
	}

	counts := make(map[model.NodeType]int)
	for _, n := range muts[0].Nodes {
		counts[n.Type]++
	}
	if counts[model.NodeHost] != 1 || counts[model.NodeService] != 1 {
		t.Fatalf("expected 1 KDC host & 1 kerberos service, got %+v", counts)
	}
	if counts[model.NodeIdentity] != 4 {
		t.Fatalf("expected 4 discovered identities, got %d", counts[model.NodeIdentity])
	}
	if counts[model.NodeSecret] != 3 {
		t.Fatalf("expected 3 secrets (password, ntlm_hash, krb5asrep_hash), got %d", counts[model.NodeSecret])
	}
	if counts[model.NodeFinding] != 1 {
		t.Fatalf("expected 1 AS-REP finding, got %d", counts[model.NodeFinding])
	}
}
