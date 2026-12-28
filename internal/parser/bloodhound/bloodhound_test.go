package bloodhound_test

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/parser/bloodhound"
)

func TestBloodHoundUsersComputersAndZipArchive(t *testing.T) {
	// Προσθήκη UTF-8 BOM στην αρχή όπως παράγει συχνά το SharpHound σε Windows.
	usersJSON := "\xef\xbb\xbf" + `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-100-1101",
      "Properties": {
        "name": "SVC_SQL@CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "samaccountname": "svc_sql",
        "enabled": true,
        "hasspn": true,
        "serviceprincipalnames": ["MSSQLSvc/db01.corp.local:1433"],
        "admincount": true
      }
    },
    {
      "ObjectIdentifier": "S-1-5-21-100-1102",
      "Properties": {
        "name": "JSMITH@CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "samaccountname": "jsmith",
        "enabled": true,
        "dontreqpreauth": true,
        "description": "Temp password set to Welcome2026!"
      }
    },
    {
      "ObjectIdentifier": "S-1-5-21-100-502",
      "Properties": {
        "name": "KRBTGT@CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "samaccountname": "krbtgt",
        "enabled": true,
        "hasspn": true,
        "description": "Key Distribution Center Service Account"
      }
    },
    {
      "ObjectIdentifier": "S-1-5-21-100-1199",
      "Properties": {
        "name": "OLD_ADMIN@CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "samaccountname": "old_admin",
        "enabled": false,
        "hasspn": true
      }
    }
  ],
  "meta": { "type": "users", "count": 4, "version": 5 }
}`

	computersJSON := `{
  "data": [
    {
      "ObjectIdentifier": "S-1-5-21-100-1000",
      "PrimaryGroupSID": "S-1-5-21-100-516",
      "Properties": {
        "name": "DC01.CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "enabled": true,
        "unconstraineddelegation": true,
        "operatingsystem": "Windows Server 2022"
      }
    },
    {
      "ObjectIdentifier": "S-1-5-21-100-1201",
      "PrimaryGroupSID": "S-1-5-21-100-515",
      "Properties": {
        "name": "APP01.CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "enabled": true,
        "unconstraineddelegation": true,
        "operatingsystem": "Windows Server 2019"
      }
    },
    {
      "ObjectIdentifier": "S-1-5-21-100-1202",
      "PrimaryGroupSID": "S-1-5-21-100-515",
      "Properties": {
        "name": "WEB01.CORP.LOCAL",
        "domain": "CORP.LOCAL",
        "enabled": true,
        "allowedtodelegate": ["cifs/dc01.corp.local"]
      }
    }
  ],
  "meta": { "type": "computers", "count": 3, "version": 5 }
}`

	if !bloodhound.LooksLikeBloodHoundJSON([]byte(usersJSON)) {
		t.Fatal("expected LooksLikeBloodHoundJSON to accept UTF-8 BOM users.json")
	}

	// Δημιουργία ZIP bundle όπως το `bloodhound-python -c All --zip`.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	f1, _ := zw.Create("20261228_users.json")
	_, _ = f1.Write([]byte(usersJSON))
	f2, _ := zw.Create("20261228_computers.json")
	_, _ = f2.Write([]byte(computersJSON))
	_ = zw.Close()
	zipBytes := zipBuf.Bytes()

	// Έλεγχος μισογραμμένου ZIP (πρέπει να επιστρέφει complete=false, matched=true ώστε το rakos watch να περιμένει).
	compPartial, matchPartial := bloodhound.InspectBloodHoundZip("20261228_bloodhound.zip", zipBytes[:len(zipBytes)/2])
	if compPartial || !matchPartial {
		t.Fatalf("expected incomplete zip to report (false, true), got (%v, %v)", compPartial, matchPartial)
	}

	compFull, matchFull := bloodhound.InspectBloodHoundZip("20261228_bloodhound.zip", zipBytes)
	if !compFull || !matchFull {
		t.Fatalf("expected complete zip to report (true, true), got (%v, %v)", compFull, matchFull)
	}

	muts, err := bloodhound.Parse(zipBytes, model.SourceMeta{ToolName: "bloodhound"})
	if err != nil || len(muts) != 1 {
		t.Fatalf("Parse failed: %v", err)
	}
	mut := muts[0]

	nodesByKey := make(map[string]model.NodeInput)
	var findingLabels []string
	for _, n := range mut.Nodes {
		nodesByKey[n.CanonicalKey] = n
		if n.Type == model.NodeFinding {
			findingLabels = append(findingLabels, n.Label)
		}
	}

	// Επαλήθευση ότι εξαιρέθηκαν ο disabled old_admin και το krbtgt από Kerberoasting.
	if _, exists := nodesByKey["ident:corp.local:old_admin"]; exists {
		t.Fatal("disabled user old_admin must not be imported")
	}
	joinedFindings := strings.Join(findingLabels, " | ")
	if strings.Contains(strings.ToLower(joinedFindings), "krbtgt") {
		t.Fatalf("krbtgt must not trigger Kerberoastable finding: %s", joinedFindings)
	}
	if strings.Contains(strings.ToLower(joinedFindings), "dc01.corp.local") {
		t.Fatalf("Domain Controller (-516) must not trigger non-DC Unconstrained Delegation finding: %s", joinedFindings)
	}

	for _, want := range []string{
		"Kerberoastable Account: corp.local\\svc_sql",
		"AS-REP Roastable Account (UF_DONT_REQUIRE_PREAUTH): corp.local\\jsmith",
		"Potential Credential/Note in AD Description: corp.local\\jsmith",
		"Unconstrained Delegation on Computer: app01.corp.local",
		"Constrained Delegation on Computer: web01.corp.local",
	} {
		if !strings.Contains(joinedFindings, want) {
			t.Fatalf("missing expected BloodHound finding %q in: %s", want, joinedFindings)
		}
	}
}
