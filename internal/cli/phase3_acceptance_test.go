package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kontses/rakos/internal/cli"
	"github.com/Kontses/rakos/internal/engine"
)

func TestThreePivotSessionAcceptanceWithoutManualAddOrAttach(t *testing.T) {
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "engagement.db")
	_ = runCLI(t, dbPath, "init", wsDir)

	// 1. Hop 1: Linux Pivot (10.10.11.5 <-> 172.16.1.5/24) μέσω `ip -br a` + `rakos pivot scan --from-file --apply`
	linuxIPA := strings.Join([]string{
		"lo               UNKNOWN        127.0.0.1/8",
		"eth0             UP             10.10.11.5/24",
		"eth1             UP             172.16.1.5/24",
	}, "\n")
	fLinux := filepath.Join(wsDir, "loot", "pivot1_ip_a.txt")
	_ = os.WriteFile(fLinux, []byte(linuxIPA), 0o600)
	runCLI(t, dbPath, "pivot", "scan", "--from-file", fLinux, "--via", "10.10.11.5", "--tool", "ligolo-ng", "--apply")

	// 2. Hop 2: Windows SOCKS Pivot (172.16.1.10 <-> 172.16.2.10/24) μέσω `ipconfig`
	win1IPCfg := strings.Join([]string{
		"Ethernet adapter Ethernet0:",
		"   IPv4 Address. . . . . . . . . . . : 172.16.1.10",
		"   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
		"Ethernet adapter InternalNIC:",
		"   IPv4 Address. . . . . . . . . . . : 172.16.2.10",
		"   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
	}, "\n")
	fWin1 := filepath.Join(wsDir, "loot", "pivot2_ipconfig.txt")
	_ = os.WriteFile(fWin1, []byte(win1IPCfg), 0o600)
	runCLI(t, dbPath, "pivot", "scan", "--from-file", fWin1, "--via", "172.16.1.10", "--tool", "chisel", "--proxy", "socks5://127.0.0.1:1080", "--apply")

	// 3. Hop 3: PIVOTWIN10 (172.16.2.20 <-> 10.200.50.20/24) -> οδηγεί στο subnet του DC (10.200.50.10)
	win2IPCfg := strings.Join([]string{
		"Ethernet adapter CorpLAN:",
		"   IPv4 Address. . . . . . . . . . . : 172.16.2.20",
		"   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
		"Ethernet adapter Tier0DCNet:",
		"   IPv4 Address. . . . . . . . . . . : 10.200.50.20",
		"   Subnet Mask . . . . . . . . . . . : 255.255.255.0",
	}, "\n")
	fWin2 := filepath.Join(wsDir, "loot", "pivot3_ipconfig.txt")
	_ = os.WriteFile(fWin2, []byte(win2IPCfg), 0o600)
	runCLI(t, dbPath, "pivot", "scan", "--from-file", fWin2, "--via", "172.16.2.20", "--tool", "chisel", "--proxy", "socks5://127.0.0.1:1081", "--apply")

	// 4. Επαλήθευση πλήρους 3-hop αλυσίδας μέσω `rakos route 10.200.50.10 --json`
	routeRaw := runCLI(t, dbPath, "route", "10.200.50.10", "--json")
	var plan engine.RoutePlan
	if err := json.Unmarshal([]byte(routeRaw), &plan); err != nil {
		t.Fatalf("unmarshal route plan: %v", err)
	}
	if len(plan.Hops) != 3 {
		t.Fatalf("expected 3 multi-hop pivots to DC 10.200.50.10, got %d: %+v", len(plan.Hops), plan)
	}
	if plan.Hops[0].ViaHost != "10.10.11.5" || plan.Hops[1].ViaHost != "172.16.1.10" || plan.Hops[2].ViaHost != "172.16.2.20" {
		t.Fatalf("unexpected multi-hop order: %+v", plan.Hops)
	}
	if len(plan.ProxychainsEntries) != 2 || !strings.Contains(plan.RecommendedNmap, "proxychains4 -q nmap --unprivileged") {
		t.Fatalf("expected chained proxychains entries and --unprivileged nmap command: %+v", plan)
	}

	// 5. Εκτέλεση `rakos run --` που παράγει NetExec stdout στον DC (10.200.50.10) + εκτυπώνει flag & net use!
	dcSessionOut := strings.Join([]string{
		"SMB         10.200.50.10    445    DC01             [*] Windows Server 2022 (name:DC01) (domain:corp.local)",
		"SMB         10.200.50.10    445    DC01             [+] corp.local\\Administrator:DomainAdmin2026! (Pwn3d!)",
		"net use \\\\10.200.50.10\\C$ DomainAdmin2026! /user:corp.local\\Administrator",
		"C:\\Users\\Administrator\\Desktop\\root.txt:",
		"9f86d081884c7d659a2feaa0c55ad015",
	}, "\n")

	var cmdArgs []string
	if runtime.GOOS == "windows" {
		tmpScript := filepath.Join(wsDir, "sim_dc.txt")
		_ = os.WriteFile(tmpScript, []byte(dcSessionOut+"\r\n"), 0o600)
		cmdArgs = []string{"run", "--", "cmd", "/c", "type", tmpScript}
	} else {
		tmpScript := filepath.Join(wsDir, "sim_dc.txt")
		_ = os.WriteFile(tmpScript, []byte(dcSessionOut+"\n"), 0o600)
		cmdArgs = []string{"run", "--", "cat", tmpScript}
	}

	var outBuf, errBuf bytes.Buffer
	app := cli.NewApp(&outBuf, &errBuf)
	if err := app.Run(context.Background(), append([]string{"--db", dbPath}, cmdArgs...)); err != nil {
		t.Fatalf("rakos run DC session failed: %v (stderr: %s)", err, errBuf.String())
	}

	// 6. Έλεγχος `rakos suggest` & `rakos accept --all --target 10.200.50.10`
	sugOut := runCLI(t, dbPath, "suggest")
	if !strings.Contains(sugOut, "flag") {
		t.Fatalf("expected flag suggestion in review queue:\n%s", sugOut)
	}

	runCLI(t, dbPath, "accept", "--all", "--target", "10.200.50.10")

	// 7. Τελική επαλήθευση πλήρους γράφου (hosts, services, creds, 3-hop pivots, VERIFIED flag finding)
	hostsOut := runCLI(t, dbPath, "hosts")
	for _, wantIP := range []string{"10.10.11.5", "172.16.1.10", "172.16.2.20", "10.200.50.10"} {
		if !strings.Contains(hostsOut, wantIP) {
			t.Fatalf("missing expected host %s in final graph:\n%s", wantIP, hostsOut)
		}
	}

	pivotsOut := runCLI(t, dbPath, "pivots")
	if !strings.Contains(pivotsOut, "10.200.50.0/24") {
		t.Fatalf("missing Tier0 subnet in pivots:\n%s", pivotsOut)
	}

	findingsOut := runCLI(t, dbPath, "findings", "--status", "VERIFIED")
	if !strings.Contains(findingsOut, "Captured Flag") {
		t.Fatalf("expected VERIFIED Captured Flag finding after accepting suggestion:\n%s", findingsOut)
	}
}
