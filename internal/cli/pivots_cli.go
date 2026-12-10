package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
)

// DiscoveredInterfaceNIC περιγράφει μια IPv4 διεύθυνση/υποδίκτυο που βρέθηκε είτε τοπικά είτε σε ipconfig / ip a αρχείο.
type DiscoveredInterfaceNIC struct {
	InterfaceName string `json:"interface"`
	IP            string `json:"ip"`
	CIDR          string `json:"cidr"`
	IsTunnel      bool   `json:"is_tunnel"`
}

// DiscoveredProxyEntry περιγράφει έναν SOCKS/HTTP proxy από proxychains.conf και την κατάσταση υγείας του.
type DiscoveredProxyEntry struct {
	Proto   string `json:"proto"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Healthy bool   `json:"healthy"`
	Source  string `json:"source"`
}

// PivotScanReport επιστρέφει τα ευρήματα του `rakos pivot scan`.
type PivotScanReport struct {
	Mode          string                   `json:"mode"` // "local" ή "file"
	SourceFile    string                   `json:"source_file,omitempty"`
	Interfaces    []DiscoveredInterfaceNIC `json:"interfaces,omitempty"`
	Proxies       []DiscoveredProxyEntry   `json:"proxies,omitempty"`
	AppliedRoutes []string                 `json:"applied_routes,omitempty"`
	MergedHost    string                   `json:"merged_host,omitempty"`
}

var (
	// Linux `ip a` / `ip -br a`: π.χ. "inet 172.16.10.5/24" ή "eth1             UP             172.16.10.5/24"
	ipAddrCIDRRegex = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\b`)
	ipBrLineRegex   = regexp.MustCompile(`^([a-zA-Z0-9_.:@-]+)\s+(?:UP|UNKNOWN|DOWN)\s+(.*)$`)
	ipFullHdrRegex  = regexp.MustCompile(`^\d+:\s+([a-zA-Z0-9_.:@-]+):`)

	// Windows `ipconfig`: "IPv4 Address. . . . : 172.16.10.10" + "Subnet Mask . . . : 255.255.255.0"
	winIPv4Regex = regexp.MustCompile(`(?i)IPv4[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})`)
	winMaskRegex = regexp.MustCompile(`(?i)Subnet Mask[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})`)
	winHdrRegex  = regexp.MustCompile(`(?i)adapter\s+([^:]+):`)

	// Proxychains γραμμή: "socks5 127.0.0.1 1080" ή "socks4 127.0.0.1 9050"
	proxychainsLineRegex = regexp.MustCompile(`^(socks5|socks4|http)\s+(\S+)\s+(\d+)`)
)

// cmdRoute εκτυπώνει την πλήρη multi-hop αλυσίδα και τις έτοιμες εντολές proxychains/nmap/nxc για έναν στόχο.
func (a *App) cmdRoute(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("route", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output route plan in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	} else {
		target = TargetOrEnv("")
	}
	if strings.TrimSpace(target) == "" {
		return errors.New("usage: rakos route <target_ip_or_vhost> [--json]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	plan, err := eng.ResolveRouteToTarget(ctx, target)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(a.Out, plan)
	}

	fmt.Fprintf(a.Out, "=== Route Plan for %s (%s) ===\n", plan.Target, plan.TargetIP)
	fmt.Fprintf(a.Out, "Chain : %s\n", plan.ChainSummary)
	if len(plan.Hops) > 0 {
		fmt.Fprintln(a.Out, "\nMulti-Hop Pivot Breakdown:")
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  HOP\tSUBNET\tVIA_HOST\tDUAL_HOMED_IPS\tTOOL\tTUNNEL_OR_PROXY\tSTATUS")
		for _, h := range plan.Hops {
			tunOrProxy := h.Interface
			if tunOrProxy == "" {
				tunOrProxy = h.ProxyURL
			}
			fmt.Fprintf(tw, "  #%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
				h.HopNumber, h.SubnetCIDR, h.ViaHost,
				dashIfEmpty(strings.Join(h.ViaHostIPs, ",")),
				dashIfEmpty(h.Tool), dashIfEmpty(tunOrProxy), dashIfEmpty(h.TunnelStatus))
		}
		_ = tw.Flush()
	}

	if len(plan.TunnelWarnings) > 0 {
		fmt.Fprintln(a.Out, "\n[!] Stale / Dead Ephemeral Tunnel Warning:")
		for _, w := range plan.TunnelWarnings {
			fmt.Fprintf(a.Out, "  ! %s\n", w)
		}
	}

	if len(plan.ProxychainsEntries) > 0 {
		fmt.Fprintln(a.Out, "\nProxychains [ProxyList] Chain:")
		for _, pe := range plan.ProxychainsEntries {
			fmt.Fprintf(a.Out, "  %s\n", pe)
		}
	}

	fmt.Fprintln(a.Out, "\nReady-to-Run Commands:")
	fmt.Fprintf(a.Out, "  %s\n", plan.RecommendedNmap)
	fmt.Fprintf(a.Out, "  %s\n", plan.RecommendedNXC)
	return nil
}

// cmdPivotDispatcher διαχειρίζεται το `rakos pivot <scan|add|list|route|clear-tunnel>`.
func (a *App) cmdPivotDispatcher(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		return a.cmdPivots(ctx, dbPath, args[minInt(len(args), 1):])
	}
	switch strings.ToLower(args[0]) {
	case "scan":
		return a.cmdPivotScan(ctx, dbPath, args[1:])
	case "add":
		return a.cmdAddPivot(ctx, dbPath, args[1:])
	case "route":
		return a.cmdRoute(ctx, dbPath, args[1:])
	case "clear-tunnel", "clear-session", "down":
		return a.cmdPivotClearTunnel(ctx, dbPath, args[1:])
	default:
		return fmt.Errorf("unknown pivot subcommand %q (available: scan, add, list, route, clear-tunnel)", args[0])
	}
}

func (a *App) cmdPivotClearTunnel(ctx context.Context, dbPath string, args []string) error {
	target := "all"
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		target = strings.TrimSpace(args[0])
	}
	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	cleared, err := eng.ClearPivotTunnelSession(ctx, target)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Cleared ephemeral tunnel bindings on %d pivot route(s) (permanent subnet topology preserved).\n", cleared)
	return nil
}

// cmdPivotScan εκτελεί είτε τοπική ανίχνευση tunnel interfaces & proxychains SOCKS health,
// είτε ανάλυση εξόδου `ip a` / `ip -br a` / `ipconfig` ενός dual-homed pivot host (--from-file).
func (a *App) cmdPivotScan(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("pivot scan", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	fromFile := fs.String("from-file", "", "parse saved 'ip a' / 'ip -br a' / 'ipconfig' output from a pivot host")
	viaHost := fs.String("via", "", "known IP of the pivot host (used with --from-file or --apply)")
	tool := fs.String("tool", "ligolo-ng", "tunneling tool name when --apply is set (ligolo-ng, chisel, ssh)")
	proxy := fs.String("proxy", "", "optional SOCKS proxy URL to associate when --apply is set")
	apply := fs.Bool("apply", false, "automatically commit discovered dual-homed IPs and internal subnets to engagement.db")
	asJSON := fs.Bool("json", false, "output scan results in JSON format")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	var rep PivotScanReport
	if strings.TrimSpace(*fromFile) != "" {
		raw, err := os.ReadFile(*fromFile)
		if err != nil {
			return fmt.Errorf("read interface file %s: %w", *fromFile, err)
		}
		rep.Mode = "file"
		rep.SourceFile = filepath.ToSlash(*fromFile)
		rep.Interfaces = ParseNetworkInterfacesOutput(string(raw))
	} else {
		rep.Mode = "local"
		rep.Interfaces = scanLocalTunnelInterfaces()
		rep.Proxies = scanLocalProxychainsAndListeners()
	}

	if *apply && len(rep.Interfaces) > 0 {
		st, eng, err := openEngine(dbPath)
		if err != nil {
			return err
		}
		defer st.Close()

		// Προσδιορισμός της κύριας (known) IP του pivot host
		primaryVia := strings.TrimSpace(*viaHost)
		if primaryVia == "" && rep.Mode == "file" {
			// Αν μία από τις IPs του αρχείου υπάρχει ήδη στον γράφο ως HOST, την επιλέγουμε αυτόματα ως primary!
			for _, nic := range rep.Interfaces {
				if _, gErr := st.GetNodeByCanonicalKey(ctx, canon.HostKey(nic.IP)); gErr == nil {
					primaryVia = nic.IP
					break
				}
			}
			if primaryVia == "" {
				primaryVia = TargetOrEnv("")
			}
			if primaryVia == "" && len(rep.Interfaces) > 0 {
				primaryVia = rep.Interfaces[0].IP
			}
		}

		if rep.Mode == "file" && primaryVia != "" {
			// Ensure primary host exists & merge/attach όλες τις dual-homed IPs πάνω στον ίδιο HOST κόμβο!
			for _, nic := range rep.Interfaces {
				if nic.IP != primaryVia {
					if mErr := eng.AttachHostIPAlias(ctx, primaryVia, nic.IP); mErr == nil {
						rep.MergedHost = primaryVia
					}
				}
			}
			// Για κάθε εσωτερικό subnet που ΔΕΝ περιέχει την primary (εξωτερική) IP, δημιουργούμε REACHABLE_VIA route!
			primParsed := net.ParseIP(primaryVia)
			for _, nic := range rep.Interfaces {
				_, ipNet, pErr := net.ParseCIDR(nic.CIDR)
				if pErr != nil {
					continue
				}
				if primParsed != nil && ipNet.Contains(primParsed) {
					continue
				}
				if _, rErr := eng.AddPivotRoute(ctx, engine.PivotSpec{
					SubnetCIDR: nic.CIDR,
					ViaHostRef: primaryVia,
					Tool:       *tool,
					ProxyURL:   *proxy,
					Notes:      "Auto-discovered via rakos pivot scan --from-file " + rep.SourceFile,
				}); rErr == nil {
					rep.AppliedRoutes = append(rep.AppliedRoutes, fmt.Sprintf("%s via %s", nic.CIDR, primaryVia))
				}
			}
		} else if rep.Mode == "local" {
			effVia := TargetOrEnv(*viaHost)
			for _, nic := range rep.Interfaces {
				if !nic.IsTunnel {
					continue
				}
				gw := effVia
				if gw == "" {
					gw = nic.IP
				}
				if _, rErr := eng.AddPivotRoute(ctx, engine.PivotSpec{
					SubnetCIDR: nic.CIDR,
					ViaHostRef: gw,
					Tool:       *tool,
					Interface:  nic.InterfaceName,
					ProxyURL:   *proxy,
					Notes:      "Auto-discovered local tunnel interface " + nic.InterfaceName,
				}); rErr == nil {
					rep.AppliedRoutes = append(rep.AppliedRoutes, fmt.Sprintf("%s via %s (%s)", nic.CIDR, gw, nic.InterfaceName))
				}
			}
		}
	}

	if *asJSON {
		return writeJSON(a.Out, rep)
	}

	fmt.Fprintf(a.Out, "=== Rakos Pivot Scan (%s) ===\n", rep.Mode)
	if len(rep.Interfaces) == 0 {
		fmt.Fprintln(a.Out, "  (No non-loopback / tunnel IPv4 interfaces detected)")
	} else {
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  INTERFACE\tIP\tSUBNET_CIDR\tTUNNEL")
		for _, nic := range rep.Interfaces {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%v\n", dashIfEmpty(nic.InterfaceName), nic.IP, nic.CIDR, nic.IsTunnel)
		}
		_ = tw.Flush()
	}

	if len(rep.Proxies) > 0 {
		fmt.Fprintln(a.Out, "\nLocal SOCKS / HTTP Proxies:")
		tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  PROTO\tENDPOINT\tSTATUS\tSOURCE")
		for _, p := range rep.Proxies {
			st := "DOWN"
			if p.Healthy {
				st = "HEALTHY"
			}
			fmt.Fprintf(tw, "  %s\t%s:%d\t%s\t%s\n", p.Proto, p.Host, p.Port, st, p.Source)
		}
		_ = tw.Flush()
	}

	if len(rep.AppliedRoutes) > 0 {
		fmt.Fprintln(a.Out, "\nApplied to Graph:")
		if rep.MergedHost != "" {
			fmt.Fprintf(a.Out, "  [+] Dual-homed interfaces merged into HOST %s\n", rep.MergedHost)
		}
		for _, ar := range rep.AppliedRoutes {
			fmt.Fprintf(a.Out, "  [+] Pivot route registered: %s\n", ar)
		}
	} else if !*apply && len(rep.Interfaces) > 0 {
		fmt.Fprintln(a.Out, "\nTip: pass --apply (and optionally --via <gateway_ip>) to commit discovered routes into engagement.db.")
	}
	return nil
}

// ParseNetworkInterfacesOutput αναλύει κείμενο από Linux (`ip a`, `ip -br a`) και Windows (`ipconfig`),
// εξάγοντας όλες τις non-loopback IPv4 διευθύνσεις και τα αντίστοιχα normalized CIDRs τους.
func ParseNetworkInterfacesOutput(text string) []DiscoveredInterfaceNIC {
	var out []DiscoveredInterfaceNIC
	seen := make(map[string]bool)

	addNIC := func(ifName, ipStr string, prefix int) {
		parsed := net.ParseIP(ipStr)
		if parsed == nil || parsed.IsLoopback() || parsed.To4() == nil {
			return
		}
		if strings.HasPrefix(ipStr, "169.254.") {
			return
		}
		if prefix <= 0 || prefix > 32 {
			prefix = 24
		}
		_, ipNet, err := net.ParseCIDR(fmt.Sprintf("%s/%d", ipStr, prefix))
		if err != nil {
			return
		}
		normCIDR := ipNet.String()
		key := ipStr + "|" + normCIDR
		if seen[key] {
			return
		}
		seen[key] = true
		cleanIf := strings.TrimSuffix(strings.TrimSpace(ifName), ":")
		if idx := strings.IndexByte(cleanIf, '@'); idx > 0 {
			cleanIf = cleanIf[:idx]
		}
		out = append(out, DiscoveredInterfaceNIC{
			InterfaceName: cleanIf,
			IP:            ipStr,
			CIDR:          normCIDR,
			IsTunnel:      looksLikeTunnelInterface(cleanIf),
		})
	}

	curIf := ""
	pendingWinIP := ""

	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// 1. Linux `ip a` header ("2: eth0: <BROADCAST...")
		if m := ipFullHdrRegex.FindStringSubmatch(line); m != nil {
			curIf = m[1]
		}
		// 2. Windows `ipconfig` adapter header
		if m := winHdrRegex.FindStringSubmatch(line); m != nil {
			curIf = strings.TrimSpace(m[1])
			pendingWinIP = ""
			continue
		}
		// 3. Linux `ip -br a` γραμμή ("eth1  UP  172.16.1.5/24 ...")
		if m := ipBrLineRegex.FindStringSubmatch(line); m != nil {
			ifName := m[1]
			for _, cm := range ipAddrCIDRRegex.FindAllStringSubmatch(m[2], -1) {
				pfx, _ := strconv.Atoi(cm[2])
				addNIC(ifName, cm[1], pfx)
			}
			continue
		}
		// 4. Linux `inet 172.16.1.5/24` γραμμή
		if strings.HasPrefix(line, "inet ") {
			if cm := ipAddrCIDRRegex.FindStringSubmatch(line); cm != nil {
				pfx, _ := strconv.Atoi(cm[2])
				addNIC(curIf, cm[1], pfx)
				continue
			}
		}
		// 5. Windows IPv4 + Subnet Mask ζεύγος
		if wm := winIPv4Regex.FindStringSubmatch(line); wm != nil {
			pendingWinIP = wm[1]
			continue
		}
		if pendingWinIP != "" {
			if mm := winMaskRegex.FindStringSubmatch(line); mm != nil {
				ones := maskStringToPrefix(mm[1])
				addNIC(curIf, pendingWinIP, ones)
				pendingWinIP = ""
				continue
			}
		}
	}

	if pendingWinIP != "" {
		addNIC(curIf, pendingWinIP, 24)
	}
	return out
}

func maskStringToPrefix(maskStr string) int {
	ip := net.ParseIP(strings.TrimSpace(maskStr))
	if ip == nil {
		return 24
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return 24
	}
	ones, _ := net.IPv4Mask(ip4[0], ip4[1], ip4[2], ip4[3]).Size()
	if ones <= 0 {
		return 24
	}
	return ones
}

func looksLikeTunnelInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, pfx := range []string{"tun", "tap", "ligolo", "utun", "wg", "ppp", "tailscale"} {
		if strings.HasPrefix(lower, pfx) || strings.Contains(lower, "ligolo") {
			return true
		}
	}
	return false
}

func scanLocalTunnelInterfaces() []DiscoveredInterfaceNIC {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []DiscoveredInterfaceNIC
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.To4() == nil {
				continue
			}
			ipStr := ipNet.IP.To4().String()
			if strings.HasPrefix(ipStr, "169.254.") {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			_, normNet, pErr := net.ParseCIDR(fmt.Sprintf("%s/%d", ipStr, ones))
			if pErr != nil {
				continue
			}
			out = append(out, DiscoveredInterfaceNIC{
				InterfaceName: iface.Name,
				IP:            ipStr,
				CIDR:          normNet.String(),
				IsTunnel:      looksLikeTunnelInterface(iface.Name),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsTunnel != out[j].IsTunnel {
			return out[i].IsTunnel
		}
		return out[i].InterfaceName < out[j].InterfaceName
	})
	return out
}

func scanLocalProxychainsAndListeners() []DiscoveredProxyEntry {
	var entries []DiscoveredProxyEntry
	seen := make(map[string]bool)

	addProxy := func(proto, host string, port int, src string) {
		key := fmt.Sprintf("%s:%s:%d", proto, host, port)
		if seen[key] {
			return
		}
		seen[key] = true
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 150*time.Millisecond)
		healthy := err == nil
		if conn != nil {
			_ = conn.Close()
		}
		entries = append(entries, DiscoveredProxyEntry{
			Proto:   proto,
			Host:    host,
			Port:    port,
			Healthy: healthy,
			Source:  src,
		})
	}

	// 1. Ανάγνωση /etc/proxychains4.conf, /etc/proxychains.conf, ./proxychains.conf
	for _, cfgPath := range []string{"proxychains.conf", "proxychains4.conf", "/etc/proxychains4.conf", "/etc/proxychains.conf"} {
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			continue
		}
		inList := false
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.EqualFold(line, "[ProxyList]") {
				inList = true
				continue
			}
			if inList {
				if m := proxychainsLineRegex.FindStringSubmatch(line); m != nil {
					port, _ := strconv.Atoi(m[3])
					if port > 0 {
						addProxy(m[1], m[2], port, cfgPath)
					}
				}
			}
		}
	}

	// 2. Έλεγχος κλασικών τοπικών θυρών SOCKS (1080, 1081, 9050) αν είναι ανοιχτές
	for _, port := range []int{1080, 1081, 9050} {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			addProxy("socks5", "127.0.0.1", port, "local-listener")
		}
	}

	return entries
}
