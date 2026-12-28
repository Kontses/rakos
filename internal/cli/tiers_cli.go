package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/importer/nxcdb"
	"github.com/Kontses/rakos/internal/store"
)

func (a *App) cmdAddDispatcher(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: rakos add <identity|secret|access|vhost|finding|pivot|local-port> [options]")
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "identity", "user":
		return a.cmdAddIdentity(ctx, dbPath, rest)
	case "secret", "cred":
		return a.cmdAddSecret(ctx, dbPath, rest)
	case "access", "shell":
		return a.cmdAddAccess(ctx, dbPath, rest)
	case "vhost", "domain":
		return a.cmdAddVHost(ctx, dbPath, rest)
	case "finding", "vuln":
		return a.cmdAddFinding(ctx, dbPath, rest)
	case "pivot", "route":
		return a.cmdAddPivot(ctx, dbPath, rest)
	case "local-port", "localport":
		return a.cmdAddLocalPort(ctx, dbPath, rest)
	default:
		return fmt.Errorf("unknown add subcommand %q (available: identity, secret, access, vhost, finding, pivot, local-port)", sub)
	}
}

func (a *App) cmdAddIdentity(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add identity", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	user := fs.String("user", "", "username or service account (required)")
	scope := fs.String("scope", "local", "domain or scope (e.g. corp.local)")
	spn := fs.String("spn", "", "Service Principal Name if Kerberoastable (e.g. MSSQLSvc/db01:1433)")
	source := fs.String("source", "manual", "discovery source (e.g. kerbrute, rid-brute, pdf-meta)")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if strings.TrimSpace(*user) == "" {
		return errors.New("usage: rakos add identity --user <username> [--scope corp.local] [--spn ...] [--source kerbrute]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	id, err := eng.AddIdentity(ctx, engine.IdentitySpec{
		Scope:    *scope,
		Username: *user,
		SPN:      *spn,
		Source:   *source,
		Notes:    *note,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded IDENTITY %s (%s\\%s)\n", id, *scope, *user)
	return nil
}

func (a *App) cmdAddSecret(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add secret", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	secType := fs.String("type", "password", "secret type (password, ntlm_hash, netntlmv2, krb5tgs, ssh_key, pfx, ccache, jwt, api_key)")
	val := fs.String("value", "", "secret value or @file_path (e.g. @id_rsa)")
	secretAlias := fs.String("secret", "", "alias for --value")
	user := fs.String("user", "", "optional username (links to IDENTITY via BELONGS_TO)")
	scope := fs.String("scope", "local", "domain or scope (e.g. corp.local)")
	authTo := fs.String("auth-to", "", "target where authentication succeeded (IP, node ID, or key)")
	failedOn := fs.String("failed-on", "", "target where authentication failed (AUTH_FAILED_ON)")
	leakedFrom := fs.String("leaked-from", "", "leak source (file, endpoint, or artifact)")
	verified := fs.Bool("verified", false, "mark the AUTHENTICATES_TO edge as VERIFIED")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	effectiveVal := strings.TrimSpace(*val)
	if effectiveVal == "" {
		effectiveVal = strings.TrimSpace(*secretAlias)
	}
	if strings.HasPrefix(effectiveVal, "@") && len(effectiveVal) > 1 {
		filePath := effectiveVal[1:]
		if data, err := os.ReadFile(filePath); err == nil {
			effectiveVal = strings.TrimSpace(string(data))
		}
	}
	if effectiveVal == "" {
		return errors.New("usage: rakos add secret --type <type> --value <val_or_@file> [--user U] [--scope S] [--auth-to T] [--failed-on T]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	secID, evID, err := eng.AddSecret(ctx, engine.SecretSpec{
		SecretType: *secType,
		Value:      effectiveVal,
		Scope:      *scope,
		Username:   *user,
		LeakedFrom: *leakedFrom,
		AuthTo:     *authTo,
		FailedOn:   *failedOn,
		Verified:   *verified,
		Notes:      *note,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded SECRET %s [type: %s, evidence: %s]\n", secID, *secType, evID)
	return nil
}

func (a *App) cmdAddAccess(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add access", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	hostRef := fs.String("host", "", "host IP or node ID (defaults to $TARGET)")
	level := fs.String("level", "USER_SHELL", "access level (NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT)")
	via := fs.String("via", "", "protocol or method (ssh, winrm, rdp, webshell, smb)")
	user := fs.String("user", "", "shell username (e.g. jdoe or corp.local\\jdoe)")
	scope := fs.String("scope", "local", "domain if not included in --user")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effHost := TargetOrEnv(*hostRef)
	if effHost == "" {
		return errors.New("usage: rakos add access [--host <ip_or_$TARGET>] --level <USER_SHELL|LOCAL_ADMIN|SYSTEM_ROOT> [--via ssh] [--user jdoe]")
	}

	parsedScope := *scope
	parsedUser := strings.TrimSpace(*user)
	if slashIdx := strings.IndexAny(parsedUser, `\/`); slashIdx > 0 {
		parsedScope = parsedUser[:slashIdx]
		parsedUser = parsedUser[slashIdx+1:]
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := eng.AddAccess(ctx, engine.AccessSpec{
		HostRef:  effHost,
		Level:    *level,
		Via:      *via,
		Scope:    parsedScope,
		Username: parsedUser,
		Notes:    *note,
	}); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded %s access on host %s\n", strings.ToUpper(*level), effHost)
	return nil
}

func (a *App) cmdAddPivot(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add pivot", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	subnet := fs.String("subnet", "", "internal subnet CIDR (e.g. 172.16.10.0/24)")
	via := fs.String("via", "", "IP or ID of the dual-homed pivot host (e.g. 10.10.10.5)")
	alsoIP := fs.String("also-ip", "", "optional internal NIC IP on the same dual-homed pivot host (e.g. 172.16.10.1)")
	tool := fs.String("tool", "ligolo-ng", "tunneling tool (ligolo-ng, chisel, ssh)")
	iface := fs.String("interface", "", "tunnel interface (e.g. ligolo0)")
	proxy := fs.String("proxy", "", "SOCKS/HTTP proxy URL (e.g. socks5://127.0.0.1:1080)")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effVia := TargetOrEnv(*via)
	if strings.TrimSpace(*subnet) == "" || effVia == "" {
		return errors.New("usage: rakos add pivot --subnet <172.16.10.0/24> [--via <ip_or_$TARGET>] [--also-ip <internal_ip>] [--tool ligolo-ng] [--interface ligolo0] [--proxy socks5://127.0.0.1:1080]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	if strings.TrimSpace(*alsoIP) != "" {
		if err := eng.AttachHostIPAlias(ctx, effVia, *alsoIP); err != nil {
			return err
		}
	}

	subID, err := eng.AddPivotRoute(ctx, engine.PivotSpec{
		SubnetCIDR: *subnet,
		ViaHostRef: effVia,
		Tool:       *tool,
		Interface:  *iface,
		ProxyURL:   *proxy,
		Notes:      *note,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded pivot route %s (%s --[REACHABLE_VIA]--> %s)\n", subID, *subnet, effVia)
	return nil
}

func (a *App) cmdAddLocalPort(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add local-port", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	hostRef := fs.String("host", "", "host IP or node ID (defaults to $TARGET)")
	port := fs.Int("port", 0, "port number (e.g. 3306, 8080)")
	proto := fs.String("proto", "tcp", "protocol (tcp/udp)")
	svcName := fs.String("service", "local-service", "service name (e.g. mysql, http-internal)")
	bind := fs.String("bind", "127.0.0.1", "bind address (e.g. 127.0.0.1)")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effHost := TargetOrEnv(*hostRef)
	if effHost == "" || *port <= 0 {
		return errors.New("usage: rakos add local-port [--host <ip_or_$TARGET>] --port <port> [--service mysql] [--bind 127.0.0.1]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	svcID, err := eng.AddLocalPort(ctx, engine.LocalPortSpec{
		HostRef:     effHost,
		Port:        *port,
		Proto:       *proto,
		ServiceName: *svcName,
		BindAddr:    *bind,
		Notes:       *note,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded LOCAL_ONLY service %s (%s:%d/%s on %s)\n", svcID, *bind, *port, *proto, effHost)
	return nil
}

func (a *App) cmdAddVHost(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add vhost", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	name := fs.String("name", "", "virtual host / FQDN (e.g. s3.thetoppers.htb)")
	hostRef := fs.String("host", "", "target host IP or node ID (defaults to $TARGET if set)")
	port := fs.Int("port", 0, "optional HTTP/HTTPS service port serving this VHost (e.g. 80, 443)")
	scheme := fs.String("scheme", "", "optional scheme (http or https)")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	effName := strings.TrimSpace(*name)
	if effName == "" && fs.NArg() > 0 {
		effName = strings.TrimSpace(fs.Arg(0))
	}
	if effName == "" {
		return errors.New("usage: rakos add vhost --name <fqdn> [--host <ip_or_$TARGET>] [--port 80]")
	}

	effHost := strings.TrimSpace(*hostRef)
	if effHost == "" {
		if envT := TargetOrEnv(""); envT != "" && !strings.EqualFold(envT, effName) {
			effHost = envT
		}
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	vhID, err := eng.AddVHost(ctx, engine.VHostSpec{
		FQDN:    effName,
		HostRef: effHost,
		Port:    *port,
		Scheme:  *scheme,
		Notes:   *note,
	})
	if err != nil {
		return err
	}
	if effHost != "" {
		fmt.Fprintf(a.Out, "Recorded VHOST %s (%s -> %s)\n", vhID, effName, effHost)
	} else {
		fmt.Fprintf(a.Out, "Recorded VHOST %s (%s)\n", vhID, effName)
	}
	return nil
}

func (a *App) cmdAddFinding(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add finding", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	target := fs.String("target", "", "target (IP, VHost, node ID, or canonical_key)")
	hostAlias := fs.String("host", "", "alias for --target")
	title := fs.String("title", "", "finding title (required)")
	category := fs.String("category", "VULN", "category (VULN, PRIVESC, AD_ABUSE, MISCONFIG)")
	severity := fs.String("severity", "medium", "severity (info, low, medium, high, critical)")
	cwe := fs.String("cwe", "", "optional CWE identifier (e.g. CWE-284)")
	cve := fs.String("cve", "", "optional CVE identifier (e.g. CVE-2024-1234)")
	details := fs.String("d", "", "detailed description / reproduction steps")
	noteAlias := fs.String("m", "", "alias for -d")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}

	rawTarget := strings.TrimSpace(*target)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(*hostAlias)
	}
	effTarget := TargetOrEnv(rawTarget)
	if effTarget == "" || strings.TrimSpace(*title) == "" {
		return errors.New("usage: rakos add finding [--host <ip_or_$TARGET>] --title \"<title>\" [--category VULN|MISCONFIG|PRIVESC|AD_ABUSE] [--severity critical] [--cwe CWE-...] [-d \"details\"]")
	}

	effDetails := strings.TrimSpace(*details)
	if effDetails == "" {
		effDetails = strings.TrimSpace(*noteAlias)
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	fID, targetKey, err := eng.AddFinding(ctx, engine.FindingSpec{
		TargetRef: effTarget,
		Title:     *title,
		Category:  *category,
		Severity:  *severity,
		CWE:       *cwe,
		CVE:       *cve,
		Details:   effDetails,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Recorded FINDING %s [%s / %s / VERIFIED] on target %s\n",
		fID, strings.ToUpper(*category), strings.ToUpper(*severity), targetKey)
	return nil
}

func (a *App) cmdPivots(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("pivots", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "output in JSON format")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	pivots, err := st.ListPivots(ctx)
	if err != nil {
		return err
	}
	pivots = engine.EnrichPivotRoutesWithHealth(pivots)
	if *asJSON {
		return writeJSON(a.Out, pivots)
	}
	if len(pivots) == 0 {
		fmt.Fprintln(a.Out, "No internal subnets or pivot routes recorded.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SUBNET_ID\tCIDR\tVIA_HOST\tHOPS\tTOOL\tINTERFACE\tPROXY\tTUNNEL_STATUS\tHOSTS_COUNT")
	for _, p := range pivots {
		hopDepth := 1
		if sampleIP := sampleProbeIPForCIDR(p.CIDR); sampleIP != "" {
			if plan, rErr := eng.ResolveRouteToTarget(ctx, sampleIP); rErr == nil && len(plan.Hops) > 0 {
				hopDepth = len(plan.Hops)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%d\n",
			p.SubnetID, p.CIDR, dashIfEmpty(p.ViaHost), hopDepth, dashIfEmpty(p.PivotTool),
			dashIfEmpty(p.TunnelIface), dashIfEmpty(p.ProxyURL), dashIfEmpty(p.TunnelStatus), p.HostsInSubnet)
	}
	return tw.Flush()
}

func sampleProbeIPForCIDR(cidr string) string {
	idx := strings.IndexByte(cidr, '/')
	if idx <= 0 {
		return ""
	}
	baseIP := cidr[:idx]
	parts := strings.Split(baseIP, ".")
	if len(parts) == 4 && parts[3] == "0" {
		parts[3] = "1"
		return strings.Join(parts, ".")
	}
	return baseIP
}

func (a *App) cmdImportNXC(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("import-nxc", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	subnet := fs.String("subnet", "", "optional CIDR scope filter (e.g. 10.10.10.0/24) to avoid cross-engagement pollution")
	host := fs.String("host", "", "optional single host IP filter")
	workspace := fs.String("workspace", "", "NetExec workspace name inside ~/.nxc/workspaces/ (auto-detected from nxc.conf if omitted)")
	nxcDir := fs.String("nxc-dir", "", "custom NetExec root directory (defaults to ~/.nxc or $NXC_HOME)")
	autoFlag := fs.Bool("auto", false, "auto-discover all protocol DBs from ~/.nxc/workspaces/ (default when no path is given)")
	unscoped := fs.Bool("unscoped", false, "import all records without active engagement scope filtering")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	_ = autoFlag

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	// Συλλογή των SQLite αρχείων προς εισαγωγή (είτε ρητό αρχείο/φάκελος είτε auto-discovery από ~/.nxc/workspaces/).
	var dbFiles []string
	wsLabel := ""
	isAutoDiscovery := fs.NArg() == 0

	if !isAutoDiscovery {
		argPath := expandHomePath(fs.Arg(0))
		info, sErr := os.Stat(argPath)
		if sErr != nil {
			return sErr
		}
		if info.IsDir() {
			entries, rErr := os.ReadDir(argPath)
			if rErr != nil {
				return rErr
			}
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".db") {
					dbFiles = append(dbFiles, filepath.Join(argPath, e.Name()))
				}
			}
			sort.Strings(dbFiles)
		} else {
			dbFiles = []string{argPath}
		}
	} else {
		var dErr error
		wsLabel, dbFiles, dErr = nxcdb.DiscoverWorkspaceDBs(expandHomePath(*nxcDir), *workspace)
		if dErr != nil {
			return dErr
		}
	}

	if len(dbFiles) == 0 {
		return errors.New("no NetExec SQLite .db files found to import")
	}

	filter := nxcdb.Filter{
		SubnetCIDR: strings.TrimSpace(*subnet),
		HostIP:     strings.TrimSpace(*host),
	}

	// Αν δεν δόθηκε ρητό --subnet/--host ούτε --unscoped, εξάγουμε αυτόματα το scope από το ενεργό engagement
	// ώστε το global ~/.nxc/workspaces/default να μη μολύνει ποτέ τη βάση με άσχετα παλιά targets.
	if !*unscoped && filter.SubnetCIDR == "" && filter.HostIP == "" {
		autoIPs, autoNets := deriveEngagementScopeForNXC(ctx, st)
		if len(autoIPs) == 0 && len(autoNets) == 0 {
			if isAutoDiscovery {
				return fmt.Errorf(
					"refusing unscoped auto-import from global NetExec workspace %q into an empty graph (pass --subnet <CIDR>, --host <IP>, set 'rakos guardrail set --in-scope <CIDR>', or pass --unscoped)",
					wsLabel,
				)
			}
		} else {
			filter.AllowedIPs = autoIPs
			filter.AllowedNets = autoNets
		}
	}

	totalHosts, totalUsers, totalShares := 0, 0, 0
	for _, p := range dbFiles {
		res, iErr := nxcdb.Import(ctx, eng, p, filter)
		if iErr != nil {
			return iErr
		}
		totalHosts += res.HostsImported
		totalUsers += res.UsersImported
		totalShares += res.SharesImported
		if len(dbFiles) == 1 || res.HostsImported > 0 || res.UsersImported > 0 || res.SharesImported > 0 {
			fmt.Fprintf(a.Out, "NetExec DB import completed (%s) -> hosts: %d, identities: %d, shares: %d [%s]\n",
				p, res.HostsImported, res.UsersImported, res.SharesImported, res.EvidenceID)
		}
	}
	if len(dbFiles) > 1 {
		fmt.Fprintf(a.Out, "Synced %d NetExec protocol DB(s) -> total hosts: %d, identities: %d, shares: %d\n",
			len(dbFiles), totalHosts, totalUsers, totalShares)
	}
	return nil
}

// deriveEngagementScopeForNXC αντλεί αυτόματα τις γνωστές IPs και τα subnets του ενεργού engagement
// από το guardrail `in_scope`, τους υπάρχοντες HOST/SUBNET κόμβους και το `$TARGET`.
func deriveEngagementScopeForNXC(ctx context.Context, st *store.Store) (ips []string, cidrs []string) {
	seenIP := make(map[string]bool)
	seenCIDR := make(map[string]bool)

	addToken := func(tok string) {
		t := strings.TrimSpace(tok)
		if t == "" {
			return
		}
		if strings.Contains(t, "/") {
			if _, parsedNet, err := net.ParseCIDR(t); err == nil {
				norm := parsedNet.String()
				if !seenCIDR[norm] {
					seenCIDR[norm] = true
					cidrs = append(cidrs, norm)
				}
			}
			return
		}
		if canon.IsIPAddress(t) {
			norm := canon.NormalizeHost(t)
			if !seenIP[norm] {
				seenIP[norm] = true
				ips = append(ips, norm)
			}
		}
	}

	// 1. Guardrail in_scope (π.χ. "10.10.10.0/24, 172.16.10.5")
	if gm, err := st.GuardrailsMap(ctx); err == nil {
		if rawScope, ok := gm["in_scope"]; ok {
			for _, part := range strings.FieldsFunc(rawScope, func(r rune) bool {
				return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
			}) {
				addToken(part)
			}
		}
	}

	// 2. Υπάρχοντες HOST κόμβοι & IP aliases στη βάση
	if hosts, err := st.ListHostSummaries(ctx); err == nil {
		for _, h := range hosts {
			addToken(h.IPOrName)
		}
	}
	if aRows, err := st.DB().QueryContext(ctx, `SELECT alias_value FROM aliases WHERE alias_type = 'ip'`); err == nil {
		for aRows.Next() {
			var v string
			if aRows.Scan(&v) == nil {
				addToken(v)
			}
		}
		aRows.Close()
	}

	// 3. Υπάρχοντα SUBNET pivot routes
	if pivots, err := st.ListPivots(ctx); err == nil {
		for _, p := range pivots {
			addToken(p.CIDR)
		}
	}

	// 4. Ενεργό $TARGET αν είναι IP ή CIDR
	addToken(TargetOrEnv(""))

	sort.Strings(ips)
	sort.Strings(cidrs)
	return ips, cidrs
}

func (a *App) cmdAttach(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	target := fs.String("target", "", "target (IP, VHost, or node ID — defaults to $TARGET)")
	kind := fs.String("kind", "loot", "artifact kind (linpeas, winpeas, bloodhound, config, keepass, history, flag, loot)")
	note := fs.String("m", "", "analyst note")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effTarget := TargetOrEnv(*target)
	if fs.NArg() == 0 || effTarget == "" {
		return errors.New("usage: rakos attach <file> [--target <ip_or_$TARGET>] [--kind linpeas|winpeas|config|keepass|flag]")
	}
	filePath := fs.Arg(0)

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	artID, evID, err := eng.AttachArtifact(ctx, engine.AttachSpec{
		FilePath:  filePath,
		TargetRef: effTarget,
		Kind:      *kind,
		Notes:     *note,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Attached ARTIFACT %s (%s -> %s) [evidence: %s]\n", artID, filePath, effTarget, evID)
	return nil
}

func (a *App) cmdPromote(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	title := fs.String("title", "", "verified finding title (required)")
	category := fs.String("category", "PRIVESC", "category (PRIVESC, AD_ABUSE, VULN, MISCONFIG)")
	severity := fs.String("severity", "high", "severity (info, low, medium, high, critical)")
	target := fs.String("target", "", "optional target override (otherwise inferred from the ARTIFACT node)")
	details := fs.String("d", "", "technical details / reproduction steps")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 || strings.TrimSpace(*title) == "" {
		return errors.New("usage: rakos promote <artifact_id_or_filename> --title \"<title>\" [--category PRIVESC] [--severity high] [-d \"...\"]")
	}
	artRef := fs.Arg(0)

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	findID, err := eng.PromoteArtifactToFinding(ctx, engine.PromoteSpec{
		ArtifactRef: artRef,
		TargetRef:   *target,
		Title:       *title,
		Category:    *category,
		Severity:    *severity,
		Details:     *details,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Promoted artifact %q to finding %s [%s / VERIFIED] with full SHA-256 provenance.\n",
		artRef, findID, strings.ToUpper(*category))
	return nil
}
