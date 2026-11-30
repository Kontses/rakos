package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/Kontses/SecMind/internal/engine"
	"github.com/Kontses/SecMind/internal/importer/nxcdb"
)

func (a *App) cmdAddDispatcher(ctx context.Context, dbPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("χρήση: secmind add <identity|secret|cred|access|pivot|local-port> [επιλογές]")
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
	case "pivot", "route":
		return a.cmdAddPivot(ctx, dbPath, rest)
	case "local-port", "localport":
		return a.cmdAddLocalPort(ctx, dbPath, rest)
	default:
		return fmt.Errorf("άγνωστη υποεντολή add %q (διαθέσιμες: identity, secret, access, pivot, local-port)", sub)
	}
}

func (a *App) cmdAddIdentity(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add identity", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	user := fs.String("user", "", "username ή service account (υποχρεωτικό)")
	scope := fs.String("scope", "local", "domain ή scope (π.χ. corp.local)")
	spn := fs.String("spn", "", "Service Principal Name αν είναι Kerberoastable (π.χ. MSSQLSvc/db01:1433)")
	source := fs.String("source", "manual", "πηγή εντοπισμού (π.χ. kerbrute, rid-brute, pdf-meta)")
	note := fs.String("m", "", "σημείωση")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if strings.TrimSpace(*user) == "" {
		return errors.New("χρήση: secmind add identity --user <username> [--scope corp.local] [--spn ...] [--source kerbrute]")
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
	fmt.Fprintf(a.Out, "Καταχωρήθηκε ταυτότητα (IDENTITY) %s (%s\\%s)\n", id, *scope, *user)
	return nil
}

func (a *App) cmdAddSecret(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add secret", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	secType := fs.String("type", "password", "τύπος (password, ntlm_hash, netntlmv2, krb5tgs, ssh_key, pfx, ccache, jwt, api_key)")
	val := fs.String("value", "", "τιμή μυστικού ή @διαδρομή_αρχείου (π.χ. @id_rsa)")
	secretAlias := fs.String("secret", "", "συνώνυμο του --value")
	user := fs.String("user", "", "προαιρετικό username (συνδέει με IDENTITY μέσω BELONGS_TO)")
	scope := fs.String("scope", "local", "domain ή scope (π.χ. corp.local)")
	authTo := fs.String("auth-to", "", "στόχος επιτυχούς αυθεντικοποίησης (IP, node ID ή key)")
	failedOn := fs.String("failed-on", "", "στόχος όπου η δοκιμή απέτυχε (AUTH_FAILED_ON)")
	leakedFrom := fs.String("leaked-from", "", "πηγή διαρροής (αρχείο, endpoint ή artifact)")
	verified := fs.Bool("verified", false, "σήμανση της ακμής AUTHENTICATES_TO ως VERIFIED")
	note := fs.String("m", "", "σημείωση")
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
		return errors.New("χρήση: secmind add secret --type <type> --value <val_ή_@file> [--user U] [--scope S] [--auth-to T] [--failed-on T]")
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
	fmt.Fprintf(a.Out, "Καταχωρήθηκε SECRET %s [type: %s, evidence: %s]\n", secID, *secType, evID)
	return nil
}

func (a *App) cmdAddAccess(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add access", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	hostRef := fs.String("host", "", "IP ή ID του host (υποχρεωτικό)")
	level := fs.String("level", "USER_SHELL", "επίπεδο (NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT)")
	via := fs.String("via", "", "πρωτόκολλο/μέθοδος (ssh, winrm, rdp, webshell, smb)")
	user := fs.String("user", "", "χρήστης του shell (π.χ. jdoe ή corp.local\\jdoe)")
	scope := fs.String("scope", "local", "domain αν δεν περιέχεται στο --user")
	note := fs.String("m", "", "σημείωση")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effHost := TargetOrEnv(*hostRef)
	if effHost == "" {
		return errors.New("χρήση: secmind add access [--host <ip_ή_$TARGET>] --level <USER_SHELL|LOCAL_ADMIN|SYSTEM_ROOT> [--via ssh] [--user jdoe]")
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
	fmt.Fprintf(a.Out, "Καταχωρήθηκε πρόσβαση %s στον host %s\n", strings.ToUpper(*level), effHost)
	return nil
}

func (a *App) cmdAddPivot(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add pivot", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	subnet := fs.String("subnet", "", "εσωτερικό υποδίκτυο CIDR (π.χ. 172.16.10.0/24)")
	via := fs.String("via", "", "IP ή ID του dual-homed pivot host (π.χ. 10.10.10.5)")
	tool := fs.String("tool", "ligolo-ng", "εργαλείο (ligolo-ng, chisel, ssh)")
	iface := fs.String("interface", "", "tunnel interface (π.χ. ligolo0)")
	proxy := fs.String("proxy", "", "SOCKS/HTTP proxy URL (π.χ. socks5://127.0.0.1:1080)")
	note := fs.String("m", "", "σημείωση")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effVia := TargetOrEnv(*via)
	if strings.TrimSpace(*subnet) == "" || effVia == "" {
		return errors.New("χρήση: secmind add pivot --subnet <172.16.10.0/24> [--via <ip_ή_$TARGET>] [--tool ligolo-ng] [--interface ligolo0] [--proxy socks5://127.0.0.1:1080]")
	}

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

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
	fmt.Fprintf(a.Out, "Καταχωρήθηκε διαδρομή Pivot %s (%s --[REACHABLE_VIA]--> %s)\n", subID, *subnet, effVia)
	return nil
}

func (a *App) cmdAddLocalPort(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("add local-port", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	hostRef := fs.String("host", "", "IP ή ID του host (υποχρεωτικό)")
	port := fs.Int("port", 0, "αριθμός πόρτας (π.χ. 3306, 8080)")
	proto := fs.String("proto", "tcp", "πρωτόκολλο (tcp/udp)")
	svcName := fs.String("service", "local-service", "όνομα υπηρεσίας (π.χ. mysql, http-internal)")
	bind := fs.String("bind", "127.0.0.1", "διεύθυνση ακρόασης (π.χ. 127.0.0.1)")
	note := fs.String("m", "", "σημείωση")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effHost := TargetOrEnv(*hostRef)
	if effHost == "" || *port <= 0 {
		return errors.New("χρήση: secmind add local-port [--host <ip_ή_$TARGET>] --port <port> [--service mysql] [--bind 127.0.0.1]")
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
	fmt.Fprintf(a.Out, "Καταχωρήθηκε LOCAL_ONLY υπηρεσία %s (%s:%d/%s στον %s)\n", svcID, *bind, *port, *proto, effHost)
	return nil
}

func (a *App) cmdPivots(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("pivots", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	asJSON := fs.Bool("json", false, "έξοδος σε μορφή JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, _, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	pivots, err := st.ListPivots(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(a.Out, pivots)
	}
	if len(pivots) == 0 {
		fmt.Fprintln(a.Out, "Δεν υπάρχουν καταχωρημένα εσωτερικά υποδίκτυα / διαδρομές pivot.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SUBNET_ID\tCIDR\tVIA_HOST\tTOOL\tINTERFACE\tPROXY\tHOSTS_COUNT")
	for _, p := range pivots {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
			p.SubnetID, p.CIDR, dashIfEmpty(p.ViaHost), dashIfEmpty(p.PivotTool),
			dashIfEmpty(p.TunnelIface), dashIfEmpty(p.ProxyURL), p.HostsInSubnet)
	}
	return tw.Flush()
}

func (a *App) cmdImportNXC(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("import-nxc", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	subnet := fs.String("subnet", "", "προαιρετικό φίλτρο CIDR (π.χ. 10.10.10.0/24) για αποφυγή μόλυνσης από άλλα labs")
	host := fs.String("host", "", "προαιρετικό φίλτρο συγκεκριμένης IP")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("χρήση: secmind import-nxc <διαδρομή_προς_smb.db> [--subnet 10.10.10.0/24] [--host 10.10.10.5]")
	}
	nxcPath := fs.Arg(0)

	st, eng, err := openEngine(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	res, err := nxcdb.Import(ctx, eng, nxcPath, nxcdb.Filter{
		SubnetCIDR: *subnet,
		HostIP:     *host,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "Ολοκληρώθηκε το NetExec DB import (%s) -> hosts: %d, identities: %d, shares: %d [%s]\n",
		nxcPath, res.HostsImported, res.UsersImported, res.SharesImported, res.EvidenceID)
	return nil
}

func (a *App) cmdAttach(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	target := fs.String("target", "", "στόχος (IP, VHost ή node ID — υποχρεωτικό)")
	kind := fs.String("kind", "loot", "κατηγορία (linpeas, winpeas, bloodhound, config, keepass, history, flag, loot)")
	note := fs.String("m", "", "σημείωση")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	effTarget := TargetOrEnv(*target)
	if fs.NArg() == 0 || effTarget == "" {
		return errors.New("χρήση: secmind attach <αρχείο> [--target <ip_ή_$TARGET>] [--kind linpeas|winpeas|config|keepass|flag]")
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
	fmt.Fprintf(a.Out, "Συνδέθηκε το ARTIFACT %s (%s -> %s) [evidence: %s]\n", artID, filePath, effTarget, evID)
	return nil
}

func (a *App) cmdPromote(ctx context.Context, dbPath string, args []string) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	fs.SetOutput(a.Err)
	title := fs.String("title", "", "τίτλος επιβεβαιωμένου ευρήματος (υποχρεωτικό)")
	category := fs.String("category", "PRIVESC", "κατηγορία (PRIVESC, AD_ABUSE, VULN, MISCONFIG)")
	severity := fs.String("severity", "high", "κρισιμότητα (info, low, medium, high, critical)")
	target := fs.String("target", "", "προαιρετική παράκαμψη στόχου (αλλιώς εντοπίζεται αυτόματα από το ARTIFACT)")
	details := fs.String("d", "", "τεχνικές λεπτομέρειες / εντολές αναπαραγωγής")
	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return err
	}
	if fs.NArg() == 0 || strings.TrimSpace(*title) == "" {
		return errors.New("χρήση: secmind promote <artifact_id_ή_filename> --title \"<τίτλος>\" [--category PRIVESC] [--severity high] [-d \"...\"]")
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
	fmt.Fprintf(a.Out, "Προήχθη το artifact %q σε εύρημα %s [%s / VERIFIED] με πλήρη μεταφορά SHA-256 provenance.\n",
		artRef, findID, strings.ToUpper(*category))
	return nil
}
