package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kontses/rakos/internal/canon"
	"github.com/Kontses/rakos/internal/engine"
	"github.com/Kontses/rakos/internal/ingest"
	"github.com/Kontses/rakos/internal/model"
	"github.com/Kontses/rakos/internal/report"
	"github.com/Kontses/rakos/internal/store"
)

func (s *Server) resolveDBPath(args map[string]any) string {
	if args != nil {
		if v, ok := args["db_path"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	if s.cfg.DefaultDBPath != "" && s.cfg.DefaultDBPath != "engagement.db" {
		return s.cfg.DefaultDBPath
	}
	return discoverMCPDBPath()
}

func discoverMCPDBPath() string {
	if envDB := strings.TrimSpace(os.Getenv("RAKOS_DB")); envDB != "" {
		return envDB
	}
	homeDir, _ := os.UserHomeDir()
	cleanHome := ""
	if homeDir != "" {
		cleanHome = filepath.Clean(homeDir)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		cur := filepath.Clean(cwd)
		for {
			cand := filepath.Join(cur, "engagement.db")
			if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
				return cand
			}
			if cleanHome != "" && strings.EqualFold(cur, cleanHome) {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if targetEnv := strings.TrimSpace(os.Getenv("TARGET")); targetEnv != "" && cleanHome != "" {
		targetsRoot := strings.TrimSpace(os.Getenv("RAKOS_TARGETS_DIR"))
		if targetsRoot == "" {
			targetsRoot = filepath.Join(cleanHome, "Targets")
		}
		cand := filepath.Join(targetsRoot, targetEnv, "engagement.db")
		if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
			return cand
		}
	}
	return "engagement.db"
}

func (s *Server) openDB(args map[string]any) (*store.Store, *engine.Engine, error) {
	p := s.resolveDBPath(args)
	st, err := store.Open(p)
	if err != nil {
		return nil, nil, err
	}
	return st, engine.New(st), nil
}

func (s *Server) toolDefinitions() []ToolDefinition {
	dbPathProp := map[string]any{
		"type":        "string",
		"description": "Optional path to engagement.db (defaults to engagement.db in current directory).",
	}

	return []ToolDefinition{
		{
			Name:        "get_engagement_overview",
			Description: "Returns a compact summary of the current pentest graph: pinned scope/RoE guardrails, active analyst intents/hypotheses, node/edge counts, discovered hosts, live pivot tunnel health (UP/DOWN), redacted credentials, and counts of pivot opportunities & coverage gaps.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"db_path": dbPathProp,
				},
			},
		},
		{
			Name:        "get_host_context",
			Description: "Returns a compressed, cycle-safe subgraph around a specific host, VHost, or node ID using deterministic priority scoring and a strict max_nodes token budget (with omitted_summary for truncated noisy endpoints). Secrets are redacted by default.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"target": map[string]any{
						"type":        "string",
						"description": "IP address (e.g. 10.10.10.5), FQDN (e.g. api.corp.local), node ID, or canonical_key.",
					},
					"max_hops": map[string]any{
						"type":        "integer",
						"description": "Maximum graph traversal depth (1-5, default 2).",
					},
					"max_nodes": map[string]any{
						"type":        "integer",
						"description": "Maximum number of nodes to return before summarizing low-priority items (default 40, max 100).",
					},
					"db_path": dbPathProp,
				},
				"required": []string{"target"},
			},
		},
		{
			Name:        "find_coverage_gaps",
			Description: "Finds (1) Pinned guardrails & active analyst intents, (2) Pivot opportunities: in-scope hosts where a credential authenticates while access_level is still NONE, and (3) In-scope untested services/endpoints (targets matching out_of_scope guardrails are automatically excluded).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum untested service/endpoint items to list (default 30, max 100).",
					},
					"db_path": dbPathProp,
				},
			},
		},
		{
			Name:        "list_findings",
			Description: "Lists security findings stored in the graph with optional category (VULN, PRIVESC, AD_ABUSE, MISCONFIG), status, and severity filters.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"category": map[string]any{
						"type":        "string",
						"description": "Optional category filter: VULN, PRIVESC, AD_ABUSE, MISCONFIG.",
					},
					"status": map[string]any{
						"type":        "string",
						"description": "Optional status filter: DISCOVERED, IN_PROGRESS, VERIFIED, FALSE_POSITIVE, OUT_OF_SCOPE.",
					},
					"severity": map[string]any{
						"type":        "string",
						"description": "Optional severity filter: critical, high, medium, low, info.",
					},
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum number of findings to return (default 40, max 100).",
					},
					"db_path": dbPathProp,
				},
			},
		},
		{
			Name:        "get_evidence_by_id",
			Description: "Retrieves exact provenance records (source tool, raw file path, SHA-256 hash, timestamp, analyst notes) for an evidence ID (ev_...), finding ID (find_...), or edge ID (ed_...).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id": map[string]any{
						"type":        "string",
						"description": "Evidence ID (ev_...), Finding ID (find_...), Edge ID (ed_...), or Node ID.",
					},
					"db_path": dbPathProp,
				},
				"required": []string{"id"},
			},
		},
		{
			Name:        "ingest_scan_output",
			Description: "Deterministically parses and ingests structured tool output files or directories (Nmap -oX XML, ffuf -of json, Nuclei -jsonl, NetExec logs, Certipy JSON, hashcat.potfile) into the SQLite graph with SHA-256/offset idempotency.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Path to a structured scan file or directory to ingest.",
					},
					"db_path": dbPathProp,
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "export_markdown_report",
			Description: "Generates a complete, SHA-256 provenance-backed Markdown security assessment report (Executive Summary, Host Inventory, Findings with Evidence chains, Redacted Credentials, and Full Audit Manifest).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"output_path": map[string]any{
						"type":        "string",
						"description": "Optional file path to save the Markdown report (e.g. report.md). If omitted, returns the Markdown content directly.",
					},
					"verified_only": map[string]any{
						"type":        "boolean",
						"description": "If true, only VERIFIED findings are included in the report.",
					},
					"title": map[string]any{
						"type":        "string",
						"description": "Optional custom report title.",
					},
					"db_path": dbPathProp,
				},
			},
		},
		{
			Name:        "record_analyst_observation",
			Description: "Records observations, scope/RoE guardrails, analyst hypotheses (intents), status transitions, shell access, network pivot routes, internal-only ports, or raw artifact attachments/promotions with full provenance.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"description": "One of: add_note, add_finding, add_vhost, set_status, set_host_access, add_pivot, add_local_port, attach_artifact, promote_artifact, remove_host, set_guardrail, add_intent, update_intent.",
						"enum":        []string{"add_note", "add_finding", "add_vhost", "set_status", "set_host_access", "add_pivot", "add_local_port", "attach_artifact", "promote_artifact", "remove_host", "set_guardrail", "add_intent", "update_intent"},
					},
					"guardrail_key": map[string]any{
						"type":        "string",
						"description": "For set_guardrail: in_scope, out_of_scope, lockout_policy, rate_limit, or rules.",
					},
					"guardrail_value": map[string]any{
						"type":        "string",
						"description": "For set_guardrail: guardrail rule text or CIDRs/domains.",
					},
					"hypothesis": map[string]any{
						"type":        "string",
						"description": "For add_intent: active analyst hypothesis or next test vector.",
					},
					"intent_id": map[string]any{
						"type":        "string",
						"description": "For update_intent: intent ID (int_...).",
					},
					"priority": map[string]any{
						"type":        "string",
						"description": "For add_intent: high, normal, or low.",
					},
					"target": map[string]any{
						"type":        "string",
						"description": "Target IP, FQDN, node ID, or canonical_key.",
					},
					"vhost": map[string]any{
						"type":        "string",
						"description": "For add_vhost: virtual host / FQDN (e.g. s3.thetoppers.htb).",
					},
					"cwe": map[string]any{
						"type":        "string",
						"description": "Optional CWE identifier for add_finding / add_note (e.g. CWE-284).",
					},
					"target_id": map[string]any{
						"type":        "string",
						"description": "For set_status: finding ID (find_...) or edge ID (ed_...).",
					},
					"title": map[string]any{
						"type":        "string",
						"description": "For add_note / promote_artifact: concise finding title.",
					},
					"category": map[string]any{
						"type":        "string",
						"description": "For add_note / promote_artifact: VULN, PRIVESC, AD_ABUSE, MISCONFIG.",
					},
					"severity": map[string]any{
						"type":        "string",
						"description": "For add_note / promote_artifact: info, low, medium, high, critical.",
					},
					"details": map[string]any{
						"type":        "string",
						"description": "Technical evidence, reproduction steps, or justification.",
					},
					"status": map[string]any{
						"type":        "string",
						"description": "For set_status: IN_PROGRESS, VERIFIED, FALSE_POSITIVE, OUT_OF_SCOPE.",
					},
					"access_level": map[string]any{
						"type":        "string",
						"description": "For set_host_access: NONE, USER_SHELL, LOCAL_ADMIN, SYSTEM_ROOT.",
					},
					"subnet": map[string]any{
						"type":        "string",
						"description": "For add_pivot: internal CIDR (e.g. 172.16.10.0/24).",
					},
					"via": map[string]any{
						"type":        "string",
						"description": "For add_pivot (gateway host IP) or set_host_access (protocol: ssh/winrm/rdp).",
					},
					"tool": map[string]any{
						"type":        "string",
						"description": "For add_pivot: ligolo-ng, chisel, ssh.",
					},
					"interface": map[string]any{
						"type":        "string",
						"description": "For add_pivot: tunnel interface (e.g. ligolo0).",
					},
					"proxy": map[string]any{
						"type":        "string",
						"description": "For add_pivot: proxy URL (e.g. socks5://127.0.0.1:1080).",
					},
					"port": map[string]any{
						"type":        "integer",
						"description": "For add_local_port: local TCP/UDP port number.",
					},
					"service": map[string]any{
						"type":        "string",
						"description": "For add_local_port: service name (e.g. mysql, http-internal).",
					},
					"path": map[string]any{
						"type":        "string",
						"description": "For attach_artifact: file path on disk (e.g. loot/linpeas.txt).",
					},
					"kind": map[string]any{
						"type":        "string",
						"description": "For attach_artifact: linpeas, winpeas, bloodhound, config, keepass, history, flag, loot.",
					},
					"artifact_ref": map[string]any{
						"type":        "string",
						"description": "For promote_artifact: artifact ID (art_...), canonical key, or filename.",
					},
					"db_path": dbPathProp,
				},
				"required": []string{"action"},
			},
		},
	}
}

func (s *Server) executeTool(ctx context.Context, name string, args map[string]any) CallToolResult {
	var data any
	var err error

	switch name {
	case "get_engagement_overview":
		data, err = s.handleOverview(ctx, args)
	case "get_host_context":
		data, err = s.handleHostContext(ctx, args)
	case "find_coverage_gaps":
		data, err = s.handleCoverageGaps(ctx, args)
	case "list_findings":
		data, err = s.handleListFindings(ctx, args)
	case "get_evidence_by_id":
		data, err = s.handleGetEvidence(ctx, args)
	case "ingest_scan_output":
		data, err = s.handleIngestOutput(ctx, args)
	case "export_markdown_report":
		data, err = s.handleExportReport(ctx, args)
	case "record_analyst_observation":
		data, err = s.handleRecordObservation(ctx, args)
	default:
		return errorToolResult(fmt.Sprintf("unknown MCP tool: %s", name))
	}

	if err != nil {
		return errorToolResult(err.Error())
	}

	rawJSON, mErr := json.Marshal(data)
	if mErr != nil {
		return errorToolResult(mErr.Error())
	}
	return CallToolResult{
		Content: []ToolContent{{
			Type: "text",
			Text: string(rawJSON),
		}},
	}
}

func errorToolResult(msg string) CallToolResult {
	payload, _ := json.Marshal(map[string]string{"error": msg})
	return CallToolResult{
		Content: []ToolContent{{
			Type: "text",
			Text: string(payload),
		}},
		IsError: true,
	}
}

func (s *Server) handleOverview(ctx context.Context, args map[string]any) (any, error) {
	st, _, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	stats, err := st.Stats(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := st.ListHostSummaries(ctx)
	if err != nil {
		return nil, err
	}
	creds, err := st.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	if !s.cfg.IncludeRawSecrets {
		for i := range creds {
			if creds[i].SecretValue != "" {
				creds[i].SecretValue = fmt.Sprintf("[REDACTED:%s]", creds[i].CredID)
			}
		}
	}
	pivots, err := st.ListPivotOpportunities(ctx)
	if err != nil {
		return nil, err
	}
	gaps, err := st.ListCoverageGaps(ctx)
	if err != nil {
		return nil, err
	}
	pivotRoutes, err := st.ListPivots(ctx)
	if err != nil {
		return nil, err
	}
	pivotRoutes = engine.EnrichPivotRoutesWithHealth(pivotRoutes)
	guardrails, _ := st.GuardrailsMap(ctx)
	activeIntents, _ := st.ListIntents(ctx, false)

	return map[string]any{
		"guardrails":                guardrails,
		"active_intents":            activeIntents,
		"stats":                     stats,
		"hosts":                     hosts,
		"pivot_routes":              pivotRoutes,
		"credentials":               creds,
		"pivot_opportunities_count": len(pivots),
		"coverage_gaps_count":       len(gaps),
	}, nil
}

func (s *Server) handleHostContext(ctx context.Context, args map[string]any) (any, error) {
	target := stringArg(args, "target")
	if target == "" {
		return nil, fmt.Errorf("parameter 'target' is required")
	}
	maxHops := intArg(args, "max_hops", 2, 1, 5)
	maxNodes := intArg(args, "max_nodes", 40, 1, 100)

	st, eng, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	rootKey, err := eng.ResolveTargetKey(ctx, target)
	if err != nil {
		return nil, err
	}

	sub, err := eng.TraceSubgraph(ctx, rootKey, maxHops, maxNodes, !s.cfg.IncludeRawSecrets)
	if err != nil {
		return nil, err
	}
	if gr, gErr := st.GuardrailsMap(ctx); gErr == nil && len(gr) > 0 {
		sub.Guardrails = gr
	}
	if oos := st.LoadOutOfScopeMatcher(ctx); !oos.IsEmpty() && oos.Matches(target, rootKey) {
		sub.OutOfScope = true
	}
	if intents, iErr := st.ListIntentsForTarget(ctx, sub.RootID, target, rootKey); iErr == nil && len(intents) > 0 {
		sub.ActiveIntents = intents
	}
	return sub, nil
}

func (s *Server) handleCoverageGaps(ctx context.Context, args map[string]any) (any, error) {
	limit := intArg(args, "limit", 30, 1, 100)

	st, _, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	guardrails, _ := st.GuardrailsMap(ctx)
	activeIntents, _ := st.ListIntents(ctx, false)
	pivots, err := st.ListPivotOpportunities(ctx)
	if err != nil {
		return nil, err
	}
	gaps, err := st.ListCoverageGaps(ctx)
	if err != nil {
		return nil, err
	}

	omittedCount := 0
	if len(gaps) > limit {
		omittedCount = len(gaps) - limit
		gaps = gaps[:limit]
	}

	return map[string]any{
		"guardrails":             guardrails,
		"active_intents":         activeIntents,
		"pivot_opportunities":    pivots,
		"untested_nodes":         gaps,
		"omitted_untested_count": omittedCount,
	}, nil
}

func (s *Server) handleListFindings(ctx context.Context, args map[string]any) (any, error) {
	catFilter := strings.ToUpper(stringArg(args, "category"))
	statusFilter := strings.ToUpper(stringArg(args, "status"))
	sevFilter := strings.ToLower(stringArg(args, "severity"))
	limit := intArg(args, "limit", 40, 1, 100)

	st, _, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	all, err := st.ListFindings(ctx)
	if err != nil {
		return nil, err
	}

	var filtered []store.FindingRow
	for _, f := range all {
		if catFilter != "" && !strings.EqualFold(f.Category, catFilter) {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(f.Status, statusFilter) {
			continue
		}
		if sevFilter != "" && !strings.EqualFold(f.Severity, sevFilter) {
			continue
		}
		filtered = append(filtered, f)
	}

	omitted := 0
	if len(filtered) > limit {
		omitted = len(filtered) - limit
		filtered = filtered[:limit]
	}

	return map[string]any{
		"findings":      filtered,
		"returned":      len(filtered),
		"omitted_count": omitted,
	}, nil
}

func (s *Server) handleGetEvidence(ctx context.Context, args map[string]any) (any, error) {
	id := stringArg(args, "id")
	if id == "" {
		return nil, fmt.Errorf("parameter 'id' is required")
	}

	st, _, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	records, err := st.GetEvidenceByIDOrRef(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("no evidence records found for %q", id)
	}

	return map[string]any{
		"query_id": id,
		"evidence": records,
	}, nil
}

func (s *Server) handleIngestOutput(ctx context.Context, args map[string]any) (any, error) {
	path := stringArg(args, "path")
	if path == "" {
		return nil, fmt.Errorf("parameter 'path' is required")
	}

	st, eng, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	router := ingest.NewRouter(eng)
	reports, err := router.IngestPath(ctx, path)
	if err != nil {
		return nil, err
	}

	var ingested, skipped int
	var details []map[string]any
	for _, r := range reports {
		if r.Result.SkippedDuplicate {
			skipped++
		} else {
			ingested++
		}
		details = append(details, map[string]any{
			"file":              r.FilePath,
			"format":            r.Format,
			"evidence_id":       r.Result.EvidenceID,
			"skipped_duplicate": r.Result.SkippedDuplicate,
			"nodes_touched":     r.Result.NodesTouched,
			"edges_touched":     r.Result.EdgesTouched,
		})
	}

	return map[string]any{
		"ingested_files": ingested,
		"skipped_files":  skipped,
		"reports":        details,
	}, nil
}

func (s *Server) handleExportReport(ctx context.Context, args map[string]any) (any, error) {
	outPath := stringArg(args, "output_path")
	title := stringArg(args, "title")
	verifiedOnly := false
	if args != nil {
		if b, ok := args["verified_only"].(bool); ok {
			verifiedOnly = b
		}
	}

	st, _, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	md, err := report.GenerateMarkdown(ctx, st, report.Options{
		Title:             title,
		VerifiedOnly:      verifiedOnly,
		IncludeRawSecrets: s.cfg.IncludeRawSecrets,
	})
	if err != nil {
		return nil, err
	}

	if outPath != "" {
		if err := os.WriteFile(outPath, []byte(md), 0o644); err != nil {
			return nil, fmt.Errorf("writing report to %s: %w", outPath, err)
		}
		return map[string]any{
			"status":        "written",
			"output_path":   outPath,
			"bytes_written": len(md),
		}, nil
	}

	return map[string]any{
		"markdown": md,
	}, nil
}

func (s *Server) handleRecordObservation(ctx context.Context, args map[string]any) (any, error) {
	action := strings.ToLower(stringArg(args, "action"))
	if action == "" {
		return nil, fmt.Errorf("parameter 'action' is required")
	}

	st, eng, err := s.openDB(args)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	switch action {
	case "add_note", "add_finding":
		target := stringArg(args, "target")
		title := stringArg(args, "title")
		details := stringArg(args, "details")
		cwe := stringArg(args, "cwe")
		sev := strings.ToLower(stringArg(args, "severity"))
		if sev == "" {
			if action == "add_finding" {
				sev = "medium"
			} else {
				sev = "info"
			}
		}
		if target == "" || title == "" {
			return nil, fmt.Errorf("%s requires 'target' and 'title'", action)
		}

		var mut model.GraphMutation
		targetKey, err := ensureMCPTarget(ctx, st, eng, &mut, target)
		if err != nil {
			return nil, err
		}
		cat := strings.ToUpper(stringArg(args, "category"))
		if cat == "" {
			cat = "VULN"
		}
		slug := canon.DeterministicID("obs", title)
		findKey := canon.FindingKey(targetKey, slug)
		props := map[string]any{
			"category":    cat,
			"detector_id": "mcp-observation",
			"severity":    sev,
			"matched_at":  target,
		}
		if cwe != "" {
			props["cwe"] = strings.ToUpper(cwe)
		}
		if details != "" {
			props["description"] = details
		}
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeFinding,
			CanonicalKey: findKey,
			Label:        title,
			Properties:   props,
		})
		mut.Edges = append(mut.Edges, model.EdgeInput{
			SourceKey:  targetKey,
			TargetKey:  findKey,
			Relation:   model.RelHasFinding,
			Status:     model.StatusVerified,
			Confidence: 95,
		})

		res, err := eng.ApplyMutations(ctx, []model.GraphMutation{mut}, model.SourceMeta{
			ToolName: "mcp_agent",
			IsManual: true,
			Notes:    details,
		})
		if err != nil {
			return nil, err
		}
		fNode, _ := st.GetNodeByCanonicalKey(ctx, findKey)
		fID := findKey
		if fNode != nil {
			fID = fNode.ID
		}
		return map[string]any{
			"status":      "recorded",
			"finding_id":  fID,
			"target_key":  targetKey,
			"evidence_id": res.EvidenceID,
		}, nil

	case "set_status":
		targetID := stringArg(args, "target_id")
		if targetID == "" {
			targetID = stringArg(args, "target")
		}
		statusStr := strings.ToUpper(stringArg(args, "status"))
		details := stringArg(args, "details")
		if targetID == "" || statusStr == "" {
			return nil, fmt.Errorf("set_status requires 'target_id' and 'status'")
		}
		if len(strings.TrimSpace(details)) < 4 {
			return nil, fmt.Errorf("set_status requires justification in 'details'")
		}
		updated, err := eng.SetStatusByID(ctx, targetID, model.EdgeStatus(statusStr), "[mcp_agent] "+details)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"status":        "updated",
			"target_id":     targetID,
			"new_status":    statusStr,
			"edges_updated": updated,
		}, nil

	case "set_host_access":
		target := stringArg(args, "target")
		level := strings.ToUpper(stringArg(args, "access_level"))
		via := stringArg(args, "via")
		if target == "" || level == "" {
			return nil, fmt.Errorf("set_host_access requires 'target' and 'access_level'")
		}
		if err := eng.AddAccess(ctx, engine.AccessSpec{
			HostRef: target,
			Level:   level,
			Via:     via,
			Notes:   stringArg(args, "details"),
		}); err != nil {
			return nil, err
		}
		return map[string]any{
			"status":       "updated",
			"target":       target,
			"access_level": level,
		}, nil

	case "add_pivot":
		subID, err := eng.AddPivotRoute(ctx, engine.PivotSpec{
			SubnetCIDR: stringArg(args, "subnet"),
			ViaHostRef: stringArg(args, "via"),
			Tool:       stringArg(args, "tool"),
			Interface:  stringArg(args, "interface"),
			ProxyURL:   stringArg(args, "proxy"),
			Notes:      stringArg(args, "details"),
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "recorded", "subnet_id": subID}, nil

	case "add_local_port":
		port := intArg(args, "port", 0, 0, 65535)
		svcID, err := eng.AddLocalPort(ctx, engine.LocalPortSpec{
			HostRef:     stringArg(args, "target"),
			Port:        port,
			ServiceName: stringArg(args, "service"),
			Notes:       stringArg(args, "details"),
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "recorded", "service_id": svcID}, nil

	case "attach_artifact":
		artID, evID, err := eng.AttachArtifact(ctx, engine.AttachSpec{
			FilePath:  stringArg(args, "path"),
			TargetRef: stringArg(args, "target"),
			Kind:      stringArg(args, "kind"),
			Notes:     stringArg(args, "details"),
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "attached", "artifact_id": artID, "evidence_id": evID}, nil

	case "promote_artifact":
		findID, err := eng.PromoteArtifactToFinding(ctx, engine.PromoteSpec{
			ArtifactRef: stringArg(args, "artifact_ref"),
			TargetRef:   stringArg(args, "target"),
			Title:       stringArg(args, "title"),
			Category:    stringArg(args, "category"),
			Severity:    stringArg(args, "severity"),
			Details:     stringArg(args, "details"),
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "promoted", "finding_id": findID}, nil

	case "add_vhost":
		vhName := stringArg(args, "vhost")
		if vhName == "" {
			vhName = stringArg(args, "title")
		}
		vhID, err := eng.AddVHost(ctx, engine.VHostSpec{
			FQDN:    vhName,
			HostRef: stringArg(args, "target"),
			Port:    intArg(args, "port", 0, 0, 65535),
			Notes:   stringArg(args, "details"),
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "recorded", "vhost_id": vhID}, nil

	case "remove_host":
		label, pruned, err := eng.RemoveHost(ctx, stringArg(args, "target"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "removed", "host": label, "nodes_pruned": pruned}, nil

	case "set_guardrail":
		gKey := stringArg(args, "guardrail_key")
		if gKey == "" {
			gKey = stringArg(args, "title")
		}
		gVal := stringArg(args, "guardrail_value")
		if gVal == "" {
			gVal = stringArg(args, "details")
		}
		if err := st.SetGuardrail(ctx, gKey, gVal); err != nil {
			return nil, err
		}
		gr, _ := st.GuardrailsMap(ctx)
		return map[string]any{"status": "recorded", "guardrails": gr}, nil

	case "add_intent":
		hyp := stringArg(args, "hypothesis")
		if hyp == "" {
			hyp = stringArg(args, "title")
		}
		if hyp == "" {
			hyp = stringArg(args, "details")
		}
		target := stringArg(args, "target")
		nodeID := ""
		if target != "" {
			if rKey, rErr := eng.ResolveTargetKey(ctx, target); rErr == nil {
				if n, nErr := st.GetNodeByCanonicalKey(ctx, rKey); nErr == nil && n != nil {
					nodeID = n.ID
				}
			}
		}
		it, err := st.AddIntent(ctx, nodeID, target, hyp, stringArg(args, "priority"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "recorded", "intent": it}, nil

	case "update_intent":
		intID := stringArg(args, "intent_id")
		if intID == "" {
			intID = stringArg(args, "target_id")
		}
		newSt := stringArg(args, "status")
		if newSt == "" {
			newSt = "PROVEN"
		}
		it, err := st.UpdateIntentStatus(ctx, intID, newSt, stringArg(args, "details"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "updated", "intent": it}, nil

	default:
		return nil, fmt.Errorf("unsupported action %q", action)
	}
}

func ensureMCPTarget(
	ctx context.Context,
	st *store.Store,
	eng *engine.Engine,
	mut *model.GraphMutation,
	rawRef string,
) (string, error) {
	resolvedKey, err := eng.ResolveTargetKey(ctx, rawRef)
	if err != nil {
		return "", err
	}
	if _, err := st.GetNodeByCanonicalKey(ctx, resolvedKey); err == nil {
		return resolvedKey, nil
	}
	if strings.HasPrefix(resolvedKey, "host:") {
		ip := strings.TrimPrefix(resolvedKey, "host:")
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeHost,
			CanonicalKey: resolvedKey,
			Label:        ip,
			Properties:   map[string]any{"ip": ip, "access_level": "NONE"},
			Aliases:      []model.AliasInput{{Type: model.AliasIP, Value: ip}},
		})
		return resolvedKey, nil
	}
	if strings.HasPrefix(resolvedKey, "vhost:") {
		fqdn := strings.TrimPrefix(resolvedKey, "vhost:")
		mut.Nodes = append(mut.Nodes, model.NodeInput{
			Type:         model.NodeVHost,
			CanonicalKey: resolvedKey,
			Label:        fqdn,
			Properties:   map[string]any{"fqdn": fqdn},
		})
		return resolvedKey, nil
	}
	return "", fmt.Errorf("target %q does not exist in the database", rawRef)
}

func stringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func intArg(args map[string]any, key string, defVal, minVal, maxVal int) int {
	if args == nil {
		return defVal
	}
	var val int
	found := false
	switch typed := args[key].(type) {
	case float64:
		val = int(typed)
		found = true
	case int:
		val = typed
		found = true
	}
	if !found {
		return defVal
	}
	if val < minVal {
		return minVal
	}
	if val > maxVal {
		return maxVal
	}
	return val
}
