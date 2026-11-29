package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

const (
	defaultProtocolVersion = "2024-11-05"
	serverName             = "secmind"
	serverVersion          = "0.5.0"
)

type framingMode int

const (
	framingLineDelimited framingMode = iota
	framingContentLength
)

// rpcRequest αναπαριστά εισερχόμενο μήνυμα JSON-RPC 2.0.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// rpcResponse αναπαριστά εξερχόμενη απάντηση JSON-RPC 2.0.
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ToolDefinition περιγράφει ένα εργαλείο MCP κατά το tools/list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ToolContent είναι το μπλοκ περιεχομένου απάντησης ενός εργαλείου MCP.
type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallToolResult είναι η δομή αποτελέσματος του tools/call.
type CallToolResult struct {
	Content []ToolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Config παραμετροποιεί τον MCP Server.
type Config struct {
	DefaultDBPath     string
	IncludeRawSecrets bool
}

// Server υλοποιεί τον MCP JSON-RPC 2.0 Server μέσω stdio.
type Server struct {
	cfg     Config
	writeMu sync.Mutex
}

// NewServer δημιουργεί νέο SecMind MCP Server.
func NewServer(cfg Config) *Server {
	if strings.TrimSpace(cfg.DefaultDBPath) == "" {
		cfg.DefaultDBPath = "engagement.db"
	}
	return &Server{cfg: cfg}
}

// Serve εξυπηρετεί αιτήματα MCP από το in και γράφει απαντήσεις στο out μέχρι EOF ή ακύρωση context.
// Υποστηρίζει αυτόματα τόσο το standard MCP newline-delimited JSON όσο και Content-Length framing.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	reader := bufio.NewReaderSize(in, 256*1024)

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		payload, mode, err := readNextMessage(reader)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(bytes.TrimSpace(payload)) == 0 {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			_ = s.writeResponse(out, mode, rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "Μη έγκυρο JSON-RPC μήνυμα"},
			})
			continue
		}

		// Τα JSON-RPC notifications (χωρίς πεδίο id) δεν παίρνουν απάντηση.
		if len(req.ID) == 0 {
			continue
		}

		resp := s.dispatch(ctx, req)
		if err := s.writeResponse(out, mode, resp); err != nil {
			return err
		}
	}
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		negotiatedVersion := defaultProtocolVersion
		switch initParams.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18":
			negotiatedVersion = initParams.ProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": negotiatedVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": serverVersion,
				},
				"instructions": "SecMind Local Graph State & Context Engine. Start by calling get_engagement_overview or find_coverage_gaps. When running nmap (-oX), ffuf (-of json), or nuclei (-jsonl), write outputs to disk and call ingest_scan_output if secmind watch is not running.",
			},
		}

	case "ping":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.toolDefinitions(),
			},
		}

	case "tools/call":
		var callParams struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "Μη έγκυρες παράμετροι tools/call"},
			}
		}
		res := s.executeTool(ctx, callParams.Name, callParams.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}

	case "resources/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"resources": []any{}},
		}

	case "prompts/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"prompts": []any{}},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Άγνωστη μέθοδος MCP: %s", req.Method)},
		}
	}
}

func readNextMessage(r *bufio.Reader) ([]byte, framingMode, error) {
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0 {
				return bytes.TrimSpace(line), framingLineDelimited, nil
			}
			return nil, framingLineDelimited, err
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}

		// Υποστήριξη Content-Length header αν ο client χρησιμοποιεί header framing.
		lower := strings.ToLower(string(trimmed))
		if strings.HasPrefix(lower, "content-length:") {
			valStr := strings.TrimSpace(string(trimmed)[len("content-length:"):])
			contentLen, pErr := strconv.Atoi(valStr)
			if pErr != nil || contentLen < 0 {
				return nil, framingContentLength, fmt.Errorf("μη έγκυρο Content-Length: %q", valStr)
			}
			// Κατανάλωση υπόλοιπων headers μέχρι την κενή γραμμή (\r\n).
			for {
				hLine, hErr := r.ReadBytes('\n')
				if hErr != nil {
					return nil, framingContentLength, hErr
				}
				if len(bytes.TrimSpace(hLine)) == 0 {
					break
				}
			}
			body := make([]byte, contentLen)
			if _, rErr := io.ReadFull(r, body); rErr != nil {
				return nil, framingContentLength, rErr
			}
			return body, framingContentLength, nil
		}

		return trimmed, framingLineDelimited, nil
	}
}

func (s *Server) writeResponse(out io.Writer, mode framingMode, resp rpcResponse) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}

	if mode == framingContentLength {
		header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(raw))
		if _, err := io.WriteString(out, header); err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}

	// Standard MCP stdio transport: ένα single-line JSON μήνυμα ανά γραμμή.
	raw = append(raw, '\n')
	_, err = out.Write(raw)
	return err
}
