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
	serverName             = "rakos"
	serverVersion          = "0.6.0"
)

type framingMode int

const (
	framingLineDelimited framingMode = iota
	framingContentLength
)

// rpcRequest represents an incoming JSON-RPC 2.0 message.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// rpcResponse represents an outgoing JSON-RPC 2.0 response.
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

// ToolDefinition describes an MCP tool returned by tools/list.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ToolContent represents a content block inside an MCP tool response.
type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// CallToolResult represents the result structure of tools/call.
type CallToolResult struct {
	Content []ToolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// Config configures the MCP Server.
type Config struct {
	DefaultDBPath     string
	IncludeRawSecrets bool
}

// Server implements the MCP JSON-RPC 2.0 server over stdio.
type Server struct {
	cfg     Config
	writeMu sync.Mutex
}

// NewServer creates a new Rakos MCP Server.
func NewServer(cfg Config) *Server {
	if strings.TrimSpace(cfg.DefaultDBPath) == "" {
		cfg.DefaultDBPath = "engagement.db"
	}
	return &Server{cfg: cfg}
}

// Serve handles MCP requests from in and writes responses to out until EOF or context cancellation.
// It automatically supports both standard MCP newline-delimited JSON and Content-Length framing.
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
				Error:   &rpcError{Code: -32700, Message: "Invalid JSON-RPC message"},
			})
			continue
		}

		// JSON-RPC notifications (messages without an id field) must not receive a response.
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
				"instructions": "Rakos Local Graph State & Context Engine. Start by calling get_engagement_overview or find_coverage_gaps. When running nmap (-oX), ffuf (-of json), or nuclei (-jsonl), write outputs to disk and call ingest_scan_output if rakos watch is not running.",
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
				Error:   &rpcError{Code: -32602, Message: "Invalid tools/call parameters"},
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
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Unknown MCP method: %s", req.Method)},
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

		// Support Content-Length header if the client uses header framing.
		lower := strings.ToLower(string(trimmed))
		if strings.HasPrefix(lower, "content-length:") {
			valStr := strings.TrimSpace(string(trimmed)[len("content-length:"):])
			contentLen, pErr := strconv.Atoi(valStr)
			if pErr != nil || contentLen < 0 {
				return nil, framingContentLength, fmt.Errorf("invalid Content-Length: %q", valStr)
			}
			// Consume any remaining headers up to the blank line (\r\n).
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

	// Standard MCP stdio transport: one single-line JSON message per line.
	raw = append(raw, '\n')
	_, err = out.Write(raw)
	return err
}
