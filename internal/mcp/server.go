package mcp

import (
	"bufio"
	"encoding/json"
	"io"

	"github.com/ayushrajdev9-dev/a2UniRun/internal/binfmt"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/host"
	"github.com/ayushrajdev9-dev/a2UniRun/internal/planner"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// Serve runs the stdio JSON-RPC 2.0 MCP loop.
func Serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		if resp, reply := Handle(req); reply {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// Handle dispatches a single MCP request.
func Handle(req rpcRequest) (rpcResponse, bool) {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]string{"name": "a2UniRun", "version": "0.1.0"},
			},
		}, true
	case "notifications/initialized":
		return rpcResponse{}, false
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefs()},
		}, true
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}, true
		}
		text, isErr := callTool(params.Name, params.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"content": []map[string]string{{"type": "text", "text": text}}, "isError": isErr},
		}, true
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}}, true
	}
}

func callTool(name string, raw json.RawMessage) (string, bool) {
	switch name {
	case "host_status":
		b, _ := json.MarshalIndent(host.Probe(), "", "  ")
		return string(b), false
	case "inspect_binary":
		var args struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(raw, &args); err != nil || args.Path == "" {
			return "provide 'path'", true
		}
		info, err := binfmt.Detect(args.Path)
		if err != nil {
			return err.Error(), true
		}
		b, _ := json.MarshalIndent(info, "", "  ")
		return string(b), false
	case "plan_execution":
		var args struct {
			Path string   `json:"path"`
			Args []string `json:"args"`
		}
		if err := json.Unmarshal(raw, &args); err != nil || args.Path == "" {
			return "provide 'path'", true
		}
		info, err := binfmt.Detect(args.Path)
		if err != nil {
			return err.Error(), true
		}
		plan := planner.BuildPlan(host.Probe(), info, args.Args)
		b, _ := json.MarshalIndent(plan, "", "  ")
		return string(b), false
	case "matrix":
		b, _ := json.MarshalIndent(planner.Matrix(), "", "  ")
		return string(b), false
	default:
		return "unknown tool: " + name, true
	}
}

func toolDefs() []map[string]any {
	return []map[string]any{
		{"name": "host_status", "description": "Detect host OS, CPU arch, hardware acceleration, and installed cross-platform runtimes.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
		{"name": "inspect_binary", "description": "Parse ELF, PE, Mach-O, or Fat Universal binary headers to detect OS and CPU arch.", "inputSchema": map[string]any{"type": "object", "required": []string{"path"}, "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		{"name": "plan_execution", "description": "Choose the fastest available backend (native, Rosetta, Wine, Darling, Box64, FEX, QEMU, WSL, Docker, Lima) for running a binary on this host.", "inputSchema": map[string]any{"type": "object", "required": []string{"path"}, "properties": map[string]any{"path": map[string]any{"type": "string"}, "args": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}}},
		{"name": "matrix", "description": "Return the full 6x6 compatibility matrix across Linux, macOS, and Windows (amd64 & arm64).", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	}
}
