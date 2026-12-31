package mcp

import (
	"bytes"
	"strings"
	"testing"
)

func TestMCPServe(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"matrix","arguments":{}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := Serve(strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "a2UniRun") || !strings.Contains(out.String(), "linux/amd64") {
		t.Fatalf("unexpected MCP output: %s", out.String())
	}
}
