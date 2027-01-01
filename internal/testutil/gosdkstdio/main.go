// Command gosdkstdio is a real MCP server over stdio, go-sdk's, that speaks only the protocol versions
// given as its arguments. Its one tool, "version", answers the version its caller speaks. fakestdio is the
// scripted one; this one shows what a real server's answers lead to (#1204).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	s := mcp.NewServer(&mcp.Implementation{Name: "gosdkstdio", Version: "1"}, &mcp.ServerOptions{SupportedProtocolVersions: os.Args[1:]})
	mcp.AddTool(s, &mcp.Tool{Name: "version"}, func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: req.Session.InitializeParams().ProtocolVersion}}}, nil, nil
	})
	if err := s.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
