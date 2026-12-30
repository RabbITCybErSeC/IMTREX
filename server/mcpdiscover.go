package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/mcp"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/mcphttp"
	"github.com/RabbITCybErSeC/IMTREX/sandbox"
)

// validatePanelMCPConfig refuses panel-side stdio MCP servers in sandbox mode.
// HTTP and SSE MCP clients remain available behind the existing SSRF guard.
func validatePanelMCPConfig(serverConfig *db.MCPServer) error {
	if serverConfig == nil {
		return errors.New("MCP server configuration is required")
	}
	if strings.EqualFold(strings.TrimSpace(serverConfig.Transport), "stdio") && sandbox.SandboxRequired() {
		name := strings.TrimSpace(serverConfig.Name)
		if name == "" {
			name = "unnamed"
		}
		return fmt.Errorf("panel-side stdio MCP server %q is disabled when IMTREX_SANDBOX=required; use an HTTP/SSE MCP server or an administrator-defined task-scoped container profile", name)
	}
	return nil
}

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if err := validatePanelMCPConfig(m); err != nil {
			return nil, err
		}
		if m.Command == "" {
			return nil, fmt.Errorf("the stdio transport has no command")
		}
		return mcp.NewStdioClient(ctx, m.Name, m.Command, jsonStrMap(m.Env), jsonStrSlice(m.Args)...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("the http transport has no URL")
		}
		if err := validateMCPURL(ctx, m.URL); err != nil {
			return nil, err
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("the sse transport has no URL")
		}
		if err := validateMCPURL(ctx, m.URL); err != nil {
			return nil, err
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	if err := validatePanelMCPConfig(m); err != nil {
		return err
	}
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] automatic discovery at startup: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		if err := validatePanelMCPConfig(m); err != nil {
			log.Printf("[mcp] automatic discovery of %s skipped: %v", m.Name, err)
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] automatic discovery of %s at startup failed: %v", m.Name, err)
		}
		cancel()
	}
}
