# IMTREX MCP Stdio Server

`cmd/imtrex-mcp-server` is a standalone Model Context Protocol (MCP) server that exposes a running IMTREX instance over JSON-RPC 2.0 on standard input and standard output. It uses only the Go standard library and calls IMTREX's authenticated HTTP API, so authentication, scoping, and audit rules stay in the IMTREX server. It never connects to the datalayer directly.

## Build

```sh
go build -o imtrex-mcp-server ./cmd/imtrex-mcp-server
```

## Configuration

The server reads configuration from environment variables and optional flags:

| Setting | Flag | Environment variable | Default | Required |
| --- | --- | --- | --- | --- |
| IMTREX API base URL | `-url` | `IMTREX_URL` | `http://127.0.0.1:8787` | No |
| IMTREX bearer token | `-token` | `IMTREX_API_TOKEN` | none | Yes |

- `IMTREX_API_TOKEN` is a valid IMTREX JWT, for example the `token` returned by `POST /api/auth/login` with username `IMTREX`.
- When no token is configured, startup fails with a non-zero exit code and an error on stderr. Nothing is written to stdout.
- Flags override environment variables. Use the environment variables for IDE configurations so the token does not appear in process arguments.
- All diagnostics go to stderr; stdout carries only JSON-RPC 2.0 messages.

## Protocol behavior

- Transport: newline-delimited JSON-RPC 2.0 on stdio.
- Methods: `initialize`, `notifications/initialized` (notification, no response), `tools/list`, and `tools/call`.
- Protocol version negotiation: supports `2025-11-25` and `2025-06-18`. A requested supported version is echoed; any other version receives `2025-11-25`.
- Incoming message limit: 8 MiB per line. An overlong line is rejected with a JSON-RPC error (`-32600`) and the server keeps running.
- Invalid JSON returns `-32700`; unknown methods return `-32601`; invalid protocol parameters or unknown tools return `-32602`.
- Tool argument validation errors and IMTREX HTTP 4xx/5xx responses are returned as MCP tool results with `isError: true` and a text explanation. The stdio server does not crash or exit on API errors.

## Tools

| Tool | IMTREX API | Arguments |
| --- | --- | --- |
| `list_tasks` | `GET /api/tasks` | None |
| `get_task` | `GET /api/tasks/{task_id}` | `task_id` (required string) |
| `start_task` | `POST /api/tasks` | `goal` (required string; at least 80 characters unless it includes `[targetless]`), `description`, `name`, `timeout_seconds` |
| `pause_task` | `POST /api/tasks/{task_id}/control` with `{"action":"pause"}` | `task_id` (required string) |
| `resume_task` | `POST /api/tasks/{task_id}/control` with `{"action":"resume"}` | `task_id` (required string) |
| `get_task_coverage` | `GET /api/tasks/{task_id}/coverage` | `task_id` (required string) |
| `get_task_egress` | `GET /api/tasks/{task_id}/egress` | `task_id` (required string) |
| `list_findings` | `GET /api/exploration/findings` | `task_id`, `severity`, `status`, `vulnclass`, `query`, `sort`, `asset_scope`, `verification_status`, `report_state`, `page` (default 1), `limit` (1 to 200, default 20) |
| `get_finding` | `GET /api/exploration/findings/{finding_id}` | `finding_id` (required positive integer), `context_task` |
| `start_finding_retest` | `POST /api/exploration/findings/{finding_id}/retests` | `finding_id` (required positive integer), `notes` (up to 64 KiB) |
| `get_task_report` | `GET /api/report?task={task_id}` | `task_id` (required string) |

Tool responses use one MCP text content block. JSON endpoints return the IMTREX JSON body as text; `get_task_report` returns the Markdown report text. Unknown tool arguments are rejected.

## IDE configuration

Example generic MCP client configuration (Claude Desktop, Cursor, and similar clients):

```json
{
  "mcpServers": {
    "imtrex": {
      "command": "/absolute/path/to/imtrex-mcp-server",
      "args": [],
      "env": {
        "IMTREX_URL": "http://127.0.0.1:8787",
        "IMTREX_API_TOKEN": "<your-imtrex-jwt>"
      }
    }
  }
}
```

For VS Code `.vscode/mcp.json`, use the same command and environment under the `servers` key:

```json
{
  "servers": {
    "imtrex": {
      "type": "stdio",
      "command": "/absolute/path/to/imtrex-mcp-server",
      "args": [],
      "env": {
        "IMTREX_URL": "http://127.0.0.1:8787",
        "IMTREX_API_TOKEN": "<your-imtrex-jwt>"
      }
    }
  }
}
```

Keep `IMTREX_API_TOKEN` out of committed files. The token grants the same access as the IMTREX account that issued it.

## Tests

```sh
go test -race -v ./cmd/imtrex-mcp-server
```
