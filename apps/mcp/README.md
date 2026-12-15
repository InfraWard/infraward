# InfraWard MCP server

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server for InfraWard. It lets an
MCP client (Claude Desktop, Cursor, VS Code, Claude Code…) query the inventory in natural language:
which servers run Debian 12, what is exposed to a critical CVE, which certificates expire this month…

- **Read-only.** It only sends `GET` requests to the existing REST API (no database access) and has
  no tool that changes anything. Use a token with the `read` scope anyway.
- **Authenticated with a personal API token** (`Authorization: Bearer iwt_…`, DESIGN §14). It sees
  exactly what the token's user can read, and the API's permissions and audit log apply as usual.
- **stdio transport.** The client starts it as a local process; it opens no port. Built on the
  MCP TypeScript SDK v2 (`@modelcontextprotocol/server`), it serves both the 2026-07-28 protocol
  revision and clients that still open with the 2025 handshake.

## Setup

1. In InfraWard, go to **Settings › API tokens** and create a token with scope **`read`** and the
   shortest expiry that suits you. Copy it: it is only shown once.
2. Build the server (Node.js ≥ 24):

   ```bash
   pnpm install
   pnpm --filter @infraward/mcp... build   # also builds @infraward/shared-types
   ```

   The entry point is `apps/mcp/dist/main.js`.
3. Configure your MCP client with these environment variables:

   | Variable | Required | Description |
   |---|---|---|
   | `INFRAWARD_URL` | yes | Base URL of the API. Behind the `web` image it is the site plus `/api` (`https://infraward.example.com/api`); against the API directly, its root (`http://localhost:3000`). Use the final `https` URL: redirects are not followed, so the token never travels to another address. |
   | `INFRAWARD_TOKEN` | yes | The API token (`iwt_…`). |
   | `INFRAWARD_TIMEOUT_MS` | no | Timeout of each API request (default `30000`). |
   | `INFRAWARD_MAX_OUTPUT_CHARS` | no | Maximum characters returned by one tool call (default `60000`); longer answers are cut with a note asking for narrower filters. |

### Claude Desktop

`claude_desktop_config.json` (Settings › Developer › Edit config):

```json
{
  "mcpServers": {
    "infraward": {
      "command": "node",
      "args": ["/path/to/infraward/apps/mcp/dist/main.js"],
      "env": {
        "INFRAWARD_URL": "https://infraward.example.com/api",
        "INFRAWARD_TOKEN": "iwt_…"
      }
    }
  }
}
```

### Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project) takes the same `mcpServers` object as
Claude Desktop.

### Claude Code

```bash
claude mcp add infraward \
  -e INFRAWARD_URL=https://infraward.example.com/api \
  -e INFRAWARD_TOKEN=iwt_… \
  -- node /path/to/infraward/apps/mcp/dist/main.js
```

### VS Code

`.vscode/mcp.json`, asking for the token instead of storing it in the file:

```json
{
  "inputs": [
    { "type": "promptString", "id": "infraward-token", "description": "InfraWard API token", "password": true }
  ],
  "servers": {
    "infraward": {
      "type": "stdio",
      "command": "node",
      "args": ["/path/to/infraward/apps/mcp/dist/main.js"],
      "env": {
        "INFRAWARD_URL": "https://infraward.example.com/api",
        "INFRAWARD_TOKEN": "${input:infraward-token}"
      }
    }
  }
}
```

The client's configuration file holds the token: keep it out of version control, and revoke the
token in Settings › API tokens when you stop using it.

## Tools

Every tool is annotated `readOnlyHint: true` and maps to one `GET` endpoint. Lists are paged
(`limit`, default 20 and at most 100; `offset`) and return `total` and `nextOffset`.

| Tool | Endpoint | What it returns |
|---|---|---|
| `list_assets` | `GET /assets` | Assets filtered by type, status, tag, role, project, name or facts (a summary per asset; facts on request) |
| `get_asset` | `GET /assets/{id}` | One asset in full (facts, connection, effective policy, duplicates), without its secret references |
| `get_asset_relations` | `GET /assets/{id}/relations` | Parent, children and other relations in both directions |
| `get_asset_vulnerabilities` | `GET /assets/{id}/vulnerabilities` | The asset's CVEs with packages, severity, priority and fixed versions |
| `get_asset_domains` | `GET /assets/{id}/domains` | Domains and DNS records that point to or are served by the asset |
| `list_vulnerabilities` | `GET /vulnerabilities` | CVEs across the inventory with severity, priority, KEV/EPSS and what they affect |
| `get_vulnerability` | `GET /vulnerabilities/{id}` | One CVE: details, fixed versions and the tree of affected assets |
| `get_dashboard_summary` | `GET /dashboard` | Assets by type, pending enrollments, fixable CRITICAL/HIGH, warnings, recent activity |
| `list_expirations` | `GET /dashboard/widgets/expirations` | Domains and certificates that expire soonest |
| `list_projects` | `GET /projects` | Projects with their asset and vulnerability counts |
| `get_project` | `GET /projects/{id}` | One project with its members |
| `list_tags` | `GET /tags` | Tags in use |
| `list_notifications` | `GET /notifications` | The user's in-app alerts (reading them does not mark them as read) |
| `list_job_runs` | `GET /jobs` | History of collections, discoveries and scans, with state and error |

Endpoints that need the web session (`/auth/*`, `/api-tokens`), that reveal secrets (the
credentials vault), that open a terminal or that have side effects even as a `GET` (such as
`/vulnerabilities/new`, which starts counting from the first call) are deliberately left out.

## Errors

API errors come back as tool errors with a message the model can act on: `401` (token invalid,
expired, revoked or its user disabled), `403` (the user's role cannot read that, or the endpoint
needs the web session), `404`, `429` with `Retry-After`, a timeout or an unreachable URL. The
token never appears in a message or a log; the server only writes to stderr.

## Development

```bash
pnpm --filter @infraward/mcp test     # Vitest, with fetch mocked
pnpm --filter @infraward/mcp lint
pnpm --filter @infraward/mcp build
```

To try it by hand, [MCP Inspector](https://github.com/modelcontextprotocol/inspector):

```bash
INFRAWARD_URL=http://localhost:3000 INFRAWARD_TOKEN=iwt_… \
  npx @modelcontextprotocol/inspector node apps/mcp/dist/main.js
```
