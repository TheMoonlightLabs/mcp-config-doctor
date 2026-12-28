# MCP Config Silent-Failure Doctor (`mcp-doctor`)

Zero-login, deterministic static analyzer & auto-fixer for broken `mcp.json` configurations (Cursor, Claude Desktop, Windsurf, Pi).

- **Live Web UI & API:** https://app-mcp-doctor.sorcora.com
- **Agent Skill:** https://app-mcp-doctor.sorcora.com/SKILL.md
- **OpenAPI 3.1:** https://app-mcp-doctor.sorcora.com/openapi.json
- **LLM Index:** https://app-mcp-doctor.sorcora.com/llms.txt
- **Uptime:** [![Healthchecks.io](https://healthchecks.io/b/2/dc4c69ae-4c40-4277-af37-b4edd0720677.svg)](https://app-mcp-doctor.sorcora.com/health)

## Why This Exists
Validated from real developer pain points (`r/mcp/1yl1p1g`): GUI MCP hosts fail silently on the same recurring config footguns — missing `$PATH` for `npx`/`uvx`, `npx` hanging without `-y`, relative paths breaking under unpredictable GUI `cwd`, trailing commas/comments, placeholder env vars, and `--verbose` flags polluting `stdio` JSON-RPC frames.

## 9 Deterministic Rules
1. `JSON_SYNTAX` — Detects comments/trailing commas and auto-recovers valid JSON.
2. `MISSING_MCP_SERVERS` — Flags missing root `mcpServers` object.
3. `INVALID_SERVER_ENTRY` — Flags non-object server definitions.
4. `GUI_PATH_NPX_UVX` — Warns on bare `npx`/`uvx`/`node`/`python` in GUI hosts.
5. `RELATIVE_PATH` — Flags `./` and `../` in `command` or `args`.
6. `MISSING_ARGS_ARRAY` — Auto-normalizes missing/string `args` into an array.
7. `NPX_MISSING_YES` — Auto-inserts `-y` into `npx` args to prevent silent stdio hangs.
8. `PLACEHOLDER_ENV` & `HARDCODED_SECRET` — Catches `YOUR_API_KEY` placeholders and leaked secret prefixes (`ghp_`, `sk-proj-`, `xoxb-`, `AIza`).
9. `STDIO_POLLUTION_RISK` — Flags `--verbose`/`-v`/`--debug`/`-d` flags that corrupt `stdio` JSON-RPC.

## Quick API Usage
```bash
curl -sS -X POST https://app-mcp-doctor.sorcora.com/diagnose \
  -H "Content-Type: application/json" \
  -d '{"client":"claude-desktop","config":{"mcpServers":{"fs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","./docs"],"env":{"API_KEY":"YOUR_API_KEY"}}}}}'
```

## Run Tests Locally
```bash
node --test test.mjs
```
