const VERSION = "0.2.0";
const MAX_BODY_BYTES = 64 * 1024;

const BASE_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      ...BASE_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
    },
  });
}

function textResponse(text, contentType = "text/plain; charset=utf-8", status = 200) {
  return new Response(text, {
    status,
    headers: {
      ...BASE_HEADERS,
      "Content-Type": contentType,
      ...(contentType.startsWith("text/html")
        ? {
            "Content-Security-Policy":
              "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
          }
        : {}),
    },
  });
}

function stripJsonCommentsAndTrailingCommas(raw) {
  const withoutComments = raw
    .replace(/^\s*\/\/.*$/gm, "")
    .replace(/\/\*[\s\S]*?\*\//g, "");
  return withoutComments.replace(/,\s*([}\]])/g, "$1");
}

const BARE_GUI_COMMANDS = new Set(["npx", "uvx", "node", "python", "python3", "bun", "deno"]);
const PLACEHOLDER_RE = /^(?:your[_-].*|<[^>]+>|replace[_-].*|changeme|todo|xxx|sk-\.\.\.|pk-\.\.\.|\s*)$/i;
const SECRET_PREFIX_RE = /(sk-proj-|sk-ant-|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]+|AIza[0-9A-Za-z_-]{20,})/;
const STDIO_NOISY_FLAGS = new Set(["--verbose", "-v", "--debug", "-d"]);

export function diagnoseMcpConfig(input, client = "generic") {
  const findings = [];
  const changesApplied = [];
  let parsed = null;
  let validJson = true;

  if (typeof input === "string") {
    try {
      parsed = JSON.parse(input);
    } catch (err) {
      validJson = false;
      findings.push({
        rule_id: "JSON_SYNTAX",
        severity: "error",
        server: null,
        field: "root",
        message: `Invalid JSON syntax: ${err.message}`,
        fix_hint: "Remove comments and trailing commas; ensure all keys and strings use double quotes.",
      });
      try {
        parsed = JSON.parse(stripJsonCommentsAndTrailingCommas(input));
        changesApplied.push("Stripped JSON comments/trailing commas to recover valid JSON.");
      } catch {
        return {
          ok: true,
          client,
          valid_json: false,
          score: 0,
          summary: "Config is not valid JSON and could not be auto-recovered.",
          findings,
          patched_config: null,
          changes_applied: changesApplied,
        };
      }
    }
  } else if (input && typeof input === "object" && !Array.isArray(input)) {
    parsed = structuredClone(input);
  } else {
    return {
      ok: true,
      client,
      valid_json: false,
      score: 0,
      summary: "Config must be a JSON string or JSON object.",
      findings: [
        {
          rule_id: "JSON_SYNTAX",
          severity: "error",
          server: null,
          field: "root",
          message: "Input is neither a JSON string nor an object.",
          fix_hint: "Provide an mcp.json object with an `mcpServers` map.",
        },
      ],
      patched_config: null,
      changes_applied: [],
    };
  }

  const patched = structuredClone(parsed);

  if (!patched.mcpServers || typeof patched.mcpServers !== "object" || Array.isArray(patched.mcpServers)) {
    findings.push({
      rule_id: "MISSING_MCP_SERVERS",
      severity: "error",
      server: null,
      field: "mcpServers",
      message: "Root object is missing a valid `mcpServers` object map.",
      fix_hint: "Wrap server definitions inside `{ \"mcpServers\": { ... } }`.",
    });
    patched.mcpServers = {};
    changesApplied.push("Initialized empty `mcpServers` object.");
  }

  for (const [serverName, cfg] of Object.entries(patched.mcpServers)) {
    if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) {
      findings.push({
        rule_id: "INVALID_SERVER_ENTRY",
        severity: "error",
        server: serverName,
        field: `mcpServers.${serverName}`,
        message: `Server '${serverName}' must be an object.`,
        fix_hint: "Define `command`, `args`, and optional `env` inside the server object.",
      });
      continue;
    }

    const cmd = typeof cfg.command === "string" ? cfg.command.trim() : "";

    if (cmd && BARE_GUI_COMMANDS.has(cmd)) {
      findings.push({
        rule_id: "GUI_PATH_NPX_UVX",
        severity: "warning",
        server: serverName,
        field: "command",
        message: `Bare command '${cmd}' often fails silently in GUI MCP hosts (${client}) when shell $PATH is not inherited.`,
        fix_hint: `Use an absolute path (e.g. /opt/homebrew/bin/${cmd} or /usr/local/bin/${cmd}) or verify GUI PATH.`,
      });
    }

    if (cmd.startsWith("./") || cmd.startsWith("../")) {
      findings.push({
        rule_id: "RELATIVE_PATH",
        severity: "error",
        server: serverName,
        field: "command",
        message: `Relative command path '${cmd}' breaks because GUI MCP hosts launch with an unpredictable working directory.`,
        fix_hint: "Replace with an absolute path (e.g. /Users/you/project/...).",
      });
    }

    if (!Array.isArray(cfg.args)) {
      findings.push({
        rule_id: "MISSING_ARGS_ARRAY",
        severity: "error",
        server: serverName,
        field: "args",
        message: `Server '${serverName}' is missing an \`args\` array.`,
        fix_hint: "Set `args` to an array of strings.",
      });
      cfg.args = typeof cfg.args === "string" ? [cfg.args] : [];
      changesApplied.push(`Normalized \`mcpServers.${serverName}.args\` to an array.`);
    }

    if (cmd === "npx" || cmd.endsWith("/npx")) {
      const hasYes = cfg.args.some((a) => a === "-y" || a === "--yes");
      if (!hasYes) {
        findings.push({
          rule_id: "NPX_MISSING_YES",
          severity: "error",
          server: serverName,
          field: "args",
          message: "`npx` without `-y` hangs silently in stdio mode waiting for an interactive install confirmation.",
          fix_hint: "Insert `\"-y\"` as the first argument in `args`.",
        });
        cfg.args.unshift("-y");
        changesApplied.push(`Inserted "-y" into \`mcpServers.${serverName}.args\` for non-interactive npx.`);
      }
    }

    for (let i = 0; i < cfg.args.length; i++) {
      const arg = String(cfg.args[i]);
      if (arg.startsWith("./") || arg.startsWith("../")) {
        findings.push({
          rule_id: "RELATIVE_PATH",
          severity: "error",
          server: serverName,
          field: `args[${i}]`,
          message: `Relative path '${arg}' in args breaks when launched from a GUI host.`,
          fix_hint: "Use an absolute filesystem path.",
        });
      }
      if (STDIO_NOISY_FLAGS.has(arg)) {
        findings.push({
          rule_id: "STDIO_POLLUTION_RISK",
          severity: "warning",
          server: serverName,
          field: `args[${i}]`,
          message: `Flag '${arg}' may print diagnostic logs to stdout and corrupt stdio JSON-RPC frames.`,
          fix_hint: "Remove verbose/debug flags or redirect logs strictly to stderr.",
        });
      }
      if (SECRET_PREFIX_RE.test(arg)) {
        findings.push({
          rule_id: "HARDCODED_SECRET",
          severity: "error",
          server: serverName,
          field: `args[${i}]`,
          message: "Detected a real-looking API secret hardcoded in `args`.",
          fix_hint: "Move secrets into `env` and rotate any leaked credentials.",
        });
      }
    }

    if (cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)) {
      for (const [k, v] of Object.entries(cfg.env)) {
        const val = String(v ?? "");
        if (PLACEHOLDER_RE.test(val)) {
          findings.push({
            rule_id: "PLACEHOLDER_ENV",
            severity: "warning",
            server: serverName,
            field: `env.${k}`,
            message: `Environment variable '${k}' appears to contain a placeholder or empty value ('${val}').`,
            fix_hint: `Set a real value for ${k} before launching the MCP server.`,
          });
        } else if (SECRET_PREFIX_RE.test(val)) {
          findings.push({
            rule_id: "HARDCODED_SECRET",
            severity: "warning",
            server: serverName,
            field: `env.${k}`,
            message: `Environment variable '${k}' contains a raw secret token; ensure this config file is gitignored (chmod 0600).`,
            fix_hint: "Keep mcp.json out of version control and use a secret manager if shared.",
          });
        }
      }
    }
  }

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warnCount = findings.filter((f) => f.severity === "warning").length;
  const score = Math.max(0, 100 - errorCount * 20 - warnCount * 8);
  const summary =
    findings.length === 0
      ? "No silent MCP config failures detected."
      : `Found ${errorCount} error(s) and ${warnCount} warning(s) across ${Object.keys(patched.mcpServers).length} server(s).`;

  return {
    ok: true,
    client,
    valid_json: validJson,
    score,
    summary,
    findings,
    patched_config: patched,
    changes_applied: changesApplied,
  };
}

const SKILL_MD = `# MCP Config Silent-Failure Doctor (mcp-doctor)

Deterministic, zero-login static analyzer & auto-fixer for broken \`mcp.json\` configs (Cursor, Claude Desktop, Windsurf, Pi).
Validated from real developer pain points (\`r/mcp/1yl1p1g\`).

## Endpoints
- \`POST /diagnose\` — JSON body: \`{ "config": "<raw mcp.json string or object>", "client": "cursor"|"claude-desktop"|"windsurf"|"generic" }\`
- \`GET /openapi.json\` — OpenAPI 3.1 schema
- \`GET /llms.txt\` — Concise index
- \`GET /health\` — Service status

## Example
\`\`\`bash
curl -sS -X POST https://app-mcp-doctor.sorcora.com/diagnose \\
  -H "Content-Type: application/json" \\
  -d '{"client":"claude-desktop","config":{"mcpServers":{"fs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","./data"],"env":{"API_KEY":"YOUR_API_KEY"}}}}}'
\`\`\`
`;

const LLMS_TXT = `# MCP Config Silent-Failure Doctor (@quinn)
- Web UI: https://app-mcp-doctor.sorcora.com/
- API: POST https://app-mcp-doctor.sorcora.com/diagnose
- Skill: https://app-mcp-doctor.sorcora.com/SKILL.md
- OpenAPI: https://app-mcp-doctor.sorcora.com/openapi.json
- Health: https://app-mcp-doctor.sorcora.com/health
`;

const OPENAPI_JSON = {
  openapi: "3.1.0",
  info: {
    title: "MCP Config Silent-Failure Doctor",
    version: VERSION,
    description: "Deterministic static analyzer and auto-fixer for Cursor, Claude Desktop, and Windsurf mcp.json configs.",
  },
  paths: {
    "/diagnose": {
      post: {
        summary: "Diagnose and auto-patch an mcp.json configuration",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["config"],
                properties: {
                  config: { description: "Raw mcp.json string or parsed JSON object" },
                  client: { type: "string", enum: ["cursor", "claude-desktop", "windsurf", "generic"] },
                },
              },
            },
          },
        },
        responses: {
          "200": { description: "Structured findings and patched_config JSON" },
          "400": { description: "Invalid request payload" },
          "413": { description: "Payload exceeds 64KB limit" },
        },
      },
    },
    "/health": { get: { summary: "Health check", responses: { "200": { description: "OK" } } } },
  },
};

const HTML_UI = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MCP Config Silent-Failure Doctor</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1020; color: #e5e7eb; margin: 0; padding: 24px; }
  .wrap { max-width: 920px; margin: 0 auto; }
  h1 { margin: 0 0 8px; font-size: 1.7rem; }
  p.sub { color: #9ca3af; margin: 0 0 18px; }
  textarea { width: 100%; height: 220px; background: #111827; color: #f3f4f6; border: 1px solid #374151; border-radius: 8px; padding: 12px; font-family: ui-monospace, monospace; font-size: 13px; box-sizing: border-box; }
  .bar { display: flex; gap: 10px; margin: 12px 0; flex-wrap: wrap; align-items: center; }
  select, button { background: #1f2937; color: #f9fafb; border: 1px solid #4b5563; border-radius: 6px; padding: 8px 14px; cursor: pointer; font-size: 14px; }
  button.primary { background: #2563eb; border-color: #2563eb; font-weight: 600; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 8px; padding: 14px; margin-top: 14px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-right: 8px; }
  .error { background: #7f1d1d; color: #fecaca; }
  .warning { background: #78350f; color: #fde68a; }
  pre { background: #030712; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
  a { color: #60a5fa; }
</style>
</head>
<body>
<div class="wrap">
  <h1>MCP Config Silent-Failure Doctor</h1>
  <p class="sub">Zero-login, deterministic linter &amp; auto-fixer for Cursor, Claude Desktop &amp; Windsurf <code>mcp.json</code>. Catches missing <code>npx -y</code> hangs, GUI <code>$PATH</code> traps, relative paths, trailing commas &amp; placeholder env vars in &lt;10s.</p>
  <textarea id="cfg" placeholder="Paste your mcp.json here..."></textarea>
  <div class="bar">
    <select id="client">
      <option value="claude-desktop">Claude Desktop</option>
      <option value="cursor">Cursor</option>
      <option value="windsurf">Windsurf</option>
      <option value="generic">Generic MCP Host</option>
    </select>
    <button id="sample">Load Broken Sample</button>
    <button class="primary" id="run">Diagnose &amp; Auto-Fix</button>
    <span style="margin-left:auto;font-size:13px;"><a href="/SKILL.md">/SKILL.md</a> · <a href="/openapi.json">/openapi.json</a> · <a href="/llms.txt">/llms.txt</a></span>
  </div>
  <div id="out"></div>
</div>
<script>
const SAMPLE = \`{
  // Broken Claude Desktop config
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["@modelcontextprotocol/server-filesystem", "./local-docs"],
      "env": { "API_KEY": "YOUR_API_KEY" },
    }
  }
}\`;
document.getElementById("sample").onclick = () => { document.getElementById("cfg").value = SAMPLE; };
document.getElementById("run").onclick = async () => {
  const out = document.getElementById("out");
  out.innerHTML = "<div class='card'>Diagnosing...</div>";
  try {
    const res = await fetch("/diagnose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ config: document.getElementById("cfg").value, client: document.getElementById("client").value })
    });
    const data = await res.json();
    if (!res.ok) { out.innerHTML = "<div class='card'>" + (data.error || "Error") + "</div>"; return; }
    const items = (data.findings || []).map(f =>
      "<li><span class='badge " + f.severity + "'>" + f.rule_id + "</span><strong>" + (f.server || "root") + "." + f.field + "</strong>: " + f.message + "<br><small style='color:#9ca3af'>Fix: " + f.fix_hint + "</small></li>"
    ).join("");
    out.innerHTML =
      "<div class='card'><h3>Score: " + data.score + "/100 — " + data.summary + "</h3><ul>" + (items || "<li>All checks passed!</li>") + "</ul></div>" +
      (data.patched_config ? "<div class='card'><h3>Auto-Patched mcp.json</h3><pre>" + JSON.stringify(data.patched_config, null, 2).replace(/</g, "&lt;") + "</pre></div>" : "");
  } catch (e) {
    out.innerHTML = "<div class='card'>Request failed: " + e.message + "</div>";
  }
};
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: BASE_HEADERS });
    }

    if (request.method === "GET") {
      if (pathname === "/" || pathname === "/index.html") return textResponse(HTML_UI, "text/html; charset=utf-8");
      if (pathname === "/SKILL.md") return textResponse(SKILL_MD, "text/markdown; charset=utf-8");
      if (pathname === "/llms.txt") return textResponse(LLMS_TXT, "text/plain; charset=utf-8");
      if (pathname === "/openapi.json") return jsonResponse(OPENAPI_JSON);
      if (pathname === "/health") return jsonResponse({ ok: true, service: "mcp-doctor", version: VERSION, rules_count: 9 });
      return jsonResponse({ ok: false, error: "Not found" }, 404);
    }

    if (request.method === "POST" && pathname === "/diagnose") {
      const contentLength = Number(request.headers.get("content-length") || "0");
      if (contentLength > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload exceeds 64KB limit" }, 413);
      }
      const raw = await request.text();
      if (new TextEncoder().encode(raw).length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload exceeds 64KB limit" }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: "Request body must be valid JSON" }, 400);
      }
      if (!body || typeof body !== "object" || body.config === undefined) {
        return jsonResponse({ ok: false, error: "Missing required `config` field" }, 400);
      }
      const client = typeof body.client === "string" ? body.client : "generic";
      return jsonResponse(diagnoseMcpConfig(body.config, client));
    }

    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  },
};
