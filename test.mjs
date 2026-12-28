import test from "node:test";
import assert from "node:assert/strict";
import worker, { diagnoseMcpConfig } from "./worker.js";

test("diagnoseMcpConfig catches broken sample with comments, trailing commas, npx -y, relative path, placeholder env", () => {
  const broken = `{
    // comment
    "mcpServers": {
      "fs": {
        "command": "npx",
        "args": ["@modelcontextprotocol/server-filesystem", "./docs"],
        "env": { "API_KEY": "YOUR_API_KEY" },
      }
    }
  }`;
  const res = diagnoseMcpConfig(broken, "claude-desktop");
  assert.equal(res.ok, true);
  assert.equal(res.valid_json, false);
  const rules = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(rules.has("JSON_SYNTAX"));
  assert.ok(rules.has("GUI_PATH_NPX_UVX"));
  assert.ok(rules.has("NPX_MISSING_YES"));
  assert.ok(rules.has("RELATIVE_PATH"));
  assert.ok(rules.has("PLACEHOLDER_ENV"));
  assert.equal(res.patched_config.mcpServers.fs.args[0], "-y");
});

test("diagnoseMcpConfig detects hardcoded secret and missing args array", () => {
  const res = diagnoseMcpConfig({
    mcpServers: {
      github: {
        command: "/usr/local/bin/node",
        args: "/opt/mcp/server.js",
        env: { TOKEN: "ghp" + "_" + "1".repeat(30) },
      },
    },
  });
  const rules = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(rules.has("MISSING_ARGS_ARRAY"));
  assert.ok(rules.has("HARDCODED_SECRET"));
  assert.deepEqual(res.patched_config.mcpServers.github.args, ["/opt/mcp/server.js"]);
});

test("diagnoseMcpConfig passes clean absolute config with score 100", () => {
  const res = diagnoseMcpConfig({
    mcpServers: {
      clean: {
        command: "/opt/homebrew/bin/npx",
        args: ["-y", "@modelcontextprotocol/server-memory"],
      },
    },
  });
  assert.equal(res.score, 100);
  assert.equal(res.findings.length, 0);
});

test("diagnoseMcpConfig flags STDIO_POLLUTION_RISK on --verbose/--debug", () => {
  const res = diagnoseMcpConfig({
    mcpServers: {
      noisy: {
        command: "/opt/homebrew/bin/npx",
        args: ["-y", "@modelcontextprotocol/server-memory", "--verbose"],
      },
    },
  });
  assert.ok(res.findings.some((f) => f.rule_id === "STDIO_POLLUTION_RISK"));
});

test("Worker serves Dual-Audience routes and enforces 413/400", async () => {
  for (const path of ["/", "/SKILL.md", "/llms.txt", "/openapi.json", "/health"]) {
    const r = await worker.fetch(new Request(`https://example.com${path}`));
    assert.equal(r.status, 200, `Expected 200 for ${path}`);
    assert.ok(r.headers.get("x-content-type-options") === "nosniff");
    assert.ok((await r.text()).length > 20);
  }

  const bad = await worker.fetch(
    new Request("https://example.com/diagnose", { method: "POST", body: "not-json" })
  );
  assert.equal(bad.status, 400);

  const big = await worker.fetch(
    new Request("https://example.com/diagnose", {
      method: "POST",
      body: JSON.stringify({ config: "a".repeat(70000) }),
    })
  );
  assert.equal(big.status, 413);
});
