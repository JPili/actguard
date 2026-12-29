import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { initProject, resolveCliVersion, runCli, runMcpProxy } from "../src/index.js";

function createTestIo(fetchImpl?: typeof fetch, cwd?: string) {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const outChunks: string[] = [];
  const errChunks: string[] = [];
  stdout.setEncoding("utf8");
  stderr.setEncoding("utf8");
  stdout.on("data", (chunk: string) => outChunks.push(chunk));
  stderr.on("data", (chunk: string) => errChunks.push(chunk));
  return {
    stdin,
    stdout,
    stderr,
    fetch: fetchImpl,
    cwd,
    readStdout: () => outChunks.join(""),
    readStderr: () => errChunks.join(""),
  };
}

describe("actguard CLI init", () => {
  it("writes starter config, mcp-policies, and .env.example without real secrets", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "actguard-cli-init-"));
    try {
      const res = await initProject(tmpDir);
      expect(res.created).toHaveLength(3);
      expect(res.skipped).toHaveLength(0);

      const envContent = await readFile(path.join(tmpDir, ".env.example"), "utf8");
      expect(envContent).toContain("ACTGUARD_LISTEN_ADDR=127.0.0.1:8080");
      expect(envContent).toContain("ACTGUARD_IDLE_REAPER=false");
      expect(envContent).toMatch(/^ACTGUARD_ORIGIN_SECRET=$/m);
      expect(envContent).toContain("whsec_test_placeholder_change_me");
      expect(envContent).not.toContain("whsec_live_");

      const policies = JSON.parse(
        await readFile(path.join(tmpDir, "mcp-policies.json"), "utf8"),
      ) as { policies: Array<{ tool_name: string; risk_tier: string }> };
      expect(policies.policies.some((p) => p.tool_name === "stripe.refund")).toBe(true);
      expect(policies.policies.some((p) => p.tool_name === "shell.exec" && p.risk_tier === "BLOCKED")).toBe(true);

      // Re-running without --force skips existing files
      const second = await initProject(tmpDir);
      expect(second.created).toHaveLength(0);
      expect(second.skipped).toHaveLength(3);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("actguard CLI mcp-proxy", () => {
  it("bridges stdio JSON-RPC frames to HTTP /mcp, preserves Mcp-Session-Id, and blocks smuggled tool names", async () => {
    const seenHeaders: Array<{ session?: string; role?: string }> = [];
    let upstreamCalls = 0;

    const io = createTestIo(async (_input, init) => {
      upstreamCalls++;
      const headers = new Headers(init?.headers);
      seenHeaders.push({
        session: headers.get("Mcp-Session-Id") ?? undefined,
        role: headers.get("X-Sandbox-Role") ?? undefined,
      });

      const req = JSON.parse(String(init?.body)) as { id: number; method: string };
      if (req.method === "initialize") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { protocolVersion: "2025-03-26" } }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              "Mcp-Session-Id": "sess-xyz-1",
            },
          },
        );
      }

      return new Response(
        `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { ok: true } })}\n\n`,
        {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        },
      );
    });

    const proxyPromise = runMcpProxy({
      url: "http://127.0.0.1:8080/mcp",
      role: "operator",
      io,
    });

    io.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    io.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "refund\u200B_all", arguments: {} },
      }) + "\n",
    );
    io.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "orders.lookup", arguments: { order_id: "ord_1" } },
      }) + "\n",
    );
    io.stdin.end();

    const exitCode = await proxyPromise;
    expect(exitCode).toBe(0);
    expect(upstreamCalls).toBe(2); // smuggled frame #2 rejected locally without hitting upstream
    expect(seenHeaders[0]?.role).toBe("operator");
    expect(seenHeaders[1]?.session).toBe("sess-xyz-1");

    const lines = io
      .readStdout()
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { id: number; error?: { code: number }; result?: unknown });
    expect(lines).toHaveLength(3);
    expect(lines[0]?.id).toBe(1);
    expect(lines[1]?.id).toBe(2);
    expect(lines[1]?.error?.code).toBe(-32003);
    expect(lines[2]?.id).toBe(3);
    expect(lines[2]?.result).toEqual({ ok: true });
  });
});

describe("actguard CLI status", () => {
  it("prints JSON status metrics", async () => {
    const io = createTestIo(async (input) => {
      const url = String(input);
      if (url.endsWith("/healthz")) {
        return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          metrics: { total_actions: 7, in_flight: 1, needs_reconciliation: 0, completed: 5, rejected: 1 },
          generated_at: "2026-12-17T00:00:00Z",
        }),
        { status: 200 },
      );
    });

    const code = await runCli(["status", "--url", "http://127.0.0.1:8080", "--json"], io);
    expect(code).toBe(0);
    const parsed = JSON.parse(io.readStdout()) as {
      health: { status: string };
      metrics: { total_actions: number; completed: number };
    };
    expect(parsed.health.status).toBe("ok");
    expect(parsed.metrics.total_actions).toBe(7);
    expect(parsed.metrics.completed).toBe(5);
  });

  it("loads controlPlaneUrl and defaultRole from actguard.config.json unless overridden by flags", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "actguard-cli-cfg-"));
    try {
      await writeFile(
        path.join(tmpDir, "actguard.config.json"),
        JSON.stringify({
          version: 1,
          controlPlaneUrl: "http://127.0.0.1:9090/",
          defaultRole: "approver",
        }),
        "utf8",
      );

      const seen: Array<{ url: string; role: string | null }> = [];
      const io = createTestIo(async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        seen.push({ url, role: headers.get("X-Sandbox-Role") });
        if (url.endsWith("/healthz")) {
          return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
        }
        return new Response(JSON.stringify({ metrics: { total_actions: 2 } }), { status: 200 });
      }, tmpDir);

      const code = await runCli(["status", "--json"], io);
      expect(code).toBe(0);
      expect(seen.every((s) => s.url.startsWith("http://127.0.0.1:9090/"))).toBe(true);
      expect(seen.some((s) => s.role === "approver")).toBe(true);

      // Explicit CLI flags override actguard.config.json
      seen.length = 0;
      const overrideIo = createTestIo(async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        seen.push({ url, role: headers.get("X-Sandbox-Role") });
        if (url.endsWith("/healthz")) {
          return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
        }
        return new Response(JSON.stringify({ metrics: { total_actions: 1 } }), { status: 200 });
      }, tmpDir);
      const code2 = await runCli(
        ["status", "--url", "http://127.0.0.1:8081", "--role", "viewer", "--json"],
        overrideIo,
      );
      expect(code2).toBe(0);
      expect(seen.every((s) => s.url.startsWith("http://127.0.0.1:8081/"))).toBe(true);
      expect(seen.some((s) => s.role === "viewer")).toBe(true);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("actguard CLI version and runtime policy loading", () => {
  it("prints the package version for --version, -v, and version with exit code 0", async () => {
    const pkg = JSON.parse(
      await readFile(new URL("../package.json", import.meta.url), "utf8"),
    ) as { version: string };
    expect(resolveCliVersion()).toBe(pkg.version);

    for (const flag of ["--version", "-v", "version"]) {
      const io = createTestIo();
      const code = await runCli([flag], io);
      expect(code).toBe(0);
      expect(io.readStdout().trim()).toBe(pkg.version);
      expect(io.readStderr()).toBe("");
    }
  });

  it("enforces local mcp-policies.json and actguard.config.json in mcp-proxy", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "actguard-cli-policy-"));
    try {
      await writeFile(
        path.join(tmpDir, "actguard.config.json"),
        JSON.stringify({
          version: 1,
          controlPlaneUrl: "http://127.0.0.1:9191",
          defaultRole: "operator",
        }),
        "utf8",
      );
      await writeFile(
        path.join(tmpDir, "mcp-policies.json"),
        JSON.stringify({
          policies: [
            { tool_name: "orders.lookup", risk_tier: "READ_AUTO" },
            { tool_name: "custom.blocked", risk_tier: "BLOCKED" },
          ],
        }),
        "utf8",
      );

      const upstreamUrls: string[] = [];
      const io = createTestIo(async (input, init) => {
        upstreamUrls.push(String(input));
        const req = JSON.parse(String(init?.body)) as { id: number };
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { ok: true } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }, tmpDir);

      const promise = runCli(["mcp-proxy"], io);
      io.stdin.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "custom.blocked", arguments: {} },
        }) + "\n",
      );
      io.stdin.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "unlisted.tool", arguments: {} },
        }) + "\n",
      );
      io.stdin.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "orders.lookup", arguments: { order_id: "ord_9" } },
        }) + "\n",
      );
      io.stdin.end();

      const code = await promise;
      expect(code).toBe(0);
      expect(upstreamUrls).toEqual(["http://127.0.0.1:9191/mcp"]);

      const lines = io
        .readStdout()
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l) as { id: number; error?: { code: number }; result?: unknown });
      expect(lines).toHaveLength(3);
      expect(lines[0]?.error?.code).toBe(-32003);
      expect(lines[1]?.error?.code).toBe(-32003);
      expect(lines[2]?.result).toEqual({ ok: true });
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("fails closed with exit code 2 when --config or --policies is invalid", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "actguard-cli-badcfg-"));
    try {
      await writeFile(path.join(tmpDir, "bad-policies.json"), '{"policies":[{"tool_name":"x","risk_tier":"UNKNOWN"}]}', "utf8");
      const io1 = createTestIo(undefined, tmpDir);
      expect(await runCli(["mcp-proxy", "--policies", "bad-policies.json"], io1)).toBe(2);
      expect(io1.readStderr()).toContain("Invalid risk_tier");

      const io2 = createTestIo(undefined, tmpDir);
      expect(await runCli(["status", "--config", "does-not-exist.json"], io2)).toBe(2);
      expect(io2.readStderr()).toContain("Failed to read config file");
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
