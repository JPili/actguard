import { mkdir, readFile, writeFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import {
  ActGuardClient,
  DEFAULT_MCP_POLICIES,
  RiskTier,
  type SandboxRoleName,
  classifyMcpTool,
} from "@jpili/actguard-sdk";

export interface CliIo {
  stdin: NodeJS.ReadableStream;
  stdout: NodeJS.WritableStream;
  stderr: NodeJS.WritableStream;
  fetch?: typeof globalThis.fetch;
}

export interface InitResult {
  directory: string;
  created: string[];
  skipped: string[];
}

function riskTierToString(tier: RiskTier): string {
  switch (tier) {
    case RiskTier.READ_AUTO:
      return "READ_AUTO";
    case RiskTier.WRITE_APPROVAL_REQUIRED:
      return "WRITE_APPROVAL_REQUIRED";
    case RiskTier.BLOCKED:
    default:
      return "BLOCKED";
  }
}

export async function initProject(
  targetDir = ".",
  options: { force?: boolean } = {},
): Promise<InitResult> {
  const resolvedDir = path.resolve(targetDir);
  await mkdir(resolvedDir, { recursive: true });

  const files: Array<{ name: string; content: string }> = [
    {
      name: "actguard.config.json",
      content:
        JSON.stringify(
          {
            version: 1,
            controlPlaneUrl: "http://127.0.0.1:8080",
            sandboxMode: true,
            defaultRole: "operator",
            idempotency: {
              leaseSeconds: 30,
            },
            telemetry: {
              otlpEndpoint: "",
              redactHeaders: [
                "authorization",
                "x-origin-secret",
                "stripe-signature",
                "cookie",
                "set-cookie",
              ],
            },
          },
          null,
          2,
        ) + "\n",
    },
    {
      name: "mcp-policies.json",
      content:
        JSON.stringify(
          {
            policies: DEFAULT_MCP_POLICIES.map((p) => ({
              tool_name: p.toolName,
              risk_tier: riskTierToString(p.riskTier),
              allowed_arg_keys: p.allowedArgKeys ?? [],
              max_amount_cents: p.maxAmountCents ?? 0,
            })),
          },
          null,
          2,
        ) + "\n",
    },
    {
      name: ".env.example",
      content: [
        "ACTGUARD_LISTEN_ADDR=127.0.0.1:8080",
        "ACTGUARD_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/actguard?sslmode=disable",
        "ACTGUARD_SANDBOX_MODE=true",
        "ACTGUARD_IDLE_REAPER=false",
        "ACTGUARD_ORIGIN_SECRET=change_me_local_origin_secret",
        "ACTGUARD_STRIPE_WEBHOOK_SECRET=whsec_test_placeholder_change_me",
        "GOMEMLIMIT=140MiB",
        "GOGC=50",
        "",
      ].join("\n"),
    },
  ];

  const created: string[] = [];
  const skipped: string[] = [];

  for (const file of files) {
    const filePath = path.join(resolvedDir, file.name);
    let exists = false;
    try {
      await readFile(filePath, "utf8");
      exists = true;
    } catch {
      exists = false;
    }

    if (exists && !options.force) {
      skipped.push(filePath);
      continue;
    }

    await writeFile(filePath, file.content, "utf8");
    created.push(filePath);
  }

  return { directory: resolvedDir, created, skipped };
}

export interface McpProxyOptions {
  url: string;
  role?: SandboxRoleName;
  actorId?: string;
  bearerToken?: string;
  originSecret?: string;
  io?: CliIo;
}

interface JsonRpcRequestFrame {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function writeJsonRpcLine(out: NodeJS.WritableStream, payload: unknown): void {
  out.write(`${JSON.stringify(payload)}\n`);
}

function extractSseJsonFrames(sseBody: string): string[] {
  const frames: string[] = [];
  let dataLines: string[] = [];
  for (const line of sseBody.split(/\r?\n/)) {
    if (line === "") {
      if (dataLines.length > 0) {
        frames.push(dataLines.join("\n"));
        dataLines = [];
      }
      continue;
    }
    if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (dataLines.length > 0) {
    frames.push(dataLines.join("\n"));
  }
  return frames;
}

export async function runMcpProxy(options: McpProxyOptions): Promise<number> {
  const io: CliIo = options.io ?? {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    fetch: globalThis.fetch,
  };
  const fetchImpl = io.fetch ?? globalThis.fetch;
  let sessionId: string | undefined;

  const rl = createInterface({
    input: io.stdin,
    crlfDelay: Infinity,
  });

  for await (const rawLine of rl) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      continue;
    }

    let req: JsonRpcRequestFrame;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequestFrame;
    } catch {
      writeJsonRpcLine(io.stdout, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      continue;
    }

    // Pre-flight tool-name smuggling guard before dispatching upstream
    if (req.method === "tools/call") {
      const toolName =
        typeof req.params?.name === "string" ? req.params.name : "";
      const verdict = classifyMcpTool(toolName);
      if (verdict.smuggled) {
        if (req.id !== undefined) {
          writeJsonRpcLine(io.stdout, {
            jsonrpc: "2.0",
            id: req.id,
            error: {
              code: -32003,
              message: verdict.reason,
              data: {
                raw_name: verdict.rawName,
                normalized_name: verdict.normalizedName,
              },
            },
          });
        }
        continue;
      }
    }

    const headers = new Headers({
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "X-Sandbox-Role": options.role ?? "operator",
    });
    if (options.actorId) {
      headers.set("X-Actor-Id", options.actorId);
    }
    if (options.bearerToken) {
      headers.set("Authorization", `Bearer ${options.bearerToken}`);
    }
    if (options.originSecret) {
      headers.set("X-Origin-Secret", options.originSecret);
    }
    if (sessionId) {
      headers.set("Mcp-Session-Id", sessionId);
    }

    try {
      const resp = await fetchImpl(options.url, {
        method: "POST",
        headers,
        body: trimmed,
      });

      const returnedSession = resp.headers.get("Mcp-Session-Id");
      if (returnedSession) {
        sessionId = returnedSession;
      }

      const contentType = resp.headers.get("Content-Type") ?? "";
      const bodyText = await resp.text();

      if (!resp.ok && bodyText.trim() === "") {
        if (req.id !== undefined) {
          writeJsonRpcLine(io.stdout, {
            jsonrpc: "2.0",
            id: req.id,
            error: { code: -32000, message: `Upstream HTTP ${resp.status}` },
          });
        }
        continue;
      }

      if (contentType.includes("text/event-stream")) {
        const frames = extractSseJsonFrames(bodyText);
        for (const frame of frames) {
          if (frame === "[DONE]") continue;
          const parsed = JSON.parse(frame);
          writeJsonRpcLine(io.stdout, parsed);
        }
      } else if (bodyText.trim().length > 0) {
        const parsed = JSON.parse(bodyText);
        writeJsonRpcLine(io.stdout, parsed);
      }
    } catch (err) {
      if (req.id !== undefined) {
        writeJsonRpcLine(io.stdout, {
          jsonrpc: "2.0",
          id: req.id,
          error: {
            code: -32000,
            message: err instanceof Error ? err.message : "Upstream proxy error",
          },
        });
      }
    }
  }

  return 0;
}

export interface StatusOptions {
  url: string;
  role?: SandboxRoleName;
  bearerToken?: string;
  originSecret?: string;
  json?: boolean;
  io?: CliIo;
}

export async function runStatus(options: StatusOptions): Promise<number> {
  const io: CliIo = options.io ?? {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    fetch: globalThis.fetch,
  };

  const client = new ActGuardClient({
    baseUrl: options.url,
    sandboxRole: options.role ?? "viewer",
    bearerToken: options.bearerToken,
    originSecret: options.originSecret,
    transportMode: "rest",
    fetch: io.fetch,
  });

  const [health, snapshot] = await Promise.all([
    client.getHealth(),
    client.getSnapshot(50) as Promise<unknown>,
  ]);

  const rawSnap = snapshot as {
    metrics?: {
      total_actions?: number;
      totalActions?: number;
      in_flight?: number;
      inFlight?: number;
      needs_reconciliation?: number;
      needsReconciliation?: number;
      completed?: number;
      rejected?: number;
    };
    generated_at?: string;
    generatedAt?: string;
  };

  const metrics = {
    total_actions: rawSnap.metrics?.total_actions ?? rawSnap.metrics?.totalActions ?? 0,
    in_flight: rawSnap.metrics?.in_flight ?? rawSnap.metrics?.inFlight ?? 0,
    needs_reconciliation:
      rawSnap.metrics?.needs_reconciliation ?? rawSnap.metrics?.needsReconciliation ?? 0,
    completed: rawSnap.metrics?.completed ?? 0,
    rejected: rawSnap.metrics?.rejected ?? 0,
  };

  const summary = {
    url: options.url,
    health: {
      status: health.status,
      http_status: health.httpStatus,
    },
    metrics,
    generated_at: rawSnap.generated_at ?? rawSnap.generatedAt ?? "",
  };

  if (options.json) {
    io.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    io.stdout.write(
      [
        `ActGuard Status (${options.url})`,
        `Health: ${health.status} (HTTP ${health.httpStatus})`,
        `Actions: total=${metrics.total_actions} in_flight=${metrics.in_flight} needs_reconciliation=${metrics.needs_reconciliation} completed=${metrics.completed} rejected=${metrics.rejected}`,
      ].join("\n") + "\n",
    );
  }
  return 0;
}

export interface ParsedCliArgs {
  command: string;
  flags: Record<string, string | boolean>;
}

export function parseArgs(argv: readonly string[]): ParsedCliArgs {
  const [command = "help", ...rest] = argv;
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (!token) continue;
    if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      if (eqIdx > 2) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    }
  }

  return { command, flags };
}

function printHelp(stdout: NodeJS.WritableStream): void {
  stdout.write(
    [
      "Usage: actguard <command> [options]",
      "",
      "Commands:",
      "  init [--dir .] [--force]                                   Write starter config, MCP policies, and .env.example",
      "  mcp-proxy --url <http://127.0.0.1:8080/mcp> [--role operator]  Bridge stdio JSON-RPC 2.0 to ActGuard /mcp",
      "  status [--url <http://127.0.0.1:8080>] [--json]            Display live ActGuard snapshot metrics",
      "",
    ].join("\n"),
  );
}

export async function runCli(argv: readonly string[], io?: CliIo): Promise<number> {
  const activeIo: CliIo = io ?? {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    fetch: globalThis.fetch,
  };
  const { command, flags } = parseArgs(argv);

  switch (command) {
    case "init": {
      const dir = typeof flags.dir === "string" ? flags.dir : ".";
      const force = flags.force === true;
      const result = await initProject(dir, { force });
      for (const file of result.created) {
        activeIo.stdout.write(`created ${file}\n`);
      }
      for (const file of result.skipped) {
        activeIo.stdout.write(`skipped ${file} (exists; use --force to overwrite)\n`);
      }
      return 0;
    }

    case "mcp-proxy": {
      const url = typeof flags.url === "string" ? flags.url : "http://127.0.0.1:8080/mcp";
      const role =
        typeof flags.role === "string"
          ? (flags.role as SandboxRoleName)
          : "operator";
      if (role !== "viewer" && role !== "operator" && role !== "approver") {
        activeIo.stderr.write(`Invalid --role "${role}". Expected viewer|operator|approver.\n`);
        return 2;
      }
      return runMcpProxy({
        url,
        role,
        actorId: typeof flags.actor === "string" ? flags.actor : undefined,
        bearerToken: typeof flags.token === "string" ? flags.token : undefined,
        originSecret:
          typeof flags["origin-secret"] === "string" ? flags["origin-secret"] : undefined,
        io: activeIo,
      });
    }

    case "status": {
      const url = typeof flags.url === "string" ? flags.url : "http://127.0.0.1:8080";
      const role =
        typeof flags.role === "string"
          ? (flags.role as SandboxRoleName)
          : "viewer";
      return runStatus({
        url,
        role,
        bearerToken: typeof flags.token === "string" ? flags.token : undefined,
        originSecret:
          typeof flags["origin-secret"] === "string" ? flags["origin-secret"] : undefined,
        json: flags.json === true,
        io: activeIo,
      });
    }

    case "help":
    case "--help":
    case "-h":
      printHelp(activeIo.stdout);
      return 0;

    default:
      activeIo.stderr.write(`Unknown command: ${command}\n`);
      printHelp(activeIo.stderr);
      return 2;
  }
}

function isDirectCliExecution(): boolean {
  if (!process.argv[1]) return false;
  try {
    const entry = realpathSync(fileURLToPath(import.meta.url));
    const arg1 = realpathSync(process.argv[1]);
    return entry === arg1;
  } catch {
    return false;
  }
}

if (isDirectCliExecution()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}
