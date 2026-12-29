import { mkdir, readFile, writeFile } from "node:fs/promises";
import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import {
  ActGuardClient,
  DEFAULT_MCP_POLICIES,
  RiskTier,
  type McpPolicyRule,
  type SandboxRoleName,
  classifyMcpTool,
} from "@jpili/actguard-sdk";

const FALLBACK_CLI_VERSION = "0.2.1";

export function resolveCliVersion(): string {
  try {
    const raw = readFileSync(new URL("../package.json", import.meta.url), "utf8");
    const parsed = JSON.parse(raw) as { version?: unknown };
    if (typeof parsed.version === "string" && parsed.version.trim().length > 0) {
      return parsed.version.trim();
    }
  } catch {
    // Fall back to embedded version when package.json is unavailable.
  }
  return FALLBACK_CLI_VERSION;
}

export interface CliIo {
  stdin: NodeJS.ReadableStream;
  stdout: NodeJS.WritableStream;
  stderr: NodeJS.WritableStream;
  fetch?: typeof globalThis.fetch;
  cwd?: string;
}

export interface ProjectConfig {
  version?: number;
  controlPlaneUrl?: string;
  sandboxMode?: boolean;
  defaultRole?: SandboxRoleName;
  idempotency?: {
    leaseSeconds?: number;
  };
  telemetry?: {
    otlpEndpoint?: string;
    redactHeaders?: string[];
  };
}

function isSandboxRole(value: unknown): value is SandboxRoleName {
  return value === "viewer" || value === "operator" || value === "approver";
}

function parseRiskTier(raw: unknown): RiskTier {
  if (raw === "READ_AUTO") return RiskTier.READ_AUTO;
  if (raw === "WRITE_APPROVAL_REQUIRED") return RiskTier.WRITE_APPROVAL_REQUIRED;
  if (raw === "BLOCKED") return RiskTier.BLOCKED;
  throw new Error(
    `Invalid risk_tier "${String(raw)}". Expected READ_AUTO|WRITE_APPROVAL_REQUIRED|BLOCKED.`,
  );
}

function isErrnoWithCode(err: unknown, code: string): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === code
  );
}

export async function loadProjectConfig(
  configPath?: string,
  cwd = process.cwd(),
): Promise<ProjectConfig | undefined> {
  const explicit = configPath !== undefined;
  const targetPath = path.resolve(cwd, configPath ?? "actguard.config.json");
  let raw: string;
  try {
    raw = await readFile(targetPath, "utf8");
  } catch (err) {
    if (!explicit && isErrnoWithCode(err, "ENOENT")) {
      return undefined;
    }
    throw new Error(
      `Failed to read config file ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in config file ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Invalid config file ${targetPath}: expected a JSON object.`);
  }

  const obj = parsed as Record<string, unknown>;
  const cfg: ProjectConfig = {};

  if (obj.controlPlaneUrl !== undefined) {
    if (
      typeof obj.controlPlaneUrl !== "string" ||
      !/^https?:\/\/\S+$/i.test(obj.controlPlaneUrl.trim())
    ) {
      throw new Error(
        `Invalid controlPlaneUrl in ${targetPath}: expected an http:// or https:// URL.`,
      );
    }
    cfg.controlPlaneUrl = obj.controlPlaneUrl.trim().replace(/\/+$/, "");
  }

  if (obj.defaultRole !== undefined) {
    if (!isSandboxRole(obj.defaultRole)) {
      throw new Error(
        `Invalid defaultRole "${String(obj.defaultRole)}" in ${targetPath}. Expected viewer|operator|approver.`,
      );
    }
    cfg.defaultRole = obj.defaultRole;
  }

  if (typeof obj.version === "number") cfg.version = obj.version;
  if (typeof obj.sandboxMode === "boolean") cfg.sandboxMode = obj.sandboxMode;

  return cfg;
}

export async function loadMcpPolicies(
  policiesPath?: string,
  cwd = process.cwd(),
): Promise<McpPolicyRule[] | undefined> {
  const explicit = policiesPath !== undefined;
  const targetPath = path.resolve(cwd, policiesPath ?? "mcp-policies.json");
  let raw: string;
  try {
    raw = await readFile(targetPath, "utf8");
  } catch (err) {
    if (!explicit && isErrnoWithCode(err, "ENOENT")) {
      return undefined;
    }
    throw new Error(
      `Failed to read MCP policies file ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in MCP policies file ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    !Array.isArray((parsed as { policies?: unknown }).policies)
  ) {
    throw new Error(
      `Invalid MCP policies file ${targetPath}: expected {"policies": [...]}.`,
    );
  }

  const rawPolicies = (parsed as { policies: unknown[] }).policies;
  const rules: McpPolicyRule[] = [];
  for (let i = 0; i < rawPolicies.length; i++) {
    const entry = rawPolicies[i];
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error(`Invalid policy entry at index ${i} in ${targetPath}: expected object.`);
    }
    const rec = entry as Record<string, unknown>;
    const toolName =
      typeof rec.tool_name === "string"
        ? rec.tool_name.trim()
        : typeof rec.toolName === "string"
          ? rec.toolName.trim()
          : "";
    if (!toolName) {
      throw new Error(`Invalid policy entry at index ${i} in ${targetPath}: missing tool_name.`);
    }
    const riskTier = parseRiskTier(rec.risk_tier ?? rec.riskTier);
    const rawKeys = rec.allowed_arg_keys ?? rec.allowedArgKeys;
    let allowedArgKeys: string[] | undefined;
    if (rawKeys !== undefined) {
      if (!Array.isArray(rawKeys) || !rawKeys.every((k) => typeof k === "string")) {
        throw new Error(
          `Invalid allowed_arg_keys for "${toolName}" in ${targetPath}: expected string[].`,
        );
      }
      allowedArgKeys = rawKeys;
    }
    const rawMax = rec.max_amount_cents ?? rec.maxAmountCents;
    let maxAmountCents: number | undefined;
    if (rawMax !== undefined) {
      if (typeof rawMax !== "number" || !Number.isFinite(rawMax) || rawMax < 0) {
        throw new Error(
          `Invalid max_amount_cents for "${toolName}" in ${targetPath}: expected non-negative number.`,
        );
      }
      maxAmountCents = rawMax;
    }
    rules.push({
      toolName,
      riskTier,
      allowedArgKeys,
      maxAmountCents,
    });
  }

  return rules;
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
        "# Leave empty for local sandbox quickstart curls; set a non-empty secret when behind an Edge Worker or reverse proxy.",
        "ACTGUARD_ORIGIN_SECRET=",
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
  policies?: readonly McpPolicyRule[];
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

    // Pre-flight tool-name smuggling guard and optional local mcp-policies.json enforcement
    if (req.method === "tools/call") {
      const toolName =
        typeof req.params?.name === "string" ? req.params.name : "";
      const verdict = classifyMcpTool(toolName, options.policies);
      if (verdict.smuggled || (options.policies !== undefined && !verdict.allowed)) {
        if (req.id !== undefined) {
          writeJsonRpcLine(io.stdout, {
            jsonrpc: "2.0",
            id: req.id,
            error: {
              code: verdict.code || -32003,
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
      "  init [--dir .] [--force]                                        Write starter config, MCP policies, and .env.example",
      "  mcp-proxy [--url <url>] [--role <role>] [--config <path>] [--policies <path>]  Bridge stdio JSON-RPC 2.0 to ActGuard /mcp",
      "  status [--url <url>] [--role <role>] [--config <path>] [--json] Display live ActGuard snapshot metrics",
      "  --version, -v                                                   Print CLI version",
      "  --help, -h                                                      Show this help message",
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
    cwd: process.cwd(),
  };
  const cwd = activeIo.cwd ?? process.cwd();
  const { command, flags } = parseArgs(argv);

  switch (command) {
    case "init": {
      const dir = typeof flags.dir === "string" ? path.resolve(cwd, flags.dir) : cwd;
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
      let projectCfg: ProjectConfig | undefined;
      let policies: McpPolicyRule[] | undefined;
      try {
        projectCfg = await loadProjectConfig(
          typeof flags.config === "string" ? flags.config : undefined,
          cwd,
        );
        policies = await loadMcpPolicies(
          typeof flags.policies === "string" ? flags.policies : undefined,
          cwd,
        );
      } catch (err) {
        activeIo.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
        return 2;
      }

      const url =
        typeof flags.url === "string"
          ? flags.url
          : projectCfg?.controlPlaneUrl
            ? `${projectCfg.controlPlaneUrl}/mcp`
            : "http://127.0.0.1:8080/mcp";
      const rawRole =
        typeof flags.role === "string"
          ? flags.role
          : (projectCfg?.defaultRole ?? "operator");
      if (!isSandboxRole(rawRole)) {
        activeIo.stderr.write(`Invalid --role "${rawRole}". Expected viewer|operator|approver.\n`);
        return 2;
      }
      return runMcpProxy({
        url,
        role: rawRole,
        actorId: typeof flags.actor === "string" ? flags.actor : undefined,
        bearerToken: typeof flags.token === "string" ? flags.token : undefined,
        originSecret:
          typeof flags["origin-secret"] === "string" ? flags["origin-secret"] : undefined,
        policies,
        io: activeIo,
      });
    }

    case "status": {
      let projectCfg: ProjectConfig | undefined;
      try {
        projectCfg = await loadProjectConfig(
          typeof flags.config === "string" ? flags.config : undefined,
          cwd,
        );
      } catch (err) {
        activeIo.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
        return 2;
      }

      const url =
        typeof flags.url === "string"
          ? flags.url
          : (projectCfg?.controlPlaneUrl ?? "http://127.0.0.1:8080");
      const rawRole =
        typeof flags.role === "string"
          ? flags.role
          : (projectCfg?.defaultRole ?? "viewer");
      if (!isSandboxRole(rawRole)) {
        activeIo.stderr.write(`Invalid --role "${rawRole}". Expected viewer|operator|approver.\n`);
        return 2;
      }
      return runStatus({
        url,
        role: rawRole,
        bearerToken: typeof flags.token === "string" ? flags.token : undefined,
        originSecret:
          typeof flags["origin-secret"] === "string" ? flags["origin-secret"] : undefined,
        json: flags.json === true,
        io: activeIo,
      });
    }

    case "version":
    case "--version":
    case "-v":
      activeIo.stdout.write(`${resolveCliVersion()}\n`);
      return 0;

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
