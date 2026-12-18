export interface KafkaHeartbeatEnv {
  // Provider-agnostic managed Kafka broker probe settings (e.g., ntail.io serverless Kafka)
  KAFKA_BOOTSTRAP_SERVERS?: string;
  KAFKA_TLS?: string;
  KAFKA_REST_URL?: string;
  // Optional legacy Aiven control-plane self-heal settings (deprecated; free tier retires 2027-01-16)
  AIVEN_API_TOKEN?: string;
  AIVEN_PROJECT?: string;
  AIVEN_SERVICE_NAME?: string;
  AIVEN_API_BASE_URL?: string;
  AIVEN_KAFKA_REST_URL?: string;
  AIVEN_KAFKA_BOOTSTRAP_SERVERS?: string;
  AIVEN_KAFKA_TLS?: string;
}

export interface BrokerEndpoint {
  host: string;
  port: number;
  useTls: boolean;
  authMethod: "certificate" | "sasl" | "unknown";
}

export interface KafkaHeartbeatResult {
  status: "skipped" | "ok" | "self_healed" | "degraded" | "error";
  state?: string;
  poweredOn: boolean;
  brokerReachable: boolean;
  endpoint?: string;
  authMethod?: string;
  httpStatus?: number;
  reason?: string;
}

export interface SocketProbeResult {
  reachable: boolean;
  reason?: string;
}

export type SocketProbeFn = (
  endpoint: BrokerEndpoint,
  timeoutMs: number,
) => Promise<SocketProbeResult>;

export interface KafkaHeartbeatOptions {
  fetchImpl?: typeof globalThis.fetch;
  socketProbe?: SocketProbeFn;
  timeoutMs?: number;
}

interface AivenServiceComponent {
  component?: string;
  host?: string;
  port?: number;
  usage?: string;
  kafka_authentication_method?: string;
  tls?: boolean;
  ssl?: boolean;
}

interface AivenServicePayload {
  service?: {
    state?: string;
    powered?: boolean;
    service_uri?: string;
    components?: AivenServiceComponent[];
    connection_info?: {
      kafka?: string[];
      kafka_rest_uri?: string;
    };
  };
}

const DEFAULT_AIVEN_API_BASE = "https://api.aiven.io/v1";
const DEFAULT_KAFKA_PORT = 9092;
const MAX_HEARTBEAT_TIMEOUT_MS = 2_500;
const MAX_BOOTSTRAP_CANDIDATES = 3;
const KAFKA_PROBE_CORRELATION_ID = 1;

/**
 * Minimal Kafka ApiVersions v0 request frame (API Key 18, Version 0, CorrID 1, ClientID "actguard-hb").
 * Payload length: api_key(2) + api_version(2) + corr_id(4) + client_id_len(2) + "actguard-hb"(11) = 21 (0x15).
 * Total frame length: 4-byte length prefix (21) + 21-byte payload = 25 bytes.
 */
export const KAFKA_API_VERSIONS_V0_FRAME = new Uint8Array([
  0x00, 0x00, 0x00, 0x15, // message_size = 21
  0x00, 0x12, // api_key = 18 (ApiVersions)
  0x00, 0x00, // api_version = 0
  0x00, 0x00, 0x00, 0x01, // correlation_id = 1
  0x00, 0x0b, // client_id length = 11
  0x61, 0x63, 0x74, 0x67, 0x75, 0x61, 0x72, 0x64, 0x2d, 0x68, 0x62, // "actguard-hb"
]);

export interface CloudflareSocketLike {
  opened: Promise<unknown>;
  writable: WritableStream<Uint8Array>;
  readable: ReadableStream<Uint8Array>;
  close: () => Promise<void>;
}

export type CloudflareConnectFn = (
  address: { hostname: string; port: number },
  options?: { secureTransport?: "on" | "off" | "starttls"; allowHalfOpen?: boolean },
) => CloudflareSocketLike;

function parseSingleBrokerEntry(
  rawEntry: string,
  defaultTls: boolean,
  authMethod: BrokerEndpoint["authMethod"],
): BrokerEndpoint | null {
  let cleaned = rawEntry
    .trim()
    .replace(/^(?:kafka|ssl|tls|sasl_ssl|plaintext):\/\//i, "");
  const slashIdx = cleaned.indexOf("/");
  if (slashIdx !== -1) {
    cleaned = cleaned.slice(0, slashIdx);
  }
  cleaned = cleaned.trim();
  if (!cleaned) return null;

  let host = cleaned;
  let port = DEFAULT_KAFKA_PORT;

  if (cleaned.startsWith("[")) {
    const closeBracket = cleaned.indexOf("]");
    if (closeBracket <= 1) return null;
    host = cleaned.slice(1, closeBracket).trim();
    const rest = cleaned.slice(closeBracket + 1);
    if (rest.startsWith(":")) {
      const portStr = rest.slice(1).trim();
      if (!/^\d+$/.test(portStr)) return null;
      port = Number(portStr);
    } else if (rest.length > 0) {
      return null;
    }
  } else {
    const colonCount = (cleaned.match(/:/g) ?? []).length;
    if (colonCount > 1) return null;
    const colonIdx = cleaned.lastIndexOf(":");
    if (colonIdx !== -1) {
      host = cleaned.slice(0, colonIdx).trim();
      const portStr = cleaned.slice(colonIdx + 1).trim();
      if (!/^\d+$/.test(portStr)) return null;
      port = Number(portStr);
    }
  }

  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  return {
    host,
    port,
    useTls: defaultTls,
    authMethod,
  };
}

export function parseBrokerEndpoints(
  raw: string | undefined,
  defaultTls = true,
  authMethod: BrokerEndpoint["authMethod"] = "unknown",
): BrokerEndpoint[] {
  if (!raw) return [];
  const endpoints: BrokerEndpoint[] = [];
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const parsed = parseSingleBrokerEntry(trimmed, defaultTls, authMethod);
    if (parsed) {
      endpoints.push(parsed);
    }
  }
  return endpoints;
}

export function parseBrokerEndpoint(
  raw: string | undefined,
  defaultTls = true,
  authMethod: BrokerEndpoint["authMethod"] = "unknown",
): BrokerEndpoint | null {
  return parseBrokerEndpoints(raw, defaultTls, authMethod)[0] ?? null;
}

function selectAdaptiveBrokerEndpoint(
  service: AivenServicePayload["service"] | undefined,
  env: KafkaHeartbeatEnv,
): { brokers: BrokerEndpoint[]; restUri: string | null } {
  const genericBootstrap = env.KAFKA_BOOTSTRAP_SERVERS?.trim();
  const genericRest = env.KAFKA_REST_URL?.trim();

  // Provider-agnostic KAFKA_* settings are strictly isolated from legacy AIVEN_* vars so
  // zero-downtime cutovers never inherit stale AIVEN_KAFKA_REST_URL or AIVEN_KAFKA_TLS values.
  if (genericBootstrap || genericRest) {
    const defaultTls = env.KAFKA_TLS?.trim().toLowerCase() !== "false";
    return {
      brokers: genericBootstrap
        ? parseBrokerEndpoints(genericBootstrap, defaultTls, "sasl").slice(
            0,
            MAX_BOOTSTRAP_CANDIDATES,
          )
        : [],
      restUri: genericRest || null,
    };
  }

  const defaultTls = env.AIVEN_KAFKA_TLS?.trim().toLowerCase() !== "false";
  const restUri =
    env.AIVEN_KAFKA_REST_URL?.trim() ||
    service?.connection_info?.kafka_rest_uri?.trim() ||
    null;

  const components = service?.components ?? [];
  const kafkaComponents = components.filter(
    (c) => c.component === "kafka" && typeof c.host === "string" && typeof c.port === "number",
  );
  const preferred =
    kafkaComponents.find((c) => c.usage === "primary") ?? kafkaComponents[0];

  if (preferred && preferred.host && preferred.port) {
    const rawAuth = (preferred.kafka_authentication_method ?? "").toLowerCase();
    const authMethod: BrokerEndpoint["authMethod"] =
      rawAuth === "certificate"
        ? "certificate"
        : rawAuth.includes("sasl")
          ? "sasl"
          : "unknown";
    const useTls =
      preferred.tls === true ||
      preferred.ssl === true ||
      authMethod === "certificate" ||
      defaultTls;
    return {
      brokers: [
        {
          host: preferred.host,
          port: preferred.port,
          useTls,
          authMethod,
        },
      ],
      restUri,
    };
  }

  const uriCandidate =
    service?.connection_info?.kafka?.[0] ??
    service?.service_uri ??
    env.AIVEN_KAFKA_BOOTSTRAP_SERVERS;

  const parsed = parseBrokerEndpoint(uriCandidate, defaultTls, "certificate");
  return {
    brokers: parsed ? [parsed] : [],
    restUri,
  };
}

function isValidKafkaApiVersionsHeader(buf: Uint8Array): boolean {
  if (buf.byteLength < 8) return false;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const messageSize = view.getInt32(0, false);
  const correlationId = view.getInt32(4, false);
  // Kafka ApiVersionsResponse header: 4-byte message_size (>= 6: corr_id(4) + error_code(2))
  // followed by matching correlation_id (1).
  return messageSize >= 6 && correlationId === KAFKA_PROBE_CORRELATION_ID;
}

export async function probeKafkaSocket(
  connectFn: CloudflareConnectFn,
  endpoint: BrokerEndpoint,
  timeoutMs: number,
): Promise<SocketProbeResult> {
  const boundedTimeout = Math.min(Math.max(250, timeoutMs), MAX_HEARTBEAT_TIMEOUT_MS);
  const socket = connectFn(
    { hostname: endpoint.host, port: endpoint.port },
    {
      secureTransport: endpoint.useTls ? "on" : "off",
      allowHalfOpen: false,
    },
  );

  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<"timeout">((resolve) => {
    timer = setTimeout(() => resolve("timeout"), boundedTimeout);
  });

  try {
    const openedPromise = socket.opened.then(() => "opened" as const);
    // Prevent unhandled rejection if timeout wins before socket.opened rejects on close.
    openedPromise.catch(() => {});
    const openedResult = await Promise.race([openedPromise, timeoutPromise]);

    if (openedResult === "timeout") {
      return { reachable: false, reason: "socket_timeout" };
    }

    // Write valid 25-byte Kafka ApiVersions v0 frame (4-byte length = 21 + 21-byte payload).
    const writer = socket.writable.getWriter();
    try {
      const writePromise = writer.write(KAFKA_API_VERSIONS_V0_FRAME).then(() => "written" as const);
      writePromise.catch(() => {});
      const writeResult = await Promise.race([writePromise, timeoutPromise]);
      if (writeResult === "timeout") {
        await writer.abort().catch(() => {});
        return { reachable: false, reason: "socket_timeout" };
      }
    } finally {
      writer.releaseLock();
    }

    // Read at least 8 bytes (4-byte message_size + 4-byte correlation_id) within the same deadline.
    const reader = socket.readable.getReader();
    const header = new Uint8Array(8);
    let received = 0;
    try {
      while (received < 8) {
        const readPromise = reader.read();
        readPromise.catch(() => {});
        const readResult = await Promise.race([readPromise, timeoutPromise]);
        if (readResult === "timeout") {
          await reader.cancel().catch(() => {});
          return { reachable: false, reason: "socket_timeout" };
        }
        if (readResult.value && readResult.value.byteLength > 0) {
          const take = Math.min(8 - received, readResult.value.byteLength);
          header.set(readResult.value.subarray(0, take), received);
          received += take;
        }
        if (readResult.done) {
          break;
        }
      }
    } finally {
      reader.releaseLock();
    }

    if (received < 8) {
      return { reachable: false, reason: "socket_eof" };
    }
    if (!isValidKafkaApiVersionsHeader(header)) {
      return { reachable: false, reason: "invalid_kafka_response" };
    }

    return { reachable: true, reason: "kafka_wire_probe_ok" };
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : "";
    // Aiven Free Kafka mTLS brokers present a TLS ServerHello followed by a
    // CertificateRequest alert when Workers connect() lacks a client cert.
    // Reaching the TLS handshake alert confirms the dynamic broker port is live.
    if (
      endpoint.authMethod === "certificate" &&
      (msg.includes("certificate") ||
        msg.includes("handshake") ||
        msg.includes("alert") ||
        msg.includes("tls"))
    ) {
      return { reachable: true, reason: "mtls_port_live" };
    }
    return { reachable: false, reason: "socket_error" };
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    await socket.close().catch(() => {});
  }
}

async function defaultCloudflareSocketProbe(
  endpoint: BrokerEndpoint,
  timeoutMs: number,
): Promise<SocketProbeResult> {
  let connectFn: CloudflareConnectFn | undefined;

  try {
    const mod = (await import("cloudflare:sockets")) as {
      connect?: CloudflareConnectFn;
    };
    connectFn = mod.connect;
  } catch {
    return { reachable: false, reason: "sockets_unavailable" };
  }

  if (typeof connectFn !== "function") {
    return { reachable: false, reason: "sockets_unavailable" };
  }

  return probeKafkaSocket(connectFn, endpoint, timeoutMs);
}

/**
 * Sole suite-wide 12h Kafka heartbeat routine (owned by JPili/actguard).
 *
 * 1. Provider-agnostic mode (preferred): When `KAFKA_BOOTSTRAP_SERVERS` or `KAFKA_REST_URL`
 *    is configured, performs a bounded (`<= 2500ms`) TCP/TLS `ApiVersions v0` wire probe or
 *    REST probe directly against the configured managed Kafka cluster (e.g., ntail.io) with
 *    zero Render origin wakes.
 * 2. Legacy Aiven mode (optional fallback): When only `AIVEN_*` variables are configured,
 *    inspects service state via the Aiven REST API, issues `PUT {"powered":true}` if stopped,
 *    and probes the discovered broker endpoint.
 */
export async function runKafkaHeartbeat(
  env: KafkaHeartbeatEnv,
  options: KafkaHeartbeatOptions = {},
): Promise<KafkaHeartbeatResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const socketProbe = options.socketProbe ?? defaultCloudflareSocketProbe;
  const timeoutMs = Math.min(
    Math.max(250, options.timeoutMs ?? MAX_HEARTBEAT_TIMEOUT_MS),
    MAX_HEARTBEAT_TIMEOUT_MS,
  );

  const hasGenericTarget = Boolean(
    env.KAFKA_BOOTSTRAP_SERVERS?.trim() || env.KAFKA_REST_URL?.trim(),
  );
  const hasAivenApi = Boolean(
    !hasGenericTarget &&
      env.AIVEN_API_TOKEN?.trim() &&
      env.AIVEN_PROJECT?.trim() &&
      env.AIVEN_SERVICE_NAME?.trim(),
  );
  const hasDirectTarget = Boolean(
    hasGenericTarget ||
      env.AIVEN_KAFKA_REST_URL?.trim() ||
      env.AIVEN_KAFKA_BOOTSTRAP_SERVERS?.trim(),
  );

  if (!hasAivenApi && !hasDirectTarget) {
    return {
      status: "skipped",
      reason: "unconfigured",
      poweredOn: false,
      brokerReachable: false,
    };
  }

  let servicePayload: AivenServicePayload["service"] | undefined;
  let observedState: string | undefined;

  if (hasAivenApi) {
    const apiBase = (env.AIVEN_API_BASE_URL?.trim() || DEFAULT_AIVEN_API_BASE).replace(
      /\/+$/,
      "",
    );
    const serviceUrl = `${apiBase}/project/${encodeURIComponent(env.AIVEN_PROJECT!.trim())}/service/${encodeURIComponent(env.AIVEN_SERVICE_NAME!.trim())}`;
    const authHeader = `aivenv1 ${env.AIVEN_API_TOKEN!.trim()}`;

    try {
      const getResp = await fetchImpl(serviceUrl, {
        method: "GET",
        headers: {
          Authorization: authHeader,
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!getResp.ok) {
        await getResp.body?.cancel().catch(() => {});
        return {
          status: "error",
          poweredOn: false,
          brokerReachable: false,
          httpStatus: getResp.status,
          reason: "aiven_service_query_failed",
        };
      }

      const data = (await getResp.json()) as AivenServicePayload;
      servicePayload = data.service;
      observedState = (servicePayload?.state ?? "UNKNOWN").toUpperCase();

      if (observedState === "POWEROFF" || servicePayload?.powered === false) {
        const putResp = await fetchImpl(serviceUrl, {
          method: "PUT",
          headers: {
            Authorization: authHeader,
            "Content-Type": "application/json",
            Accept: "application/json",
          },
          body: JSON.stringify({ powered: true }),
          signal: AbortSignal.timeout(timeoutMs),
        });
        await putResp.body?.cancel().catch(() => {});
        return {
          status: putResp.ok ? "self_healed" : "error",
          state: observedState,
          poweredOn: putResp.ok,
          brokerReachable: false,
          httpStatus: putResp.status,
          reason: putResp.ok ? "powered_on_via_aiven_api" : "power_on_failed",
        };
      }
    } catch {
      return {
        status: "error",
        poweredOn: false,
        brokerReachable: false,
        reason: "aiven_api_unreachable",
      };
    }
  }

  const { brokers, restUri } = selectAdaptiveBrokerEndpoint(servicePayload, env);

  if (restUri && /^https?:\/\//i.test(restUri)) {
    try {
      const probeResp = await fetchImpl(`${restUri.replace(/\/+$/, "")}/topics`, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      await probeResp.body?.cancel().catch(() => {});
      const reachable = probeResp.status < 500;
      return {
        status: reachable ? "ok" : "degraded",
        state: observedState,
        poweredOn: false,
        brokerReachable: reachable,
        endpoint: restUri,
        httpStatus: probeResp.status,
        reason: reachable ? "kafka_rest_probe_ok" : "kafka_rest_5xx",
      };
    } catch {
      // Fall through to adaptive broker socket probe if available.
    }
  }

  if (brokers.length > 0) {
    const deadlineMs = Date.now() + timeoutMs;
    let lastProbe: SocketProbeResult = { reachable: false, reason: "socket_timeout" };
    let lastBroker = brokers[0]!;

    for (const candidate of brokers) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs < 50) {
        break;
      }
      lastBroker = candidate;
      const probe = await socketProbe(candidate, Math.min(remainingMs, timeoutMs));
      lastProbe = probe;
      if (probe.reachable) {
        return {
          status: "ok",
          state: observedState,
          poweredOn: false,
          brokerReachable: true,
          endpoint: `${candidate.host}:${candidate.port}`,
          authMethod: candidate.authMethod,
          reason: probe.reason,
        };
      }
    }

    return {
      status: "degraded",
      state: observedState,
      poweredOn: false,
      brokerReachable: false,
      endpoint: `${lastBroker.host}:${lastBroker.port}`,
      authMethod: lastBroker.authMethod,
      reason: lastProbe.reason,
    };
  }

  return {
    status: hasAivenApi ? "ok" : "degraded",
    state: observedState,
    poweredOn: false,
    brokerReachable: false,
    reason: "no_broker_endpoint_discovered",
  };
}

/** Backwards-compatible alias for `runKafkaHeartbeat`. */
export const runAivenKafkaHeartbeat = runKafkaHeartbeat;
