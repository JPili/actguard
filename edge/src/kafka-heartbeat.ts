export interface KafkaHeartbeatEnv {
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
const MAX_HEARTBEAT_TIMEOUT_MS = 2_500;

/**
 * Minimal Kafka ApiVersions v0 request frame (API Key 18, Version 0, CorrID 1, ClientID "actguard-hb").
 * Total frame length: 4-byte length prefix (23) + 23-byte payload = 27 bytes.
 */
const KAFKA_API_VERSIONS_V0_FRAME = new Uint8Array([
  0x00, 0x00, 0x00, 0x17, // message_size = 23
  0x00, 0x12, // api_key = 18 (ApiVersions)
  0x00, 0x00, // api_version = 0
  0x00, 0x00, 0x00, 0x01, // correlation_id = 1
  0x00, 0x0b, // client_id length = 11
  0x61, 0x63, 0x74, 0x67, 0x75, 0x61, 0x72, 0x64, 0x2d, 0x68, 0x62, // "actguard-hb"
]);

export function parseBrokerEndpoint(
  raw: string | undefined,
  defaultTls = true,
  authMethod: BrokerEndpoint["authMethod"] = "unknown",
): BrokerEndpoint | null {
  if (!raw) return null;
  const first = raw
    .split(",")
    .map((s) => s.trim())
    .find((s) => s.length > 0);
  if (!first) return null;

  const cleaned = first.replace(/^(?:kafka|ssl|tls|sasl_ssl|plaintext):\/\//i, "");
  const lastColon = cleaned.lastIndexOf(":");
  if (lastColon <= 0 || lastColon === cleaned.length - 1) {
    return null;
  }

  const host = cleaned.slice(0, lastColon).replace(/^\[|\]$/g, "").trim();
  const port = Number(cleaned.slice(lastColon + 1).trim());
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

function selectAdaptiveBrokerEndpoint(
  service: AivenServicePayload["service"] | undefined,
  env: KafkaHeartbeatEnv,
): { broker: BrokerEndpoint | null; restUri: string | null } {
  const defaultTls = env.AIVEN_KAFKA_TLS?.toLowerCase() !== "false";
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
      broker: {
        host: preferred.host,
        port: preferred.port,
        useTls,
        authMethod,
      },
      restUri,
    };
  }

  const uriCandidate =
    service?.connection_info?.kafka?.[0] ??
    service?.service_uri ??
    env.AIVEN_KAFKA_BOOTSTRAP_SERVERS;

  return {
    broker: parseBrokerEndpoint(uriCandidate, defaultTls, "certificate"),
    restUri,
  };
}

async function defaultCloudflareSocketProbe(
  endpoint: BrokerEndpoint,
  timeoutMs: number,
): Promise<SocketProbeResult> {
  const boundedTimeout = Math.min(Math.max(250, timeoutMs), MAX_HEARTBEAT_TIMEOUT_MS);
  let connectFn:
    | ((
        address: { hostname: string; port: number },
        options?: { secureTransport?: "on" | "off" | "starttls"; allowHalfOpen?: boolean },
      ) => {
        opened: Promise<unknown>;
        writable: WritableStream<Uint8Array>;
        readable: ReadableStream<Uint8Array>;
        close: () => Promise<void>;
      })
    | undefined;

  try {
    const mod = (await import("cloudflare:sockets")) as {
      connect?: typeof connectFn;
    };
    connectFn = mod.connect;
  } catch {
    return { reachable: false, reason: "sockets_unavailable" };
  }

  if (typeof connectFn !== "function") {
    return { reachable: false, reason: "sockets_unavailable" };
  }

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
    const openedResult = await Promise.race([
      socket.opened.then(() => "opened" as const),
      timeoutPromise,
    ]);

    if (openedResult === "timeout") {
      return { reachable: false, reason: "socket_timeout" };
    }

    // Write minimal Kafka ApiVersions v0 frame to register broker activity.
    const writer = socket.writable.getWriter();
    try {
      await Promise.race([
        writer.write(KAFKA_API_VERSIONS_V0_FRAME),
        timeoutPromise,
      ]);
    } finally {
      writer.releaseLock();
    }

    const reader = socket.readable.getReader();
    try {
      await Promise.race([reader.read(), timeoutPromise]);
    } finally {
      reader.releaseLock();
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

/**
 * Sole suite-wide 12h Aiven Kafka heartbeat & self-heal routine (owned by JPili/actguard).
 *
 * 1. Inspects Aiven service state via REST API; if POWEROFF/powered=false, issues
 *    `PUT {"powered":true}` to self-heal without waking Render compute.
 * 2. Performs a cert/port-adaptive keepalive probe using the dynamic broker port
 *    or Kafka REST URI returned by Aiven metadata (<= 2500ms timeout).
 */
export async function runAivenKafkaHeartbeat(
  env: KafkaHeartbeatEnv,
  options: KafkaHeartbeatOptions = {},
): Promise<KafkaHeartbeatResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const socketProbe = options.socketProbe ?? defaultCloudflareSocketProbe;
  const timeoutMs = Math.min(
    Math.max(250, options.timeoutMs ?? MAX_HEARTBEAT_TIMEOUT_MS),
    MAX_HEARTBEAT_TIMEOUT_MS,
  );

  const hasAivenApi = Boolean(
    env.AIVEN_API_TOKEN?.trim() &&
      env.AIVEN_PROJECT?.trim() &&
      env.AIVEN_SERVICE_NAME?.trim(),
  );
  const hasDirectTarget = Boolean(
    env.AIVEN_KAFKA_REST_URL?.trim() || env.AIVEN_KAFKA_BOOTSTRAP_SERVERS?.trim(),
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

  const { broker, restUri } = selectAdaptiveBrokerEndpoint(servicePayload, env);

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

  if (broker) {
    const probe = await socketProbe(broker, timeoutMs);
    return {
      status: probe.reachable ? "ok" : "degraded",
      state: observedState,
      poweredOn: false,
      brokerReachable: probe.reachable,
      endpoint: `${broker.host}:${broker.port}`,
      authMethod: broker.authMethod,
      reason: probe.reason,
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
