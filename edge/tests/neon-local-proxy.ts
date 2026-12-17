import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { Pool } from "pg";

export interface NeonFieldMeta {
  name: string;
  dataTypeID: number;
}

export interface NeonQueryResponse {
  fields: NeonFieldMeta[];
  rows: Array<Array<string | null>>;
}

export type NeonQueryHandler = (
  query: string,
  params: unknown[],
) => Promise<NeonQueryResponse> | NeonQueryResponse;

export interface NeonLocalProxyOptions {
  pgConnectionString?: string;
  queryHandler?: NeonQueryHandler;
  port?: number;
  host?: string;
}

export interface NeonLocalProxyHandle {
  url: string;
  port: number;
  close: () => Promise<void>;
}

const rawTextTypes = {
  getTypeParser: () => (val: string) => val,
};

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

export async function startNeonLocalProxy(
  options: NeonLocalProxyOptions = {},
): Promise<NeonLocalProxyHandle> {
  const pools = new Map<string, Pool>();

  const getPool = (connStr: string): Pool => {
    let pool = pools.get(connStr);
    if (!pool) {
      pool = new Pool({ connectionString: connStr, max: 5 });
      pools.set(connStr, pool);
    }
    return pool;
  };

  const executeOne = async (
    connStr: string,
    query: string,
    params: unknown[],
  ): Promise<NeonQueryResponse> => {
    if (options.queryHandler) {
      return options.queryHandler(query, params);
    }
    const pool = getPool(connStr);
    const res = await pool.query({
      text: query,
      values: params,
      rowMode: "array",
      types: rawTextTypes,
    });
    return {
      fields: res.fields.map((f) => ({
        name: f.name,
        dataTypeID: f.dataTypeID,
      })),
      rows: res.rows.map((row) =>
        (row as unknown[]).map((cell) => (cell === null || cell === undefined ? null : String(cell))),
      ),
    };
  };

  const server: Server = createServer(async (req, res) => {
    if (req.method !== "POST" || (req.url !== "/sql" && req.url !== "/")) {
      sendJson(res, 404, { message: "Not found" });
      return;
    }

    try {
      const raw = await readBody(req);
      const parsed = JSON.parse(raw) as {
        query?: string;
        params?: unknown[];
        queries?: Array<{ query: string; params?: unknown[] }>;
      };

      const connHeader = req.headers["neon-connection-string"];
      const connStr =
        options.pgConnectionString ??
        (typeof connHeader === "string" ? connHeader : "");

      if (!options.queryHandler && !connStr) {
        sendJson(res, 400, { message: "Missing Neon-Connection-String" });
        return;
      }

      if (Array.isArray(parsed.queries)) {
        const results: NeonQueryResponse[] = [];
        for (const item of parsed.queries) {
          results.push(await executeOne(connStr, item.query, item.params ?? []));
        }
        sendJson(res, 200, { results });
        return;
      }

      if (typeof parsed.query !== "string") {
        sendJson(res, 400, { message: "Missing SQL query" });
        return;
      }

      const result = await executeOne(connStr, parsed.query, parsed.params ?? []);
      sendJson(res, 200, result);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { message });
    }
  });

  const host = options.host ?? "127.0.0.1";
  const requestedPort = options.port ?? 0;

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, host, () => resolve());
  });

  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : requestedPort;

  return {
    url: `http://${host}:${port}/sql`,
    port,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await Promise.all(Array.from(pools.values()).map((p) => p.end()));
    },
  };
}
