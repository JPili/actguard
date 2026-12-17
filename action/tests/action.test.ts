import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runAction } from "../src/index.js";

describe("ActGuard GitHub Action runner", () => {
  it("submits action, polls approval -> completion, and writes GITHUB_OUTPUT", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "actguard-action-test-"));
    const outFile = path.join(tmpDir, "github_output.txt");

    try {
      let pollCount = 0;
      const result = await runAction({
        env: {
          INPUT_ACTGUARD_URL: "https://actguard.example.internal",
          INPUT_BEARER_TOKEN: "jwt-123",
          INPUT_ORIGIN_SECRET: "sec-123",
          INPUT_ACTION_TYPE: "stripe.refund",
          INPUT_TARGET_RESOURCE: "ch_999",
          INPUT_IDEMPOTENCY_KEY: "gh-run-42",
          INPUT_AMOUNT_CENTS: "2500",
          INPUT_POLL_TIMEOUT_SECONDS: "30",
          INPUT_POLL_INTERVAL_SECONDS: "1",
          GITHUB_OUTPUT: outFile,
        },
        sleep: async () => {},
        log: () => {},
        errorLog: () => {},
        fetch: async (input, init) => {
          const url = String(input);
          const headers = new Headers(init?.headers);
          expect(headers.get("Authorization")).toBe("Bearer jwt-123");
          expect(headers.get("X-Origin-Secret")).toBe("sec-123");

          if (url.endsWith("/api/actions")) {
            return new Response(
              JSON.stringify({
                deduplicated: true,
                action: { id: "act-999", state: "PENDING_APPROVAL" },
              }),
              { status: 200 },
            );
          }

          pollCount++;
          const nextState = pollCount === 1 ? "IN_FLIGHT" : "COMPLETED";
          return new Response(
            JSON.stringify({ action: { id: "act-999", state: nextState } }),
            { status: 200 },
          );
        },
      });

      expect(result.passed).toBe(true);
      expect(result.outputs).toEqual({
        action_id: "act-999",
        state: "COMPLETED",
        deduplicated: "true",
      });

      const ghOutput = await readFile(outFile, "utf8");
      expect(ghOutput).toContain("action_id=act-999");
      expect(ghOutput).toContain("state=COMPLETED");
      expect(ghOutput).toContain("deduplicated=true");
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("fails on REJECTED, BLOCKED, FAILED, and timeout", async () => {
    for (const badState of ["REJECTED", "BLOCKED", "FAILED"]) {
      const res = await runAction({
        env: {
          INPUT_ACTGUARD_URL: "http://127.0.0.1:8080",
          INPUT_ACTION_TYPE: "stripe.refund",
          INPUT_TARGET_RESOURCE: "ch_1",
          INPUT_IDEMPOTENCY_KEY: `idem-${badState}`,
          INPUT_POLL_TIMEOUT_SECONDS: "10",
          INPUT_POLL_INTERVAL_SECONDS: "1",
        },
        sleep: async () => {},
        log: () => {},
        errorLog: () => {},
        fetch: async () =>
          new Response(
            JSON.stringify({ deduplicated: false, action: { id: "act-bad", state: badState } }),
            { status: 201 },
          ),
      });
      expect(res.passed).toBe(false);
      expect(res.outputs.state).toBe(badState);
    }

    let virtualClock = 0;
    const timeoutRes = await runAction({
      env: {
        INPUT_ACTGUARD_URL: "http://127.0.0.1:8080",
        INPUT_ACTION_TYPE: "stripe.refund",
        INPUT_TARGET_RESOURCE: "ch_2",
        INPUT_IDEMPOTENCY_KEY: "idem-timeout",
        INPUT_POLL_TIMEOUT_SECONDS: "2",
        INPUT_POLL_INTERVAL_SECONDS: "1",
      },
      nowMs: () => virtualClock,
      sleep: async (ms) => {
        virtualClock += ms;
      },
      log: () => {},
      errorLog: () => {},
      fetch: async () =>
        new Response(
          JSON.stringify({ deduplicated: false, action: { id: "act-wait", state: "PENDING_APPROVAL" } }),
          { status: 201 },
        ),
    });
    expect(timeoutRes.passed).toBe(false);
    expect(timeoutRes.error).toMatch(/Timed out/);
  });
});
