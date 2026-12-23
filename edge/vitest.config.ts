import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        compatibilityDate: "2026-04-24",
        assets: {
          directory: "./tests/fixtures/assets",
          binding: "ASSETS",
        },
        bindings: {
          ORIGIN_URL: "http://127.0.0.1:19841",
          ORIGIN_SECRET: "test_origin_secret",
          ALLOW_LOOPBACK_ORIGIN: "true",
          NEON_DATABASE_URL: "postgres://postgres:postgres@127.0.0.1:5432/actguard",
          NEON_FETCH_ENDPOINT: "http://127.0.0.1:19842/sql",
          STRIPE_TEST_WEBHOOK_SECRET: "whsec_test_actguard_edge_001",
          FALLBACK_HMAC_SECRET: "fallback_hmac_test_secret_001",
          DAILY_WRITE_QUOTA: "300",
          WAKE_MAX_MS: "120",
          WAKE_POLL_INTERVAL_MS: "40",
        },
      },
    }),
  ],
  test: {
    globalSetup: ["./tests/global-setup.ts"],
  },
});
