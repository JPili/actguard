import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "@playwright/test";

const systemChromePath = "/usr/bin/google-chrome";
const executablePath =
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
  (fs.existsSync(systemChromePath) ? systemChromePath : undefined);

export default defineConfig({
  testDir: path.join(__dirname, "tests/e2e"),
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 30_000,
  reporter: "list",
  use: {
    headless: true,
    viewport: { width: 1440, height: 900 },
    actionTimeout: 10_000,
    launchOptions: executablePath ? { executablePath } : undefined,
  },
});
