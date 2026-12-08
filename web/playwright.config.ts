import { defineConfig, devices } from "@playwright/test";

// Runs against a live console (the M2/M3 lab): BASE_URL, default https://127.0.0.1:8443.
export default defineConfig({
  testDir: "e2e",
  timeout: 90_000,
  expect: { timeout: 15_000 },
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.BASE_URL ?? "https://127.0.0.1:8443",
    ignoreHTTPSErrors: true, // the lab console uses a self-signed certificate
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chrome", use: { ...devices["Desktop Chrome"], channel: "chrome" } }],
});
