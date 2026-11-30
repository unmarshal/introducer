import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./tests", testMatch: "**/*.spec.js", timeout: 120000, workers: 1,
  use: { headless: true, browserName: "chromium", trace: "retain-on-failure" },
  outputDir: "./test-results/browser", reporter: "list"
});
