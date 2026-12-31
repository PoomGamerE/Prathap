import { defineConfig, devices } from "@playwright/test";

// One server, one owner account: the tests run in order and share its state.
export default defineConfig({
  testDir: "tests",
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 20_000 },
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:8000", timezoneId: "Asia/Bangkok", locale: "th-TH", actionTimeout: 8_000 },
  projects: [
    { name: "setup", testMatch: /setup\.spec/ },
    { name: "desktop-chromium", use: { ...devices["Desktop Chrome"] }, dependencies: ["setup"] },
    { name: "desktop-firefox", use: { ...devices["Desktop Firefox"] }, dependencies: ["setup"] },
    { name: "tablet-webkit", use: { ...devices["iPad (gen 7)"] }, dependencies: ["setup"] },
    { name: "phone-webkit", use: { ...devices["iPhone 13"] }, dependencies: ["setup"] },
    { name: "phone-chromium", use: { ...devices["Pixel 7"] }, dependencies: ["setup"] },
    { name: "tour", testMatch: /tour\.spec/, dependencies: ["setup"] },
  ].map((project) => ({ testMatch: /desk\.spec|pages\.spec/, ...project })),
});
