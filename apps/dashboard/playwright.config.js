import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  timeout: 45_000,
  use: { baseURL: "http://127.0.0.1:5174", trace: "retain-on-failure" },
  webServer: [
    {
      command: "python -m uvicorn app.main:app --host 127.0.0.1 --port 8001",
      cwd: "../api",
      url: "http://127.0.0.1:8001/health/ready",
      env: {
        BOUNDEDSCAN_AUTH_ENABLED: "false",
        BOUNDEDSCAN_DEMO_MODE: "true",
        BOUNDEDSCAN_DEMO_TARGETS: "http://127.0.0.1:8082",
        BOUNDEDSCAN_TASK_ALWAYS_EAGER: "true",
        BOUNDEDSCAN_DATABASE_URL: "sqlite:///./e2e-boundedscan.db",
        BOUNDEDSCAN_REPORT_DIR: "./data/e2e-reports",
        BOUNDEDSCAN_ALLOWED_ORIGINS: "http://127.0.0.1:5174",
      },
      reuseExistingServer: false,
    },
    {
      command: "python -m uvicorn app:app --host 127.0.0.1 --port 8082",
      cwd: "../../services/demo-web",
      url: "http://127.0.0.1:8082/health",
      reuseExistingServer: false,
    },
    {
      command: "pnpm exec vite --host 127.0.0.1 --port 5174",
      url: "http://127.0.0.1:5174",
      env: { VITE_API_BASE_URL: "http://127.0.0.1:8001" },
      reuseExistingServer: false,
    },
  ],
});
