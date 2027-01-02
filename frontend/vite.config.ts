import path from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const apiTarget = process.env.BANSEKI_API_TARGET || "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "src"),
    },
  },
  server: {
    port: 3000,
    strictPort: true,
    proxy: {
      "/api": apiTarget,
      "/v1": apiTarget,
      "/mcp": apiTarget,
      "/healthz": apiTarget,
      "/readyz": apiTarget,
    },
  },
  preview: {
    port: 3000,
    strictPort: true,
    proxy: {
      "/api": apiTarget,
      "/v1": apiTarget,
      "/mcp": apiTarget,
      "/healthz": apiTarget,
      "/readyz": apiTarget,
    },
  },
});
